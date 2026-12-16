#!/usr/bin/env python3
"""业务闭环专项验收：AI 研判 -> 双轨分流 -> 人工审批/降级处置 -> 正式工单落库。

自动执行数据库迁移验证（幂等迁移两次 + init.sql 重放）并端到端测试 4 条业务路径：
  1. dev_only 漏洞 -> workflow_status == 'ignored_dev'，不进 hitl_approvals / vuln_tickets；
  2. MEDIUM + 合法版本 + 相似度 >= 0.72 -> 自动进 vuln_tickets（auto_approved），
     GET /api/tickets 可查到；重复研判幂等不重复建单；
  3. manual_review（无补丁生产直接依赖）-> hitl_approvals(pending)，此时 vuln_tickets
     无该单；POST /api/hitl/approve 覆写 mitigate + 缓解措施 -> 同事务写入
     vuln_tickets（human_approved）；驳回路径不建单；
  4. 跨租户 GET /api/tickets 与 GET /api/hitl/approvals -> 研发账号看不到其他租户
     数据，sec_auditor 可看全量。

红线核查：命中 HITL 挂起时严禁提前写入 vuln_tickets（路径 3 硬断言）。
LLM / Embedding 全程替身（零 Token、零外网），数据库为真实 PostgreSQL。

运行方式（仓库根目录，需本机 PostgreSQL 可达）：
    uv --project backend run python backend/scripts/verify_workflow_closure.py
"""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

# --- 路径引导：保证从仓库根目录运行时可导入 backend 下的 app 包 -------------
REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

from dotenv import load_dotenv  # noqa: E402

load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)
if (BACKEND_DIR / ".env").is_file():
    load_dotenv(BACKEND_DIR / ".env", encoding="utf-8", override=False)

import psycopg  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.auth import CurrentUser, create_access_token  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.schemas.triage import VulnTriageResult  # noqa: E402
from app.services import triage_guardrail  # noqa: E402
from app.services.triage_dispatcher import (  # noqa: E402
    should_require_hitl,
)

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(ok), detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" —— {detail}" if detail else ""))
    if not ok:
        raise AssertionError(f"{name}: {detail}")


def _dsn() -> str:
    return settings.database_url.replace("postgresql+psycopg://", "postgresql://")


def _token(username: str, tenant_id: str, role: str) -> str:
    return create_access_token(CurrentUser(
        username=username, tenant_id=tenant_id, role=role,
        allowed_classifications=[],
    ))


def _client(token: str) -> TestClient:
    return TestClient(app, headers={"Authorization": f"Bearer {token}"})


def _parse_sse(body: str) -> dict[str, dict]:
    events: dict[str, dict] = {}
    for block in body.split("\n\n"):
        ev, data = None, None
        for line in block.strip().splitlines():
            if line.startswith("event: "):
                ev = line[len("event: "):]
            elif line.startswith("data: "):
                data = json.loads(line[len("data: "):])
        if ev is not None:
            events[ev] = data
    return events


def _stream(client: TestClient, scan_id: str, vuln_id: int) -> dict[str, dict]:
    with client.stream(
        "POST", "/api/v1/triage/structured-stream",
        json={"scan_id": scan_id, "vuln_id": vuln_id},
    ) as resp:
        assert resp.status_code == 200, resp.read()
        body = "".join(resp.iter_text())
    return _parse_sse(body)


def _mock_llm(payload: dict, similarity: float = 0.9) -> None:
    """替身：固定结构化输出 + 固定相似度召回（零 LLM / 零 Embedding 网络）。"""
    def fake_runner(vuln_context, compliance_context, max_retries=3,
                    validation_context=None, retry_hook=None, **kw):
        return VulnTriageResult.model_validate(payload, context=validation_context)

    triage_guardrail.run_structured_triage = fake_runner
    emb = MagicMock()
    emb.embed_query.return_value = [0.0] * 1024
    triage_guardrail.get_embedding_client = lambda: emb
    citation = {
        "parent_id": 1, "similarity": similarity,
        "doc_name": "闭环验收规范（模拟）", "section_title": "3.2 处置规则",
        "page_num": 1, "bbox": [0.0, 0.0, 1.0, 1.0], "is_table": False,
        "content_md": "MEDIUM 级漏洞按 SLA 升级至官方修复版本；无补丁时人工研判缓解措施。",
        "content_preview": "MEDIUM 级漏洞按 SLA 升级至官方修复版本。", "index": 1,
    }
    triage_guardrail.retrieve_citations = lambda vec, k, scope=None: [dict(citation)]


def main() -> int:
    print("=" * 72)
    print("业务闭环验收：AI 研判 -> 双轨分流 -> 人工审批/降级处置 -> 正式工单落库")
    print("=" * 72)

    # --- 0. 数据库迁移验证（幂等两次 + init.sql 重放 + 结构断言） -------------
    print("\n[0] 数据库迁移验证")
    conn = psycopg.connect(_dsn(), connect_timeout=5, autocommit=True)
    mig = (BACKEND_DIR / "db" / "migrate_workflow_closure.sql").read_text(encoding="utf-8")
    conn.execute(mig)
    conn.execute(mig)  # 幂等：重复执行不报错
    conn.execute((BACKEND_DIR / "db" / "init.sql").read_text(encoding="utf-8"))
    check("迁移幂等（两次执行 + init.sql 重放）", True)

    cols = {r[0] for r in conn.execute(
        "SELECT column_name FROM information_schema.columns WHERE table_name='vuln_tickets'"
    )}
    check("vuln_tickets 新列齐备",
          {"approval_source", "final_rationale", "tenant_id", "classification", "vuln_id"} <= cols,
          str(sorted(cols)))
    condefs = {r[0]: r[1] for r in conn.execute(
        "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conrelid = 'vuln_tickets'::regclass"
    )}
    check("approval_source CHECK",
          "auto_approved" in condefs.get("chk_vuln_tickets_approval_source", ""))
    check("final_action 允许 mitigate",
          "mitigate" in condefs.get("chk_vuln_tickets_action", ""))
    check("approval_id 可空（自动工单）", conn.execute(
        "SELECT is_nullable FROM information_schema.columns "
        "WHERE table_name='vuln_tickets' AND column_name='approval_id'"
    ).fetchone()[0] == "YES")
    appr_con = {r[0]: r[1] for r in conn.execute(
        "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conrelid = 'hitl_approvals'::regclass"
    )}
    check("hitl_approvals 允许 manual_review",
          "manual_review" in appr_con.get("chk_hitl_approvals_action", ""))
    check("存量无重复 pending（同漏洞）", conn.execute(
        "SELECT count(*) FROM (SELECT 1 FROM hitl_approvals WHERE status='pending' "
        "GROUP BY tenant_id, cve_id, package_name, vuln_id HAVING count(*)>1) x"
    ).fetchone()[0] == 0)

    # --- 分流规则纯函数断言 ---------------------------------------------------
    print("\n[规则] should_require_hitl 确定性判定")
    cases = [
        (("exempt_vex", "LOW", 0.9, True), True),
        (("manual_review", "CRITICAL", 0.9, True), True),
        (("upgrade", "HIGH", 0.9, True), True),
        (("upgrade", "CRITICAL", 0.9, True), True),
        (("upgrade", "MEDIUM", 0.71, True), True),
        (("upgrade", "MEDIUM", 0.9, False), True),
        (("upgrade", "MEDIUM", 0.72, True), False),
        (("upgrade", "LOW", 0.95, True), False),
        (("upgrade", "", 0.9, True), True),
    ]
    check("9 组规则判定全部符合契约",
          all(should_require_hitl(*a) is e for a, e in cases))

    # --- 种子数据（真实 PG；tenant_a 研发可见 + tenant_b 其他租户） -----------
    suffix = uuid.uuid4().hex[:8]
    scan_a = f"scan-closure-a-{suffix}"
    scan_b = f"scan-closure-b-{suffix}"
    pkg_dev = f"closure-dev-{suffix}"
    pkg_med = f"closure-med-{suffix}"
    pkg_mr = f"closure-mr-{suffix}"
    pkg_b = f"closure-b-{suffix}"
    cve_dev, cve_med, cve_mr, cve_b = (
        "CVE-2024-90001", "CVE-2024-90002", "CVE-2024-90003", "CVE-2024-90004",
    )

    def seed(scan_id, cve, pkg, severity, fixed, dep_scope, tenant="tenant_a"):
        return conn.execute(
            "INSERT INTO sbom_vulns (scan_id, cve_id, pkg_name, installed_version, "
            "fixed_version, severity, pkg_path, dep_scope, raw_json, tenant_id, classification) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'public') RETURNING id",
            (scan_id, cve, pkg, "1.0.0", fixed, severity, "package.json", dep_scope,
             json.dumps({"PkgIdentifier": {"PURL": f"pkg:npm/{pkg}@1.0.0"}}), tenant),
        ).fetchone()[0]

    vid_dev = seed(scan_a, cve_dev, pkg_dev, "HIGH", "2.0.0", "dev_only")
    vid_med = seed(scan_a, cve_med, pkg_med, "MEDIUM", "2.0.0", "runtime_direct")
    vid_mr = seed(scan_a, cve_mr, pkg_mr, "CRITICAL", None, "runtime_direct")
    vid_b = seed(scan_b, cve_b, pkg_b, "CRITICAL", "2.0.0", "runtime_direct", tenant="tenant_b")
    for pkg in (pkg_med, pkg_b):
        conn.execute(
            "INSERT INTO pkg_registry_index (ecosystem, pkg_name, version) "
            "VALUES ('npm', %s, '2.0.0') ON CONFLICT DO NOTHING", (pkg,),
        )

    dev_token = _token("dev_team_a", "tenant_a", "dev_team_a")
    sec_token = _token("sec_auditor", "tenant_sec", "sec_auditor")
    dev_b_token = _token("dev_team_b", "tenant_b", "dev_team_a")
    dev = _client(dev_token)
    sec = _client(sec_token)
    dev_b = _client(dev_b_token)

    try:
        # --- 路径 1：dev_only -> ignored_dev，不进任何审批/工单表 -------------
        print("\n[路径 1] dev_only 漏洞 -> ignored_dev")
        items = dev.get("/api/vulns").json()["items"]
        row = next(i for i in items if i["id"] == vid_dev)
        check("workflow_status == ignored_dev", row["workflow_status"] == "ignored_dev")
        check("approval_id / ticket_id 均为 null",
              row["approval_id"] is None and row["ticket_id"] is None)
        check("不进 hitl_approvals", conn.execute(
            "SELECT count(*) FROM hitl_approvals WHERE package_name=%s", (pkg_dev,)
        ).fetchone()[0] == 0)
        check("不进 vuln_tickets", conn.execute(
            "SELECT count(*) FROM vuln_tickets WHERE package_name=%s", (pkg_dev,)
        ).fetchone()[0] == 0)
        todo = dev.get("/api/vulns?workflow_filter=todo").json()["items"]
        done = dev.get("/api/vulns?workflow_filter=done").json()["items"]
        check("workflow_filter=done 含 dev_only", vid_dev in {i["id"] for i in done})
        check("workflow_filter=todo 不含 dev_only", vid_dev not in {i["id"] for i in todo})

        # --- 路径 2：MEDIUM + 合法版本 + 相似度 >= 0.72 -> 自动绿灯 -----------
        print("\n[路径 2] MEDIUM upgrade -> auto_ticketed（auto_approved）")
        _mock_llm({
            "cve_id": cve_med, "pkg_name": pkg_med, "action": "upgrade",
            "recommended_version": "2.0.0", "confidence": 0.9,
            "rationale": "MEDIUM 级漏洞，依据规范第 3.2 节升级至官方修复版本 2.0.0。",
            "source_parent_ids": [1],
        }, similarity=0.9)
        events = _stream(dev, scan_a, vid_med)
        check("SSE 推送 auto_ticketed 帧", "auto_ticketed" in events)
        at = events.get("auto_ticketed", {})
        check("帧含 ticket_id 与 approval_source=auto_approved",
              at.get("ticket_id") is not None and at.get("approval_source") == "auto_approved")
        check("done.outcome == auto_ticketed 且 hitl_required=False",
              events["done"].get("outcome") == "auto_ticketed"
              and events["done"]["hitl_required"] is False)
        check("无 hitl_pending 帧", "hitl_pending" not in events)
        trow = conn.execute(
            "SELECT approval_source, ticket_status, final_action, approval_id, vuln_id "
            "FROM vuln_tickets WHERE package_name=%s", (pkg_med,),
        ).fetchone()
        check("工单落库 auto_approved/open/upgrade",
              trow is not None and trow[0] == "auto_approved" and trow[1] == "open"
              and trow[2] == "upgrade")
        check("自动工单 approval_id 为空且回链 vuln_id",
              trow[3] is None and trow[4] == vid_med)
        tickets = dev.get("/api/tickets").json()["items"]
        mine = [t for t in tickets if t["pkg_name"] == pkg_med]
        check("GET /api/tickets 可查到", len(mine) == 1)
        if mine:
            t = mine[0]
            check("扁平字段完备",
                  set(t) >= {"id", "tenant_id", "cve_id", "pkg_name", "installed_version",
                             "action", "target_version", "rationale", "approval_source",
                             "approved_by", "created_at"}
                  and t["installed_version"] == "1.0.0" and t["target_version"] == "2.0.0"
                  and t["approval_source"] == "auto_approved")
        # 幂等：重复研判不重复建单
        _stream(dev, scan_a, vid_med)
        check("重复研判幂等（仍 1 张工单）", conn.execute(
            "SELECT count(*) FROM vuln_tickets WHERE package_name=%s", (pkg_med,)
        ).fetchone()[0] == 1)
        items = dev.get("/api/vulns").json()["items"]
        row = next(i for i in items if i["id"] == vid_med)
        check("漏洞列表 workflow_status == ticketed",
              row["workflow_status"] == "ticketed"
              and row["approval_source"] == "auto_approved"
              and row["ticket_action"] == "upgrade"
              and row["final_target_version"] == "2.0.0")

        # --- 路径 3：manual_review -> pending -> 人工覆写 mitigate -> 工单 -----
        print("\n[路径 3] manual_review（无补丁生产直接依赖）-> HITL -> mitigate 工单")
        _mock_llm({
            "cve_id": cve_mr, "pkg_name": pkg_mr, "action": "manual_review",
            "recommended_version": None, "confidence": 0.4,
            "rationale": "无官方修复版本的生产直接依赖，需人工研判补偿性缓解措施。",
            "source_parent_ids": [1],
        }, similarity=0.9)
        events = _stream(dev, scan_a, vid_mr)
        check("SSE 推送 hitl_pending（含 approval_id）",
              "hitl_pending" in events and events["hitl_pending"].get("approval_id"))
        approval_id = events["hitl_pending"]["approval_id"]
        check("done.hitl_required=True / outcome=pending_approval",
              events["done"]["hitl_required"] is True
              and events["done"].get("outcome") == "pending_approval")
        check("挂起时严禁提前建单（vuln_tickets 无该单）", conn.execute(
            "SELECT count(*) FROM vuln_tickets WHERE package_name=%s", (pkg_mr,)
        ).fetchone()[0] == 0)
        check("hitl_approvals 为 pending / manual_review", conn.execute(
            "SELECT status, proposed_action FROM hitl_approvals WHERE id=%s", (approval_id,)
        ).fetchone() == ("pending", "manual_review"))
        # 幂等：重复研判不重复插入 pending
        _stream(dev, scan_a, vid_mr)
        check("重复研判幂等（仍 1 条 pending）", conn.execute(
            "SELECT count(*) FROM hitl_approvals WHERE package_name=%s AND status='pending'",
            (pkg_mr,),
        ).fetchone()[0] == 1)
        items = dev.get("/api/vulns").json()["items"]
        row = next(i for i in items if i["id"] == vid_mr)
        check("漏洞列表 workflow_status == pending_approval",
              row["workflow_status"] == "pending_approval" and row["approval_id"] == approval_id)
        check("workflow_filter=todo 含待审项",
              vid_mr in {i["id"] for i in dev.get("/api/vulns?workflow_filter=todo").json()["items"]})
        # 待审批列表
        approvals = dev.get("/api/hitl/approvals").json()["items"]
        check("GET /api/hitl/approvals 默认 pending 可查到",
              approval_id in {a["id"] for a in approvals})
        # 未选定出口直接批准 manual_review -> 422
        resp = dev.post("/api/hitl/approve", json={
            "approval_id": approval_id, "decision": "approved",
        })
        check("manual_review 未选出口批准被拒（422）", resp.status_code == 422)
        # 覆写 mitigate + 缓解措施 -> 同事务 approved + human_approved 工单
        mitigation = "无官方补丁：启用 WAF 虚拟补丁规则拦截攻击载荷，收敛该组件暴露面至内网，7 日内复核。"
        # 字面入参契约：final_action / final_rationale（与 override_* 等价别名）
        resp = dev.post("/api/hitl/approve", json={
            "approval_id": approval_id, "decision": "approved",
            "final_action": "mitigate", "final_rationale": mitigation,
        })
        check("覆写 mitigate 审批 200", resp.status_code == 200, resp.text[:200])
        body = resp.json()
        check("返回 approved + ticket_id", body["status"] == "approved" and body["ticket_id"])
        trow = conn.execute(
            "SELECT approval_source, final_action, final_rationale, reviewer, vuln_id "
            "FROM vuln_tickets WHERE approval_id=%s", (approval_id,),
        ).fetchone()
        check("工单 human_approved / mitigate / 缓解措施落库",
              trow is not None and trow[0] == "human_approved" and trow[1] == "mitigate"
              and trow[2] == mitigation and trow[3] == "dev_team_a" and trow[4] == vid_mr)
        check("审批状态同事务置 approved", conn.execute(
            "SELECT status FROM hitl_approvals WHERE id=%s", (approval_id,)
        ).fetchone()[0] == "approved")
        check("GET /api/tickets?action=mitigate 可查到",
              any(t["pkg_name"] == pkg_mr and t["rationale"] == mitigation
                  for t in dev.get("/api/tickets?action=mitigate").json()["items"]))
        check("GET /api/tickets?approval_source=human_approved 可查到",
              any(t["pkg_name"] == pkg_mr
                  for t in dev.get("/api/tickets?approval_source=human_approved").json()["items"]))
        # 重复审批 409，工单仍 1 条
        resp = dev.post("/api/hitl/approve", json={
            "approval_id": approval_id, "decision": "approved",
            "override_action": "mitigate", "review_comment": mitigation,
        })
        check("重复审批 409", resp.status_code == 409)
        check("工单仍 1 条", conn.execute(
            "SELECT count(*) FROM vuln_tickets WHERE package_name=%s", (pkg_mr,)
        ).fetchone()[0] == 1)
        # 驳回路径：另造一条 pending，驳回不建单
        events2 = _stream(dev, scan_a, vid_mr)  # 已 approved -> 新 pending（同键仅一条）
        approval_id2 = events2["hitl_pending"]["approval_id"]
        resp = dev.post("/api/hitl/approve", json={
            "approval_id": approval_id2, "decision": "rejected",
            "review_comment": "缓解措施依据不足，驳回",
        })
        check("驳回 200 且 ticket_id 为空",
              resp.status_code == 200 and resp.json()["ticket_id"] is None)
        check("驳回不建单（仍 1 条）", conn.execute(
            "SELECT count(*) FROM vuln_tickets WHERE package_name=%s", (pkg_mr,)
        ).fetchone()[0] == 1)

        # --- 路径 4：跨租户隔离 ------------------------------------------------
        print("\n[路径 4] 跨租户隔离（tenant_b 数据 vs tenant_a 研发 / 审计员）")
        _mock_llm({
            "cve_id": cve_b, "pkg_name": pkg_b, "action": "upgrade",
            "recommended_version": "2.0.0", "confidence": 0.9,
            "rationale": "CRITICAL 级漏洞，依据规范升级至官方修复版本，须人工审批。",
            "source_parent_ids": [1],
        }, similarity=0.9)
        events_b = _stream(dev_b, scan_b, vid_b)
        check("tenant_b CRITICAL upgrade 进高危人工门禁",
              events_b["hitl_pending"]["trigger_reason"] == "high_risk_upgrade_requires_approval")
        approval_b = events_b["hitl_pending"]["approval_id"]
        # tenant_b 研发批准 -> human_approved 工单（tenant_b）
        resp = dev_b.post("/api/hitl/approve", json={
            "approval_id": approval_b, "decision": "approved",
            "override_fixed_version": "2.0.0", "review_comment": "同意升级",
        })
        check("tenant_b 审批建单成功", resp.status_code == 200)
        # tenant_a 研发：看不到 tenant_b 的工单与审批
        tickets_a = dev.get("/api/tickets?approval_source=human_approved").json()["items"]
        check("tenant_a 研发看不到 tenant_b 工单",
              all(t["pkg_name"] != pkg_b for t in tickets_a))
        approvals_a = dev.get("/api/hitl/approvals?status=all").json()["items"]
        check("tenant_a 研发看不到 tenant_b 审批",
              all(a["id"] != approval_b for a in approvals_a))
        # tenant_b 研发：看得到自己的
        check("tenant_b 研发可见本租户工单",
              any(t["pkg_name"] == pkg_b
                  for t in dev_b.get("/api/tickets").json()["items"]))
        # 审计员：全量可见
        tickets_sec = sec.get("/api/tickets").json()["items"]
        approvals_sec = sec.get("/api/hitl/approvals?status=all").json()["items"]
        check("sec_auditor 可见 tenant_b 工单",
              any(t["pkg_name"] == pkg_b for t in tickets_sec))
        check("sec_auditor 可见 tenant_a 工单",
              any(t["pkg_name"] == pkg_med for t in tickets_sec))
        check("sec_auditor 可见 tenant_b 审批",
              any(a["id"] == approval_b for a in approvals_sec))
        # 越权审批 tenant_b 的单 -> 404（不泄露存在性）
        events_b2 = _stream(dev_b, scan_b, vid_b)
        approval_b2 = events_b2["hitl_pending"]["approval_id"]
        resp = dev.post("/api/hitl/approve", json={
            "approval_id": approval_b2, "decision": "approved",
            "override_fixed_version": "2.0.0",
        })
        check("跨租户审批 404", resp.status_code == 404)
        check("越权审批不改状态", conn.execute(
            "SELECT status FROM hitl_approvals WHERE id=%s", (approval_b2,)
        ).fetchone()[0] == "pending")
        # created_at DESC 排序
        all_tickets = sec.get("/api/tickets").json()["items"]
        stamps = [t["created_at"] for t in all_tickets]
        check("GET /api/tickets 按 created_at DESC", stamps == sorted(stamps, reverse=True))
        # 非法筛选参数 422
        check("非法 action 筛选 422",
              sec.get("/api/tickets?action=bogus").status_code == 422)
        check("非法 approval_source 筛选 422",
              sec.get("/api/tickets?approval_source=bogus").status_code == 422)
        check("非法 workflow_filter 422",
              dev.get("/api/vulns?workflow_filter=bogus").status_code == 422)
        check("伪造 tenant_id 403",
              dev.get("/api/tickets?tenant_id=tenant_b").status_code == 403)

    finally:
        # --- 清理种子数据（先工单后审批再漏洞，外键安全） ---------------------
        for pkg in (pkg_dev, pkg_med, pkg_mr, pkg_b):
            conn.execute("DELETE FROM vuln_tickets WHERE package_name=%s", (pkg,))
            conn.execute("DELETE FROM hitl_approvals WHERE package_name=%s", (pkg,))
        conn.execute("DELETE FROM sbom_vulns WHERE scan_id IN (%s,%s)", (scan_a, scan_b))
        conn.execute(
            "DELETE FROM pkg_registry_index WHERE pkg_name IN (%s,%s)", (pkg_med, pkg_b)
        )
        conn.close()

    print("\n" + "=" * 72)
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"总计 {len(RESULTS)} 项断言：{passed} PASS / {len(RESULTS) - passed} FAIL")
    if passed == len(RESULTS):
        print("闭环验收全绿 PASS ✅")
        return 0
    print("闭环验收存在失败项 ❌")
    return 1


if __name__ == "__main__":
    sys.exit(main())
