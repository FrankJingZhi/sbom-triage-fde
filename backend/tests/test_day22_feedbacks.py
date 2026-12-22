"""Day 22：误判纠错入库（triage_feedbacks）+ .jsonl 评测集导出验收测试。

真实 PG 落库（不可达自动 skip），LLM/Embedding 全链路零调用（本任务不触达研判）：
  1. 三类入口正常提交：auto_approved 工单、human_approved 工单、右栏流式（triage_stream）；
  2. 非法 expected_action / 空白 reason -> 422；
  3. 伪造 ?tenant_id=other -> 403（reject_forged_scope_params 硬规则）；
  4. 跨租户提交他人 ticket_id -> 404（不泄露存在性）；
  5. 租户隔离：dev_team_a 只导出本可见范围，sec_auditor 全量导出；
  6. JSONL 合法性破坏测试：reason 含中文 + 双引号 + 真实换行，导出按
     splitlines() 逐行 json.loads 全部合法且核心字段齐备；
  7. 0 条记录导出 200 + 空文本（合法 0 行 JSONL）；
  8. DDL 双落盘逐字节一致（init.sql 段落 == 迁移脚本段落），且均可幂等重放。

运行方式（仓库根目录）：
    uv --project backend run pytest backend/tests/test_day22_feedbacks.py -v
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from types import SimpleNamespace

import psycopg
import pytest
from dotenv import load_dotenv
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)

from app.core.config import settings  # noqa: E402
from app.main import app  # noqa: E402

SEC_TENANT = "sec_audit"
DDL_MARKER = "BEGIN DAY22 DDL"
DDL_END = "END DAY22 DDL"


def _dsn() -> str:
    return settings.database_url.replace("postgresql+psycopg://", "postgresql://")


def _client(token: str) -> TestClient:
    return TestClient(app, headers={"Authorization": f"Bearer {token}"})


@pytest.fixture(scope="module")
def db_conn():
    try:
        conn = psycopg.connect(_dsn(), connect_timeout=5, autocommit=True)
    except psycopg.OperationalError as exc:
        pytest.skip(f"PostgreSQL 不可达，跳过落库测试：{exc}")
    # 幂等验证：init.sql（含 Day 22 段落）与 Day 22 迁移各执行两次均不得报错
    init_sql = (BACKEND_DIR / "db" / "init.sql").read_text(encoding="utf-8")
    mig_sql = (
        BACKEND_DIR / "db" / "migrate_day22_feedbacks.sql"
    ).read_text(encoding="utf-8")
    for _ in range(2):
        conn.execute(init_sql)
        conn.execute(mig_sql)
    yield conn
    conn.close()


def _extract_ddl(text: str) -> str:
    """截取 DAY22 DDL 段落的可执行语句（归一空白，剔除注释横幅与标记行）。

    两份文件的注释措辞允许有差异（迁移脚本头部说明更长），因此只比对
    真正决定表结构的语句序列：任何字段 / 约束 / 索引的单边改动都会在此暴露。
    """
    def _statements(source: str) -> list[str]:
        start = source.index(DDL_MARKER)
        start = source.index("\n", start) + 1          # 丢弃标记行剩余部分
        end = source.index(DDL_END, start)
        end = source.rindex("\n", 0, end) + 1          # 丢弃 END 标记整行
        body = source[start:end]
        sql_lines = [
            line for line in body.splitlines() if not line.strip().startswith("--")
        ]
        joined = "\n".join(sql_lines)
        return [
            re.sub(r"\s+", " ", stmt).strip().rstrip(";").strip()
            for stmt in joined.split(";")
            if stmt.strip()
        ]

    return "\n".join(_statements(text))


def test_day22_ddl_double_write_is_identical():
    """唯一事实源守卫：init.sql 与迁移脚本的 Day 22 DDL 必须逐字节等价。"""
    init_sql = (BACKEND_DIR / "db" / "init.sql").read_text(encoding="utf-8")
    mig_sql = (
        BACKEND_DIR / "db" / "migrate_day22_feedbacks.sql"
    ).read_text(encoding="utf-8")
    assert DDL_MARKER in init_sql and DDL_MARKER in mig_sql
    assert _extract_ddl(init_sql) == _extract_ddl(mig_sql)


def test_day22_schema_indexes_and_checks(db_conn):
    """表结构、三条索引与四组 CHECK 约束全部就位。"""
    cols = {
        row[0]
        for row in db_conn.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = 'triage_feedbacks'"
        ).fetchall()
    }
    assert {
        "id", "ticket_id", "vuln_id", "cve_id", "package_name",
        "original_action", "expected_action", "expected_fixed_version",
        "approval_source", "reason", "submitted_by", "tenant_id",
        "classification", "created_at",
    } <= cols
    idx = {
        row[0]
        for row in db_conn.execute(
            "SELECT indexname FROM pg_indexes WHERE tablename = 'triage_feedbacks'"
        ).fetchall()
    }
    assert {
        "idx_triage_feedbacks_tenant_created",
        "idx_triage_feedbacks_cve_id",
        "idx_triage_feedbacks_ticket_id",
    } <= idx
    checks = {
        row[0]
        for row in db_conn.execute(
            "SELECT conname FROM pg_constraint WHERE conrelid = "
            "'triage_feedbacks'::regclass AND contype = 'c'"
        ).fetchall()
    }
    assert {
        "chk_triage_feedbacks_original_action",
        "chk_triage_feedbacks_expected_action",
        "chk_triage_feedbacks_approval_source",
        "chk_triage_feedbacks_classification",
    } <= checks


@pytest.fixture()
def seeded(db_conn):
    """两套工单（dev 可见 / 仅 sec 可见）+ 一条 sec 专属漏洞，用完即清。

    - dev 工单：tenant_a / public + auto_approved（绿灯自动建单产物）
    - sec 工单：sec_audit / internal_0day + human_approved（0day 侧人工审批产物）
    """
    suffix = uuid.uuid4().hex[:8]
    scan_id = f"scan-day22-{suffix}"
    pkg_dev = f"day22-pkg-dev-{suffix}"
    pkg_sec = f"day22-pkg-sec-{suffix}"

    def _insert_vuln(pkg: str, tenant: str, classification: str, severity: str) -> int:
        return db_conn.execute(
            "INSERT INTO sbom_vulns (scan_id, cve_id, pkg_name, installed_version, "
            "fixed_version, severity, pkg_path, dep_scope, raw_json, tenant_id, "
            "classification) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
            (scan_id, "CVE-2022-22222", pkg, "1.0.0", "2.0.0", severity,
             "package.json", "runtime_direct", json.dumps({}), tenant, classification),
        ).fetchone()[0]

    def _insert_ticket(vuln_id: int, pkg: str, tenant: str, classification: str,
                       source: str, action: str) -> int:
        return db_conn.execute(
            "INSERT INTO vuln_tickets (cve_id, package_name, final_action, "
            "final_fixed_version, reviewer, approval_source, tenant_id, "
            "classification, vuln_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
            ("CVE-2022-22222", pkg, action, "2.0.0", "sec_auditor", source,
             tenant, classification, vuln_id),
        ).fetchone()[0]

    vuln_dev = _insert_vuln(pkg_dev, "tenant_a", "public", "LOW")
    ticket_dev = _insert_ticket(vuln_dev, pkg_dev, "tenant_a", "public",
                                "auto_approved", "upgrade")
    vuln_sec = _insert_vuln(pkg_sec, SEC_TENANT, "internal_0day", "CRITICAL")
    ticket_sec = _insert_ticket(vuln_sec, pkg_sec, SEC_TENANT, "internal_0day",
                                "human_approved", "exempt_vex")

    yield SimpleNamespace(
        scan_id=scan_id, suffix=suffix, pkg_dev=pkg_dev, pkg_sec=pkg_sec,
        vuln_dev=vuln_dev, vuln_sec=vuln_sec,
        ticket_dev=ticket_dev, ticket_sec=ticket_sec,
    )

    db_conn.execute("DELETE FROM triage_feedbacks WHERE package_name IN (%s,%s)",
                    (pkg_dev, pkg_sec))
    db_conn.execute("DELETE FROM vuln_tickets WHERE package_name IN (%s,%s)",
                    (pkg_dev, pkg_sec))
    db_conn.execute("DELETE FROM sbom_vulns WHERE scan_id = %s", (scan_id,))


def _row(db_conn, feedback_id: int) -> dict:
    cur = db_conn.execute(
        "SELECT ticket_id, vuln_id, cve_id, package_name, original_action, "
        "expected_action, expected_fixed_version, approval_source, reason, "
        "submitted_by, tenant_id, classification FROM triage_feedbacks WHERE id = %s",
        (feedback_id,),
    )
    cols = [c.name for c in cur.description]
    return dict(zip(cols, cur.fetchone()))


# ---------------------------------------------------------------------------
# 1. 三类入口正常提交
# ---------------------------------------------------------------------------
def test_ticket_feedback_backfills_from_db_and_forces_identity(
    db_conn, seeded, dev_token
):
    """auto_approved 工单纠错：库内回填原判上下文，submitted_by 取 JWT 用户名。"""
    client = _client(dev_token)
    resp = client.post("/api/feedbacks", json={
        "ticket_id": seeded.ticket_dev,
        # 以下三项均为客户端伪造值，服务端必须以工单行覆盖
        "cve_id": "CVE-0000-00000",
        "package_name": "forged-pkg",
        "original_action": "mitigate",
        "expected_action": "exempt_vex",
        "expected_fixed_version": "  ",
        "reason": "该组件在运行时不可达，应走 VEX 豁免而非升级。",
    })
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["ticket_id"] == seeded.ticket_dev
    assert body["cve_id"] == "CVE-2022-22222"
    assert body["package_name"] == seeded.pkg_dev
    assert body["original_action"] == "upgrade"          # 工单 final_action
    assert body["approval_source"] == "auto_approved"    # 工单审批来源
    assert body["expected_action"] == "exempt_vex"
    assert body["expected_fixed_version"] is None        # 空白归一为 NULL
    assert body["submitted_by"] == "dev_team_a"          # 强制 JWT 用户名
    assert body["tenant_id"] == "tenant_a" and body["classification"] == "public"
    assert body["created_at"]
    assert _row(db_conn, body["id"])["vuln_id"] == seeded.vuln_dev


def test_human_approved_ticket_feedback_sec_auditor(
    db_conn, seeded, sec_token
):
    """human_approved（含 internal_0day）工单纠错：sec_auditor 可提交并继承隔离列。"""
    resp = _client(sec_token).post("/api/feedbacks", json={
        "ticket_id": seeded.ticket_sec,
        "expected_action": "mitigate",
        "expected_fixed_version": "2.0.1",
        "reason": "VEX 豁免依据不足，0day 场景应先落补偿性缓解措施。",
    })
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["original_action"] == "exempt_vex"
    assert body["approval_source"] == "human_approved"
    assert body["expected_fixed_version"] == "2.0.1"
    assert body["submitted_by"] == "sec_auditor"
    assert body["tenant_id"] == SEC_TENANT
    assert body["classification"] == "internal_0day"


def test_triage_stream_feedback_without_ticket(db_conn, seeded, dev_token):
    """右栏流式纠错（无工单）：三要素必填，approval_source 默认 triage_stream。"""
    client = _client(dev_token)
    resp = client.post("/api/feedbacks", json={
        "vuln_id": seeded.vuln_dev,
        "cve_id": "CVE-2022-22222",
        "package_name": seeded.pkg_dev,
        "original_action": "manual_review",
        "expected_action": "upgrade",
        "expected_fixed_version": "2.0.0",
        "reason": "护栏误判为无合规依据，实际检索条款明确支持升级至 2.0.0。",
    })
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["ticket_id"] is None
    assert body["approval_source"] == "triage_stream"
    assert body["original_action"] == "manual_review"
    # 继承漏洞行的租户/密级（绝不用客户端值也不落到通配租户）
    assert body["tenant_id"] == "tenant_a" and body["classification"] == "public"
    assert body["submitted_by"] == "dev_team_a"


def test_triage_stream_feedback_default_scope(db_conn, dev_token):
    """无 ticket_id 且无 vuln_id：落当前用户租户 + public 密级。"""
    pkg = f"day22-orphan-{uuid.uuid4().hex[:8]}"
    try:
        resp = _client(dev_token).post("/api/feedbacks", json={
            "cve_id": "CVE-2022-33333",
            "package_name": pkg,
            "original_action": "upgrade",
            "expected_action": "manual_review",
            "reason": "推荐版本在生产环境不可安装，需人工复核替代方案。",
        })
        assert resp.status_code == 201, resp.text
        body = resp.json()
        assert body["tenant_id"] == "tenant_a"
        assert body["classification"] == "public"
        assert body["vuln_id"] is None
    finally:
        db_conn.execute("DELETE FROM triage_feedbacks WHERE package_name = %s", (pkg,))


# ---------------------------------------------------------------------------
# 2. 校验与鉴权边界
# ---------------------------------------------------------------------------
def test_invalid_expected_action_and_blank_reason_422(seeded, dev_token):
    client = _client(dev_token)
    bad_action = client.post("/api/feedbacks", json={
        "ticket_id": seeded.ticket_dev, "expected_action": "ignore_it",
        "reason": "非法处置出口应被拒绝。",
    })
    assert bad_action.status_code == 422

    for reason in ("", "   ", "\n\t ", "单"):
        resp = client.post("/api/feedbacks", json={
            "ticket_id": seeded.ticket_dev, "expected_action": "mitigate",
            "reason": reason,
        })
        assert resp.status_code == 422, repr(reason)

    # 无 ticket_id 时三要素缺项 -> 422
    incomplete = client.post("/api/feedbacks", json={
        "cve_id": "CVE-2022-22222", "expected_action": "mitigate",
        "reason": "缺少 package_name 与 original_action。",
    })
    assert incomplete.status_code == 422


def test_forged_scope_params_rejected_403(seeded, dev_token):
    """伪造 ?tenant_id= / classification= 一律 403（列表、导出、提交三处同规则）。"""
    client = _client(dev_token)
    assert client.get("/api/feedbacks?tenant_id=sec_audit").status_code == 403
    assert client.get("/api/feedbacks?classification=internal_0day").status_code == 403
    assert client.get("/api/feedbacks/export.jsonl?tenant_id=other").status_code == 403
    forged_body = client.post("/api/feedbacks", json={
        "ticket_id": seeded.ticket_dev, "expected_action": "mitigate",
        "reason": "请求体伪造租户与密级。", "tenant_id": SEC_TENANT,
        "classification": "internal_0day",
    })
    assert forged_body.status_code == 403


def test_missing_token_rejected_401():
    anon = TestClient(app)
    assert anon.post("/api/feedbacks", json={
        "cve_id": "CVE-2022-22222", "package_name": "x", "original_action": "upgrade",
        "expected_action": "mitigate", "reason": "未携带 JWT。",
    }).status_code == 401
    assert anon.get("/api/feedbacks").status_code == 401
    assert anon.get("/api/feedbacks/export.jsonl").status_code == 401


def test_cross_tenant_ticket_returns_404(db_conn, seeded, dev_token):
    """dev 提交 sec_audit / internal_0day 工单的纠错 -> 404（不泄露存在性）。"""
    resp = _client(dev_token).post("/api/feedbacks", json={
        "ticket_id": seeded.ticket_sec, "expected_action": "mitigate",
        "reason": "越权提交他人租户的工单纠错。",
    })
    assert resp.status_code == 404
    cnt = db_conn.execute(
        "SELECT count(*) FROM triage_feedbacks WHERE ticket_id = %s",
        (seeded.ticket_sec,),
    ).fetchone()[0]
    assert cnt == 0
    # 越权 vuln_id 同样 404
    resp = _client(dev_token).post("/api/feedbacks", json={
        "vuln_id": seeded.vuln_sec, "cve_id": "CVE-2022-22222",
        "package_name": seeded.pkg_sec, "original_action": "exempt_vex",
        "expected_action": "mitigate", "reason": "越权回链他人租户的漏洞。",
    })
    assert resp.status_code == 404


def test_invalid_filter_enum_422(seeded, dev_token):
    client = _client(dev_token)
    assert client.get("/api/feedbacks?expected_action=nope").status_code == 422
    assert client.get("/api/feedbacks?approval_source=nope").status_code == 422
    assert client.get(
        "/api/feedbacks/export.jsonl?expected_action=nope"
    ).status_code == 422


# ---------------------------------------------------------------------------
# 3. 租户隔离 + JSONL 导出（含合法性破坏测试）
# ---------------------------------------------------------------------------
def _vicious_reason() -> str:
    """含中文、双引号、真实换行的恶意理由：导出后必须仍是单行合法 JSON。"""
    return (
        "误判结论：规范第 3.2 节写的是\"7 日内升级\"，不是\"立即回滚\"。\n"
        "第二行原因：组件在运行时不可达（详见 <script>alert(1)</script> 注入样本）\r\n"
        "收尾：必须只占一行。"
    )


def test_export_jsonl_isolated_and_well_formed(db_conn, seeded, dev_token, sec_token):
    dev = _client(dev_token)
    sec = _client(sec_token)

    # dev 侧：本租户工单纠错 + 流式纠错（2 条，均在 tenant_a/public 范围内）
    r1 = dev.post("/api/feedbacks", json={
        "ticket_id": seeded.ticket_dev, "expected_action": "exempt_vex",
        "reason": _vicious_reason(),
    })
    assert r1.status_code == 201
    r2 = dev.post("/api/feedbacks", json={
        "cve_id": "CVE-2022-22222", "package_name": seeded.pkg_dev,
        "original_action": "manual_review", "expected_action": "upgrade",
        "expected_fixed_version": "2.0.1", "approval_source": "triage_stream",
        "reason": "流式研判把可升级误判为转人工。",
    })
    assert r2.status_code == 201

    # sec 侧：internal_0day 工单纠错（dev 绝不可见）
    r3 = sec.post("/api/feedbacks", json={
        "ticket_id": seeded.ticket_sec, "expected_action": "mitigate",
        "reason": "0day 场景豁免依据不足，需补偿性缓解。",
    })
    assert r3.status_code == 201

    # 列表口径与导出一致
    dev_list = dev.get("/api/feedbacks").json()
    dev_ids = {it["id"] for it in dev_list["items"]}
    assert {r1.json()["id"], r2.json()["id"]} <= dev_ids
    assert r3.json()["id"] not in dev_ids
    assert dev_list["total"] == len(dev_list["items"])

    dev_export = dev.get("/api/feedbacks/export.jsonl")
    assert dev_export.status_code == 200
    assert dev_export.headers["content-type"].startswith("application/x-ndjson")
    assert dev_export.headers["content-disposition"] == (
        'attachment; filename="triage_eval_dataset.jsonl"'
    )

    lines = dev_export.text.splitlines()
    # 行数恒等于样本条数：恶意 \n / \r\n 绝不额外撑出物理行
    assert len(lines) == dev_list["total"] >= 2
    assert all(line.strip() for line in lines)
    parsed = [json.loads(line) for line in lines]
    assert {r1.json()["id"], r2.json()["id"]} <= {p["feedback_id"] for p in parsed}
    required = {
        "feedback_id", "ticket_id", "cve_id", "package_name", "original_action",
        "expected_action", "expected_fixed_version", "approval_source", "reason",
        "submitted_by", "tenant_id", "created_at",
    }
    for p in parsed:
        assert required <= set(p), p
        assert p["cve_id"] and p["original_action"] and p["expected_action"]
        assert p["approval_source"] in ("auto_approved", "human_approved", "triage_stream")
        assert p["reason"].strip()
        # dev 可见范围 = shared + 本租户（库内可能已有其他 shared 样本，不做空库假设）
        assert p["tenant_id"] in ("shared", "tenant_a")
        assert isinstance(p["created_at"], str)

    # 逐行往返：中文 / 双引号 / 真实换行完全无损
    vicious = [p for p in parsed if p["feedback_id"] == r1.json()["id"]][0]
    assert vicious["reason"] == _vicious_reason()
    assert vicious["original_action"] == "upgrade"
    assert vicious["expected_action"] == "exempt_vex"
    assert vicious["approval_source"] == "auto_approved"
    assert vicious["submitted_by"] == "dev_team_a"
    assert vicious["ticket_id"] == seeded.ticket_dev

    # sec_auditor 全局审计视角：三类样本全部可导出
    sec_export = sec.get("/api/feedbacks/export.jsonl")
    assert sec_export.status_code == 200
    sec_parsed = [json.loads(line) for line in sec_export.text.splitlines()]
    sec_ids = {p["feedback_id"] for p in sec_parsed}
    assert sec_ids >= {r1.json()["id"], r2.json()["id"], r3.json()["id"]}
    assert {p["tenant_id"] for p in sec_parsed} >= {"tenant_a", SEC_TENANT}

    # 筛选参数同样受硬过滤约束
    filtered = dev.get(
        "/api/feedbacks/export.jsonl?expected_action=exempt_vex&approval_source=auto_approved"
    )
    assert filtered.status_code == 200
    assert r1.json()["id"] in [
        json.loads(x)["feedback_id"] for x in filtered.text.splitlines()
    ]
    assert all(
        p["expected_action"] == "exempt_vex" and p["approval_source"] == "auto_approved"
        for p in (json.loads(x) for x in filtered.text.splitlines())
    )


def test_list_desc_order(db_conn, dev_token):
    """created_at DESC：同包样本按 id 倒序返回（分页前的前端列表口径）。"""
    client = _client(dev_token)
    pkg = f"day22-order-{uuid.uuid4().hex[:8]}"
    ids = []
    try:
        for i in range(3):
            resp = client.post("/api/feedbacks", json={
                "cve_id": "CVE-2022-44444", "package_name": pkg,
                "original_action": "upgrade",
                "expected_action": "manual_review" if i % 2 else "mitigate",
                "reason": f"排序与导出边界样本第 {i} 条。",
            })
            assert resp.status_code == 201
            ids.append(resp.json()["id"])
        items = client.get("/api/feedbacks").json()["items"]
        mine = [it for it in items if it["package_name"] == pkg]
        assert [it["id"] for it in mine] == list(reversed(ids))
    finally:
        db_conn.execute("DELETE FROM triage_feedbacks WHERE package_name = %s", (pkg,))


def test_empty_export_returns_200_blank_body(monkeypatch, dev_token):
    """0 条记录：200 + 空文本（合法 0 行 JSONL），响应头仍为可下载的 .jsonl 附件。

    直接打桩服务层返回空串：真实库里可能已存在符合任意筛选组合的样本，
    用「碰巧筛选不到数据」来验证空导出既脆弱又无法保证 0 行语义。
    """
    from app.api import feedbacks as feedbacks_api

    captured: dict[str, object] = {}

    def fake_export(db, scope, *, expected_action=None, approval_source=None):
        captured["expected_action"] = expected_action
        captured["approval_source"] = approval_source
        captured["scope"] = scope
        return ""

    monkeypatch.setattr(feedbacks_api.feedback_service, "export_jsonl", fake_export)
    client = _client(dev_token)
    empty = client.get(
        "/api/feedbacks/export.jsonl?expected_action=exempt_vex&approval_source=human_approved"
    )
    assert empty.status_code == 200
    assert empty.text == ""
    assert empty.headers["content-type"].startswith("application/x-ndjson")
    assert empty.headers["content-disposition"].endswith(
        'filename="triage_eval_dataset.jsonl"'
    )
    assert empty.text.splitlines() == []
    # 筛选参数原样透传到服务层，未被路由吞掉
    assert captured["expected_action"] == "exempt_vex"
    assert captured["approval_source"] == "human_approved"


def test_service_jsonl_row_contract():
    """纯函数守卫：导出行字段名与顺序严格符合评测集契约（零 DB 依赖）。"""
    from app.services.feedback import to_jsonl_lines

    rows = [{
        "id": 7, "ticket_id": 8, "vuln_id": 9, "cve_id": "CVE-2022-22222",
        "package_name": "demo", "original_action": "upgrade",
        "expected_action": "mitigate", "expected_fixed_version": None,
        "approval_source": "auto_approved", "reason": '含"引号"与\n换行的中文说明',
        "submitted_by": "dev_team_a", "tenant_id": "tenant_a",
        "classification": "public", "created_at": "2026-12-22T10:00:00+08:00",
    }]
    lines = to_jsonl_lines(rows)
    assert len(lines) == 1
    assert list(json.loads(lines[0]).keys()) == [
        "feedback_id", "ticket_id", "cve_id", "package_name", "original_action",
        "expected_action", "expected_fixed_version", "approval_source", "reason",
        "submitted_by", "tenant_id", "created_at",
    ]
    assert json.loads(lines[0])["feedback_id"] == 7
    assert "classification" not in json.loads(lines[0])


def test_feedback_never_mutates_vuln_tickets(db_conn, seeded, dev_token):
    """红线回归：提交/多次提交纠错绝不回写已生效工单（原判字段保持原值）。

    前端看板的「已纠错 (N)」由 triage_feedbacks 按 ticket_id 聚合得出，
    任何试图把纠错结论同步回 vuln_tickets 的实现都会破坏处置闭环，
    本用例逐字段锁定工单在纠错前后完全一致。
    """
    def _snapshot(ticket_id: int) -> tuple:
        return db_conn.execute(
            "SELECT cve_id, package_name, final_action, final_fixed_version, "
            "approval_source, final_rationale, vex_justification, review_comment, "
            "ticket_status, reviewer, tenant_id, classification, created_at "
            "FROM vuln_tickets WHERE id = %s",
            (ticket_id,),
        ).fetchone()

    before = _snapshot(seeded.ticket_dev)
    assert before is not None
    client = _client(dev_token)
    ids = []
    for expected_action in ("exempt_vex", "mitigate", "manual_review"):
        resp = client.post("/api/feedbacks", json={
            "ticket_id": seeded.ticket_dev,
            "expected_action": expected_action,
            "expected_fixed_version": "9.9.9",
            "reason": f"纠正为 {expected_action}，但工单原文必须保持不变。",
        })
        assert resp.status_code == 201, resp.text
        ids.append(resp.json()["id"])

    assert _snapshot(seeded.ticket_dev) == before
    # 列表接口返回同一工单的多条样本，供前端按 ticket_id 聚合出「已纠错 (N)」
    listed = client.get("/api/feedbacks").json()["items"]
    mine = [it for it in listed if it["ticket_id"] == seeded.ticket_dev]
    assert [it["id"] for it in mine] == list(reversed(ids))
    assert len(mine) == 3
    assert {it["expected_action"] for it in mine} == {
        "exempt_vex", "mitigate", "manual_review",
    }
