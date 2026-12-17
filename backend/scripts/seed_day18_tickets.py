#!/usr/bin/env python3
"""Day 18：侧边栏插件验收用公开模拟工单补齐脚本（幂等，可重复执行）。

目的：保证本地 vuln_tickets 至少覆盖——
  - 三类处置动作：upgrade / exempt_vex / mitigate（init.sql CHECK 枚举）；
  - 两种审批来源：human_approved / auto_approved（init.sql CHECK 枚举）；
  - 多租户对比：shared / tenant_a（dev_team_a 可见）与 tenant_b（仅 sec_auditor
    全局审计可见），并含一条 internal_0day（研发角色严禁可见）。

红线：
  - 全部为公开开源组件（lodash / axios / minimist / qs / semver / moment）模拟数据，
    严禁写入任何真实企业内部数据；CVE 编号统一使用保留演示段 CVE-2099-xxxxx
    （2099 为脚本自造演示年份，避免与真实 CVE 记录混淆）。
  - 字段与 backend/db/init.sql 16 列定义严格一致：
    human_approved 工单走真实 hitl_approvals(status='approved') 关联（approval_id
    UNIQUE 兜底）；auto_approved 工单 approval_id 必须为 NULL。
  - 幂等锚点：raw_json->>'seed_tag' = 'day18-demo' 的 sbom_vulns +
    (tenant_id, cve_id, package_name) 的 vuln_tickets 先查后插；重复执行行数不变。
  - 可见性与 Day 14 口径一致：工单/审批经 vuln_id 回链 sbom_vulns 做租户/密级硬过滤，
    因此每条工单都补齐对应漏洞行（同 scan 不混密级，避免 fail-closed 误伤）。

运行方式（仓库根目录，需本机 PostgreSQL 可达）：
    uv --project backend run python backend/scripts/seed_day18_tickets.py
或  backend/.venv/bin/python backend/scripts/seed_day18_tickets.py
"""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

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

for _env_path in (REPO_ROOT / ".env", BACKEND_DIR / ".env"):
    if _env_path.is_file():
        load_dotenv(_env_path, encoding="utf-8", override=False)

from sqlalchemy import text  # noqa: E402

from app.db.session import SessionLocal  # noqa: E402

SEED_TAG = "day18-demo"

# --- 公开模拟数据规格（16 列约束内取值；动作/来源/密级枚举与 init.sql 一致） ---
# key: (cve_id, pkg_name)；scan 按租户独立，避免同 scan 混密级触发 fail-closed。
SPECS: list[dict] = [
    # ---- shared / public：dev_team_a 与 sec_auditor 均可见 ----
    dict(scan="scan-day18-shared", tenant="shared", cls="public",
         cve="CVE-2099-0001", pkg="lodash", installed="4.17.20", fixed="4.17.21",
         severity="HIGH", dep="runtime_direct",
         ticket=dict(action="upgrade", source="human_approved", reviewer="sec_auditor",
                     target="4.17.21",
                     rationale="lodash 4.17.21 修复原型污染问题；HIGH 级升级按规范 3.1 经安全审计员人工批准后生效。",
                     comment="批准升级至官方修复版本 4.17.21（公开模拟数据）。")),
    dict(scan="scan-day18-shared", tenant="shared", cls="public",
         cve="CVE-2099-0002", pkg="axios", installed="0.21.1", fixed="0.21.4",
         severity="MEDIUM", dep="runtime_direct",
         ticket=dict(action="upgrade", source="auto_approved", reviewer="auto_greenlane",
                     target="0.21.4",
                     rationale="MEDIUM 级且官方修复版本已验证存在，命中自动绿灯规则（相似度达标）自动放行。",
                     comment=None)),
    dict(scan="scan-day18-shared", tenant="shared", cls="public",
         cve="CVE-2099-0003", pkg="minimist", installed="1.2.5", fixed="1.2.6",
         severity="MEDIUM", dep="dev_only",
         ticket=dict(action="exempt_vex", source="human_approved", reviewer="sec_auditor",
                     target=None,
                     rationale="minimist 仅为 dev_only 构建工具依赖，生产构建产物不可达；VEX 豁免经安全审计员人工审批。",
                     comment="确认生产不可达，批准 VEX 豁免（公开模拟数据）。")),
    dict(scan="scan-day18-shared", tenant="shared", cls="public",
         cve="CVE-2099-0004", pkg="qs", installed="6.5.2", fixed=None,
         severity="HIGH", dep="runtime_direct",
         ticket=dict(action="mitigate", source="human_approved", reviewer="sec_auditor",
                     target=None,
                     rationale="暂无官方修复版本：在网关层限制查询串参数个数与深度，并启用请求体大小限制作补偿性缓解。",
                     comment="无补丁场景，批准补偿性缓解措施并跟踪上游修复。")),
    # ---- tenant_a / internal_dev：dev_team_a（本租户）与 sec_auditor 可见 ----
    dict(scan="scan-day18-tenant-a", tenant="tenant_a", cls="internal_dev",
         cve="CVE-2099-0005", pkg="semver", installed="7.5.1", fixed="7.5.2",
         severity="MEDIUM", dep="runtime_transitive",
         ticket=dict(action="upgrade", source="auto_approved", reviewer="auto_greenlane",
                     target="7.5.2",
                     rationale="MEDIUM 级正则拒绝服务问题，升级至官方修复版本 7.5.2，自动绿灯放行。",
                     comment=None)),
    # ---- tenant_b：其他租户对比数据，仅 sec_auditor 全局审计可见 ----
    dict(scan="scan-day18-tenant-b", tenant="tenant_b", cls="public",
         cve="CVE-2099-0006", pkg="moment", installed="2.29.1", fixed="2.29.4",
         severity="HIGH", dep="runtime_direct",
         ticket=dict(action="upgrade", source="human_approved", reviewer="sec_auditor",
                     target="2.29.4",
                     rationale="moment 路径遍历/ReDoS 问题，HIGH 级升级经人工审批（tenant_b 数据，研发角色不可见）。",
                     comment="批准升级至 2.29.4（跨租户审计对比数据）。")),
    dict(scan="scan-day18-tenant-b", tenant="tenant_b", cls="public",
         cve="CVE-2099-0007", pkg="minimist", installed="0.2.1", fixed="0.2.4",
         severity="MEDIUM", dep="runtime_transitive",
         ticket=dict(action="mitigate", source="auto_approved", reviewer="auto_greenlane",
                     target=None,
                     rationale="老版本传递依赖暂无法整体升级：CLI 入口增加参数白名单过滤作补偿性缓解（自动放行）。",
                     comment=None)),
    # ---- tenant_sec / internal_0day：仅 sec_auditor 可见（研发严禁可见） ----
    dict(scan="scan-day18-tenant-sec", tenant="tenant_sec", cls="internal_0day",
         cve="CVE-2099-0008", pkg="axios", installed="1.3.2", fixed=None,
         severity="CRITICAL", dep="runtime_direct",
         ticket=dict(action="mitigate", source="human_approved", reviewer="sec_auditor",
                     target=None,
                     rationale="审计内部演练用 0day 模拟条目：出口网关禁用受影响特性并加 WAF 规则，待官方补丁发布后升级。",
                     comment="internal_0day 模拟数据，仅审计角色可见。")),
]

SELECT_VULN_SQL = text(
    """
    SELECT id FROM sbom_vulns
    WHERE raw_json ->> 'seed_tag' = :seed_tag
      AND scan_id = :scan_id AND cve_id = :cve_id AND pkg_name = :pkg_name
    ORDER BY id LIMIT 1
    """
)
INSERT_VULN_SQL = text(
    """
    INSERT INTO sbom_vulns
        (scan_id, cve_id, pkg_name, installed_version, fixed_version, severity,
         pkg_path, dep_scope, raw_json, tenant_id, classification)
    VALUES
        (:scan_id, :cve_id, :pkg_name, :installed_version, :fixed_version, :severity,
         :pkg_path, :dep_scope, CAST(:raw_json AS jsonb), :tenant_id, :classification)
    RETURNING id
    """
)
SELECT_TICKET_SQL = text(
    """
    SELECT id FROM vuln_tickets
    WHERE tenant_id = :tenant_id AND cve_id = :cve_id AND package_name = :pkg_name
    ORDER BY id LIMIT 1
    """
)
SELECT_APPROVAL_SQL = text(
    """
    SELECT id FROM hitl_approvals
    WHERE vuln_id = :vuln_id AND status = 'approved'
    ORDER BY created_at DESC, id LIMIT 1
    """
)
INSERT_APPROVAL_SQL = text(
    """
    INSERT INTO hitl_approvals
        (id, cve_id, package_name, severity, proposed_action,
         proposed_fixed_version, trigger_reason, proposal_json, status,
         reviewer, review_comment, tenant_id, classification, vuln_id)
    VALUES
        (:id, :cve_id, :package_name, :severity, :proposed_action,
         :proposed_fixed_version, :trigger_reason, CAST(:proposal_json AS jsonb),
         'approved', :reviewer, :review_comment, :tenant_id, :classification, :vuln_id)
    RETURNING id
    """
)
INSERT_TICKET_SQL = text(
    """
    INSERT INTO vuln_tickets
        (approval_id, cve_id, package_name, final_action, final_fixed_version,
         vex_justification, final_rationale, reviewer, review_comment,
         ticket_status, approval_source, tenant_id, classification, vuln_id)
    VALUES
        (:approval_id, :cve_id, :package_name, :final_action, :final_fixed_version,
         :vex_justification, :final_rationale, :reviewer, :review_comment,
         'open', :approval_source, :tenant_id, :classification, :vuln_id)
    RETURNING id
    """
)
INSERT_REGISTRY_SQL = text(
    """
    INSERT INTO pkg_registry_index (ecosystem, pkg_name, version)
    VALUES ('npm', :pkg_name, :version)
    ON CONFLICT (ecosystem, pkg_name, version) DO NOTHING
    """
)


def ensure_vuln(db, spec: dict) -> tuple[int, bool]:
    row = db.execute(SELECT_VULN_SQL, {
        "seed_tag": SEED_TAG, "scan_id": spec["scan"],
        "cve_id": spec["cve"], "pkg_name": spec["pkg"],
    }).first()
    if row:
        return int(row[0]), False
    raw = {
        "seed_tag": SEED_TAG,
        "note": "Day 18 公开开源组件模拟数据（非真实企业内部数据）",
        "PkgIdentifier": {"PURL": f"pkg:npm/{spec['pkg']}@{spec['installed']}"},
    }
    vuln_id = db.execute(INSERT_VULN_SQL, {
        "scan_id": spec["scan"], "cve_id": spec["cve"], "pkg_name": spec["pkg"],
        "installed_version": spec["installed"], "fixed_version": spec["fixed"],
        "severity": spec["severity"],
        "pkg_path": f"package.json > {spec['pkg']}", "dep_scope": spec["dep"],
        "raw_json": json.dumps(raw, ensure_ascii=False),
        "tenant_id": spec["tenant"], "classification": spec["cls"],
    }).scalar_one()
    return int(vuln_id), True


def ensure_human_approval(db, spec: dict, vuln_id: int) -> str:
    row = db.execute(SELECT_APPROVAL_SQL, {"vuln_id": vuln_id}).first()
    if row:
        return str(row[0])
    t = spec["ticket"]
    # manual_review 提案 + 人工覆写出口（与真实审批链路语义一致）；
    # upgrade/exempt_vex 提案则使用规范触发原因。
    if t["action"] == "mitigate":
        proposed_action, trigger = "manual_review", "manual_review_requires_approval"
    elif t["action"] == "exempt_vex":
        proposed_action, trigger = "exempt_vex", "vex_exemption_requires_approval"
    else:
        proposed_action, trigger = "upgrade", "high_risk_upgrade_requires_approval"
    proposal = {
        "seed_tag": SEED_TAG,
        "vuln_meta": {
            "id": vuln_id, "scan_id": spec["scan"], "cve_id": spec["cve"],
            "pkg_name": spec["pkg"], "installed_version": spec["installed"],
            "severity": spec["severity"], "tenant_id": spec["tenant"],
            "classification": spec["cls"],
        },
        "triage_result": {
            "cve_id": spec["cve"], "pkg_name": spec["pkg"],
            "action": proposed_action,
            "recommended_version": t["target"],
            "rationale": t["rationale"],
        },
    }
    approval_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"day18-demo:{spec['cve']}:{spec['pkg']}:{spec['tenant']}"))
    db.execute(INSERT_APPROVAL_SQL, {
        "id": approval_id, "cve_id": spec["cve"], "package_name": spec["pkg"],
        "severity": spec["severity"], "proposed_action": proposed_action,
        "proposed_fixed_version": t["target"], "trigger_reason": trigger,
        "proposal_json": json.dumps(proposal, ensure_ascii=False),
        "reviewer": t["reviewer"], "review_comment": t["comment"],
        "tenant_id": spec["tenant"], "classification": spec["cls"],
        "vuln_id": vuln_id,
    })
    return approval_id


def ensure_ticket(db, spec: dict, vuln_id: int) -> tuple[int | None, bool]:
    row = db.execute(SELECT_TICKET_SQL, {
        "tenant_id": spec["tenant"], "cve_id": spec["cve"], "pkg_name": spec["pkg"],
    }).first()
    if row:
        return int(row[0]), False
    t = spec["ticket"]
    approval_id = (
        ensure_human_approval(db, spec, vuln_id)
        if t["source"] == "human_approved" else None
    )
    ticket_id = db.execute(INSERT_TICKET_SQL, {
        "approval_id": approval_id, "cve_id": spec["cve"], "package_name": spec["pkg"],
        "final_action": t["action"], "final_fixed_version": t["target"],
        "vex_justification": t["rationale"] if t["action"] == "exempt_vex" else None,
        "final_rationale": t["rationale"], "reviewer": t["reviewer"],
        "review_comment": t["comment"], "approval_source": t["source"],
        "tenant_id": spec["tenant"], "classification": spec["cls"],
        "vuln_id": vuln_id,
    }).scalar_one()
    return int(ticket_id), True


def main() -> None:
    created_vulns = created_tickets = 0
    with SessionLocal() as db, db.begin():
        for spec in SPECS:
            vuln_id, v_new = ensure_vuln(db, spec)
            created_vulns += int(v_new)
            if spec["fixed"]:
                db.execute(INSERT_REGISTRY_SQL, {"pkg_name": spec["pkg"], "version": spec["fixed"]})
            ticket_id, t_new = ensure_ticket(db, spec, vuln_id)
            created_tickets += int(t_new)
            mark = "新增" if t_new else "已存在"
            print(f"  [{mark}] {spec['cve']} {spec['pkg']} "
                  f"action={spec['ticket']['action']} source={spec['ticket']['source']} "
                  f"tenant={spec['tenant']} cls={spec['cls']} ticket_id={ticket_id}")
        rows = db.execute(text(
            """
            SELECT final_action, approval_source, count(*)
            FROM vuln_tickets GROUP BY 1, 2 ORDER BY 1, 2
            """
        )).all()
        total = db.execute(text("SELECT count(*) FROM vuln_tickets")).scalar_one()
    print(f"\n本次新增：sbom_vulns {created_vulns} 条，vuln_tickets {created_tickets} 条（幂等重跑应为 0）")
    print(f"当前 vuln_tickets 总数：{total}")
    print("动作 × 来源覆盖：")
    for action, source, cnt in rows:
        print(f"  {action:12s} × {source:15s} = {cnt}")
    actions = {r[0] for r in rows}
    sources = {r[1] for r in rows}
    missing_a = {"upgrade", "exempt_vex", "mitigate"} - actions
    missing_s = {"human_approved", "auto_approved"} - sources
    if missing_a or missing_s:
        raise SystemExit(f"覆盖不足：缺动作 {missing_a or '无'}，缺来源 {missing_s or '无'}")
    print("覆盖校验通过：三类动作 + 两种来源 + 多租户对比数据齐备。")


if __name__ == "__main__":
    main()
