"""Day 8：HITL 确定性触发判断 + 挂起入库 + 单事务审批服务。

红线：
  - should_require_hitl 为纯代码级确定性判断，绝不依赖 LLM 自觉；
  - 命中触发条件仅写 hitl_approvals(status='pending')，绝不写 vuln_tickets；
  - 审批通过才在单个 DB 事务内写 vuln_tickets；驳回绝不建单；
  - WHERE id=:id AND status='pending' + approval_id UNIQUE 双重防重复建单。

SQL 列名与 backend/db/init.sql 严格一致，全部参数绑定。
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.access import GLOBAL_AUDIT_SCOPE, AccessScope
from app.schemas.triage import VulnTriageResult

# 高危严重等级（命中 upgrade 即需人工审批）
HIGH_RISK_SEVERITIES = {"HIGH", "CRITICAL"}

# 触发原因常量（与 hitl_approvals.trigger_reason 对齐）
REASON_VEX = "vex_exemption_requires_approval"
REASON_HIGH_RISK_UPGRADE = "high_risk_upgrade_requires_approval"


def should_require_hitl(
    triage_result: VulnTriageResult, vuln_meta: dict[str, Any]
) -> str | None:
    """确定性 HITL 触发判断：返回 trigger_reason，未命中返回 None。

    条件 A：action == exempt_vex —— 任何 VEX 豁免必须人工审批；
    条件 B：action == upgrade 且 severity ∈ {HIGH, CRITICAL} —— 高危升级须审批。

    severity 优先取 vuln_meta['severity']（fetch_vuln 已从 sbom_vulns 带出，
    该列 NOT NULL）。兜底规则：若 severity 缺失/无法识别，对 upgrade 一律按
    高危处理（宁可多审，不可漏审），确保不会因元数据缺失而放行高危升级。
    """
    action = triage_result.action
    if action == "exempt_vex":
        return REASON_VEX
    if action == "upgrade":
        severity = str(vuln_meta.get("severity") or "").strip().upper()
        if severity in HIGH_RISK_SEVERITIES:
            return REASON_HIGH_RISK_UPGRADE
        if severity == "":
            # 高危兜底：severity 未知时保守要求人工审批（清晰注释，绝不放行）
            return REASON_HIGH_RISK_UPGRADE
    return None


# --- Day 14：HITL 租户/密级硬过滤 ------------------------------------------
# hitl_approvals / vuln_tickets 本身无 tenant_id / classification 列，
# 通过 approval -> proposal_json.vuln_meta.scan_id -> sbom_vulns 关联
# 租户/密级做 SQL 硬过滤（EXISTS 平铺谓词，参数全绑定）。
# 无法关联到当前用户可见漏洞的审批单/工单（含缺失 scan_id 的历史数据）
# 对非审计角色一律不可见（fail-closed）；sec_auditor 全局审计视角不过滤。
# 可见性口径与漏洞列表一致（fail-closed）：同 scan 下当前用户可见的
# 漏洞集合非空，且该 scan 下不存在任何越权漏洞（防止 shared/public 与
# sec_audit/internal_0day 混批时经审批单侧漏越权提案内容）。
# 闭环升级：新数据带 tenant_id/classification/vuln_id 列（分流器写入），
# 直接按列硬过滤；历史数据（默认 shared/public 且无 vuln_id）继续走
# Day 14 的 scan 级 EXISTS/NOT EXISTS 兜底（fail-closed 口径不变）。
_APPROVAL_SCOPE_EXISTS = """
      AND (
          (vuln_id IS NOT NULL AND EXISTS (
              SELECT 1 FROM sbom_vulns v
              WHERE v.id = hitl_approvals.vuln_id
                AND v.classification = ANY(:allowed_classifications)
                AND (CAST(:allowed_tenants AS varchar[]) IS NULL
                     OR v.tenant_id = ANY(:allowed_tenants))
          ))
          OR (vuln_id IS NULL AND EXISTS (
              SELECT 1 FROM sbom_vulns v
              WHERE v.scan_id = proposal_json -> 'vuln_meta' ->> 'scan_id'
                AND v.classification = ANY(:allowed_classifications)
                AND (CAST(:allowed_tenants AS varchar[]) IS NULL
                     OR v.tenant_id = ANY(:allowed_tenants))
          )
          AND NOT EXISTS (
              SELECT 1 FROM sbom_vulns v
              WHERE v.scan_id = proposal_json -> 'vuln_meta' ->> 'scan_id'
                AND NOT (
                    v.classification = ANY(:allowed_classifications)
                    AND (CAST(:allowed_tenants AS varchar[]) IS NULL
                         OR v.tenant_id = ANY(:allowed_tenants))
                )
          ))
      )
"""

# 闭环升级：自动工单 approval_id 为 NULL，改按 vuln_id / 自带隔离列硬过滤；
# 人工工单（历史数据）保留 Day 14 scan 级兜底（fail-closed 口径不变）。
_TICKET_SCOPE_EXISTS = """
      AND (
          (vuln_id IS NOT NULL AND EXISTS (
              SELECT 1 FROM sbom_vulns v
              WHERE v.id = vuln_tickets.vuln_id
                AND v.classification = ANY(:allowed_classifications)
                AND (CAST(:allowed_tenants AS varchar[]) IS NULL
                     OR v.tenant_id = ANY(:allowed_tenants))
          ))
          OR (vuln_id IS NULL AND approval_id IS NULL
              AND classification = ANY(:allowed_classifications)
              AND (CAST(:allowed_tenants AS varchar[]) IS NULL
                   OR tenant_id = ANY(:allowed_tenants)))
          OR (vuln_id IS NULL AND approval_id IS NOT NULL AND EXISTS (
              SELECT 1 FROM hitl_approvals a
              JOIN sbom_vulns v
                ON v.scan_id = a.proposal_json -> 'vuln_meta' ->> 'scan_id'
              WHERE a.id = vuln_tickets.approval_id
                AND v.classification = ANY(:allowed_classifications)
                AND (CAST(:allowed_tenants AS varchar[]) IS NULL
                     OR v.tenant_id = ANY(:allowed_tenants))
          )
          AND NOT EXISTS (
              SELECT 1 FROM hitl_approvals a
              JOIN sbom_vulns v
                ON v.scan_id = a.proposal_json -> 'vuln_meta' ->> 'scan_id'
              WHERE a.id = vuln_tickets.approval_id
                AND NOT (
                    v.classification = ANY(:allowed_classifications)
                    AND (CAST(:allowed_tenants AS varchar[]) IS NULL
                         OR v.tenant_id = ANY(:allowed_tenants))
                )
          ))
      )
"""


# 正式工单扁平查询（FROM vuln_tickets t + LEFT JOIN）专用：列名显式限定 t，
# 避免与 sbom_vulns v / hitl_approvals a 的同名列产生歧义。
_TICKET_SCOPE_EXISTS_T = """
      AND (
          (t.vuln_id IS NOT NULL AND EXISTS (
              SELECT 1 FROM sbom_vulns v
              WHERE v.id = t.vuln_id
                AND v.classification = ANY(:allowed_classifications)
                AND (CAST(:allowed_tenants AS varchar[]) IS NULL
                     OR v.tenant_id = ANY(:allowed_tenants))
          ))
          OR (t.vuln_id IS NULL AND t.approval_id IS NULL
              AND t.classification = ANY(:allowed_classifications)
              AND (CAST(:allowed_tenants AS varchar[]) IS NULL
                   OR t.tenant_id = ANY(:allowed_tenants)))
          OR (t.vuln_id IS NULL AND t.approval_id IS NOT NULL AND EXISTS (
              SELECT 1 FROM hitl_approvals a
              JOIN sbom_vulns v
                ON v.scan_id = a.proposal_json -> 'vuln_meta' ->> 'scan_id'
              WHERE a.id = t.approval_id
                AND v.classification = ANY(:allowed_classifications)
                AND (CAST(:allowed_tenants AS varchar[]) IS NULL
                     OR v.tenant_id = ANY(:allowed_tenants))
          )
          AND NOT EXISTS (
              SELECT 1 FROM hitl_approvals a
              JOIN sbom_vulns v
                ON v.scan_id = a.proposal_json -> 'vuln_meta' ->> 'scan_id'
              WHERE a.id = t.approval_id
                AND NOT (
                    v.classification = ANY(:allowed_classifications)
                    AND (CAST(:allowed_tenants AS varchar[]) IS NULL
                         OR v.tenant_id = ANY(:allowed_tenants))
                )
          ))
      )
"""


def _insert_scope_filter(base: str, scope_filter: str, scope: AccessScope) -> str:
    """把硬过滤谓词插入 WHERE 段末尾（ORDER BY 之前；全局审计保持原 SQL）。"""
    if scope.is_global_auditor:
        return base
    if "ORDER BY" in base:
        return base.replace("ORDER BY", scope_filter + "    ORDER BY", 1)
    return base + scope_filter


def _approval_scope_sql(base: str, scope: AccessScope) -> str:
    """审批单 SQL 按权限范围追加硬过滤（全局审计视角保持原 SQL）。"""
    return _insert_scope_filter(base, _APPROVAL_SCOPE_EXISTS, scope)


def _ticket_scope_sql(base: str, scope: AccessScope) -> str:
    """工单 SQL 按权限范围追加硬过滤（全局审计视角保持原 SQL）。"""
    return _insert_scope_filter(base, _TICKET_SCOPE_EXISTS, scope)


# --- SQL：与 backend/db/init.sql 列名严格一致，全部参数绑定 -----------------
INSERT_PENDING_SQL = text(
    """
    INSERT INTO hitl_approvals
        (id, cve_id, package_name, severity, proposed_action,
         proposed_fixed_version, trigger_reason, proposal_json, status,
         tenant_id, classification, vuln_id)
    VALUES
        (:id, :cve_id, :package_name, :severity, :proposed_action,
         :proposed_fixed_version, :trigger_reason, CAST(:proposal_json AS jsonb), 'pending',
         :tenant_id, :classification, :vuln_id)
    RETURNING id, created_at
    """
)

SELECT_APPROVAL_FOR_UPDATE_SQL = text(
    """
    SELECT id, cve_id, package_name, severity, proposed_action,
           proposed_fixed_version, trigger_reason, proposal_json, status,
           reviewer, review_comment, created_at, updated_at,
           tenant_id, classification, vuln_id
    FROM hitl_approvals
    WHERE id = :id
    FOR UPDATE
    """
)

UPDATE_APPROVAL_STATUS_SQL = text(
    """
    UPDATE hitl_approvals
    SET status = :status, reviewer = :reviewer,
        review_comment = :review_comment, updated_at = NOW()
    WHERE id = :id AND status = 'pending'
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
         'open', 'human_approved', :tenant_id, :classification, :vuln_id)
    RETURNING id, approval_id, cve_id, package_name, final_action,
              final_fixed_version, vex_justification, final_rationale,
              reviewer, review_comment, ticket_status, approval_source,
              created_at
    """
)

LIST_APPROVALS_SQL = text(
    """
    SELECT id, cve_id, package_name, severity, proposed_action,
           proposed_fixed_version, trigger_reason, proposal_json, status,
           reviewer, review_comment, created_at, updated_at,
           tenant_id, classification, vuln_id
    FROM hitl_approvals
    WHERE (CAST(:status AS text) IS NULL OR status = :status)
    ORDER BY created_at DESC, id
    """
)

LIST_TICKETS_SQL = text(
    """
    SELECT id, approval_id, cve_id, package_name, final_action,
           final_fixed_version, vex_justification, final_rationale,
           reviewer, review_comment, ticket_status, approval_source,
           tenant_id, classification, vuln_id, created_at
    FROM vuln_tickets
    ORDER BY id
    """
)


def create_pending_approval(
    db: Session,
    *,
    triage_result: VulnTriageResult,
    vuln_meta: dict[str, Any],
    trigger_reason: str,
    proposal: dict[str, Any],
) -> str:
    """仅插入 status='pending' 的挂起记录，返回字符串 approval_id。

    绝不写入 vuln_tickets。调用方负责 commit（SSE 链路内独立会话提交）。
    """
    approval_id = str(uuid.uuid4())
    db.execute(
        INSERT_PENDING_SQL,
        {
            "id": approval_id,
            "cve_id": triage_result.cve_id,
            "package_name": triage_result.pkg_name,
            "severity": vuln_meta.get("severity"),
            "proposed_action": triage_result.action,
            "proposed_fixed_version": triage_result.recommended_version,
            "trigger_reason": trigger_reason,
            "proposal_json": json.dumps(proposal, ensure_ascii=False),
            "tenant_id": str(vuln_meta.get("tenant_id") or "shared"),
            "classification": str(vuln_meta.get("classification") or "public"),
            "vuln_id": vuln_meta.get("id"),
        },
    )
    return approval_id


class ApprovalError(Exception):
    """审批业务异常：携带 HTTP 状态码与说明，由路由层转 HTTPException。"""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def approve(
    db: Session, req: Any, scope: AccessScope | None = None
) -> dict[str, Any]:
    """单事务审批：更新 hitl_approvals + （通过时）写入 vuln_tickets。

    幂等硬约束：
      - 记录不存在 -> 404；
      - status != 'pending' -> 409（防重复审批重复建单）；
      - approval_id UNIQUE 冲突 -> 409（数据库层兜底）。
    驳回仅置 rejected，绝不写 vuln_tickets。

    Day 14：scope 为服务端 JWT 推导的权限范围（HTTP 链路必传）；
    非审计角色只能审批本可见范围的挂起单，越权 IDOR 一律 404
    （不泄露记录存在性）。reviewer 由路由层强制覆写为 JWT 用户名。
    scope=None 仅供离线脚本走全局审计视角。
    """
    scope = scope or GLOBAL_AUDIT_SCOPE
    select_sql = str(SELECT_APPROVAL_FOR_UPDATE_SQL.text)
    if not scope.is_global_auditor:
        # 硬过滤谓词必须插在 FOR UPDATE 之前（SQL 语法约束）
        select_sql = select_sql.replace(
            "FOR UPDATE", _APPROVAL_SCOPE_EXISTS + "    FOR UPDATE"
        )
    row = db.execute(
        text(select_sql),
        {"id": req.approval_id, **scope.sql_params()},
    ).mappings().first()
    if row is None:
        raise ApprovalError(404, f"hitl_approvals 中不存在 approval_id={req.approval_id}")
    if row["status"] != "pending":
        raise ApprovalError(
            409, f"approval_id={req.approval_id} 当前状态为 {row['status']}，非 pending，禁止重复审批"
        )

    updated = db.execute(
        UPDATE_APPROVAL_STATUS_SQL,
        {
            "status": req.decision,
            "reviewer": req.reviewer,
            "review_comment": req.review_comment,
            "id": req.approval_id,
        },
    )
    if updated.rowcount != 1:
        # 并发下被其他事务抢先改状态：回滚并返回 409
        raise ApprovalError(409, f"approval_id={req.approval_id} 已被并发审批，禁止重复处理")

    if req.decision == "rejected":
        db.commit()
        return {
            "approval_id": req.approval_id,
            "status": "rejected",
            "ticket_id": None,
            "ticket": None,
        }

    # 通过：覆写值优先，回退到提案值。
    # 闭环升级：final_action 支持 upgrade / exempt_vex / mitigate 三条出口；
    # manual_review 待审项必须由人工显式选定出口（不允许原样批准建单）。
    final_action = req.override_action or row["proposed_action"]
    if final_action == "manual_review":
        raise ApprovalError(
            422,
            "manual_review 待审项须人工选定处置出口：override_action 取 "
            "upgrade / exempt_vex / mitigate 之一",
        )
    final_fixed_version = req.override_fixed_version or row["proposed_fixed_version"]
    if final_action == "upgrade" and not (final_fixed_version or "").strip():
        raise ApprovalError(
            422, "final_action=upgrade 时 final_target_version 必填（可人工背书版本号）"
        )
    proposal = row["proposal_json"] or {}
    if isinstance(proposal, str):
        proposal = json.loads(proposal)
    triage_result = proposal.get("triage_result") or {}
    # Day 10：VEX 豁免理由优先取人工审批备注（可编辑卡片），未填写时回退 AI rationale
    vex_justification = None
    if final_action == "exempt_vex":
        human_reason = (req.review_comment or "").strip()
        vex_justification = human_reason or triage_result.get("rationale")
    # 闭环升级：final_rationale 存放 VEX 豁免理由 / mitigate 补偿性缓解措施 /
    # 人工审批备注（mitigate 必填：无官方补丁时须写明补偿性措施）
    final_rationale = (req.review_comment or "").strip() or None
    if final_action == "exempt_vex":
        final_rationale = vex_justification
    if final_action == "mitigate" and not final_rationale:
        raise ApprovalError(
            422, "final_action=mitigate 时须填写补偿性缓解措施（review_comment）"
        )
    try:
        ticket = db.execute(
            INSERT_TICKET_SQL,
            {
                "approval_id": req.approval_id,
                "cve_id": row["cve_id"],
                "package_name": row["package_name"],
                "final_action": final_action,
                "final_fixed_version": final_fixed_version,
                "vex_justification": vex_justification,
                "final_rationale": final_rationale,
                "reviewer": req.reviewer,
                "review_comment": req.review_comment,
                "tenant_id": row["tenant_id"],
                "classification": row["classification"],
                "vuln_id": row["vuln_id"],
            },
        ).mappings().first()
    except IntegrityError as exc:
        db.rollback()
        raise ApprovalError(
            409, f"approval_id={req.approval_id} 已存在对应工单（UNIQUE 兜底），禁止重复建单"
        ) from exc
    db.commit()
    return {
        "approval_id": req.approval_id,
        "status": "approved",
        "ticket_id": ticket["id"],
        "ticket": dict(ticket),
    }


def list_approvals(
    db: Session, status: str | None, scope: AccessScope | None = None
) -> list[dict[str, Any]]:
    """列出 hitl_approvals（status=None 时返回全部）。

    Day 14：非审计角色按租户/密级硬过滤（经 scan_id 关联 sbom_vulns），
    绝不暴露越权审批单（含 proposal_json 中的 internal_0day 引用）。
    """
    scope = scope or GLOBAL_AUDIT_SCOPE
    rows = db.execute(
        text(_approval_scope_sql(str(LIST_APPROVALS_SQL.text), scope)),
        {"status": status, **scope.sql_params()},
    ).mappings().all()
    return [dict(row) for row in rows]


def list_tickets(
    db: Session, scope: AccessScope | None = None
) -> list[dict[str, Any]]:
    """列出 vuln_tickets 已入库工单（Day 14：同样按可见范围硬过滤）。"""
    scope = scope or GLOBAL_AUDIT_SCOPE
    rows = db.execute(
        text(_ticket_scope_sql(str(LIST_TICKETS_SQL.text), scope)),
        scope.sql_params(),
    ).mappings().all()
    return [dict(row) for row in rows]


# --- 闭环升级：正式工单结果页统一数据源（GET /api/tickets） -------------------
# 扁平字段契约：id / tenant_id / cve_id / pkg_name / installed_version /
# action / target_version / rationale / approval_source / approved_by / created_at
# installed_version 经 vuln_id 回链 sbom_vulns（历史工单回退 proposal_json）。
LIST_FORMAL_TICKETS_SQL = text(
    """
    SELECT t.id, t.tenant_id, t.cve_id,
           t.package_name AS pkg_name,
           COALESCE(v.installed_version,
                   a.proposal_json -> 'vuln_meta' ->> 'installed_version') AS installed_version,
           t.final_action AS action,
           t.final_fixed_version AS target_version,
           COALESCE(t.final_rationale, t.vex_justification, t.review_comment) AS rationale,
           t.approval_source,
           t.reviewer AS approved_by,
           t.created_at
    FROM vuln_tickets t
    LEFT JOIN sbom_vulns v ON v.id = t.vuln_id
    LEFT JOIN hitl_approvals a ON a.id = t.approval_id
    WHERE (CAST(:action AS text) IS NULL OR t.final_action = :action)
      AND (CAST(:approval_source AS text) IS NULL OR t.approval_source = :approval_source)
    ORDER BY t.created_at DESC, t.id DESC
    """
)


def list_formal_tickets(
    db: Session,
    scope: AccessScope | None = None,
    action: str | None = None,
    approval_source: str | None = None,
) -> list[dict[str, Any]]:
    """正式工单查询（created_at DESC；action / approval_source 可选筛选）。

    租户/密级硬过滤与 Day 14 同口径（_TICKET_SCOPE_EXISTS，表别名 t 展开）。
    """
    scope = scope or GLOBAL_AUDIT_SCOPE
    base = str(LIST_FORMAL_TICKETS_SQL.text)
    sql = base if scope.is_global_auditor else base.replace(
        "ORDER BY", _TICKET_SCOPE_EXISTS_T + "    ORDER BY", 1
    )
    rows = db.execute(
        text(sql),
        {"action": action, "approval_source": approval_source, **scope.sql_params()},
    ).mappings().all()
    return [dict(row) for row in rows]
