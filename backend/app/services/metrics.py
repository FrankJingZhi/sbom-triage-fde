"""Day 25：研判效能聚合（仅本地 PostgreSQL，无外部网络依赖）。

权限范围只接受路由从 JWT 推导的 AccessScope。审批单与工单直接复用
hitl.py 的 fail-closed 谓词，确保看板与既有列表接口逐项对账一致。
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import AccessScope
from app.schemas.metrics import (
    CorrectionFlow,
    ExpectedActionCounts,
    FeedbackMetrics,
    HitlMetrics,
    MetricsSummary,
    ProposedActionCounts,
    SbomMetrics,
    ScopeMetrics,
    TicketActionCounts,
    TicketMetrics,
)
from app.services.hitl import _APPROVAL_SCOPE_EXISTS, _TICKET_SCOPE_EXISTS_T

_DIRECT_SCOPE_FILTER = """
      AND classification = ANY(:allowed_classifications)
      AND (CAST(:allowed_tenants AS varchar[]) IS NULL
           OR tenant_id = ANY(:allowed_tenants))
"""

_SBOM_SUMMARY_SQL = """
    SELECT COUNT(*) AS total_vulns,
           COUNT(*) FILTER (WHERE dep_scope = 'dev_only') AS dev_only_count,
           COUNT(*) FILTER (WHERE dep_scope = 'runtime_direct') AS runtime_direct_count,
           COUNT(*) FILTER (WHERE dep_scope = 'runtime_transitive') AS runtime_transitive_count,
           COUNT(*) FILTER (
               WHERE dep_scope IS NULL
                  OR dep_scope NOT IN ('runtime_direct', 'runtime_transitive', 'dev_only')
           ) AS unknown_scope_count
    FROM sbom_vulns
    WHERE TRUE
"""

_HITL_SUMMARY_SQL = """
    SELECT COUNT(*) AS total_approvals,
           COUNT(*) FILTER (WHERE status = 'pending') AS pending_count,
           COUNT(*) FILTER (WHERE status = 'approved') AS approved_count,
           COUNT(*) FILTER (WHERE status = 'rejected') AS rejected_count,
           COUNT(*) FILTER (WHERE proposed_action = 'upgrade') AS proposed_upgrade_count,
           COUNT(*) FILTER (WHERE proposed_action = 'exempt_vex') AS proposed_exempt_vex_count,
           COUNT(*) FILTER (WHERE proposed_action = 'manual_review') AS proposed_manual_review_count
    FROM hitl_approvals
    WHERE TRUE
"""

_TICKET_SUMMARY_SQL = """
    SELECT COUNT(*) AS total_tickets,
           COUNT(*) FILTER (WHERE t.approval_source = 'auto_approved') AS auto_approved_count,
           COUNT(*) FILTER (WHERE t.approval_source = 'human_approved') AS human_approved_count,
           COUNT(*) FILTER (WHERE t.final_action = 'upgrade') AS ticket_upgrade_count,
           COUNT(*) FILTER (WHERE t.final_action = 'exempt_vex') AS ticket_exempt_vex_count,
           COUNT(*) FILTER (WHERE t.final_action = 'mitigate') AS ticket_mitigate_count
    FROM vuln_tickets t
    WHERE TRUE
"""

_FEEDBACK_SUMMARY_SQL = """
    SELECT COUNT(*) AS total_feedbacks,
           COUNT(DISTINCT ticket_id) FILTER (WHERE ticket_id IS NOT NULL)
               AS corrected_ticket_count,
           COUNT(*) FILTER (WHERE approval_source = 'triage_stream')
               AS stream_feedback_count,
           COUNT(*) FILTER (WHERE expected_action = 'upgrade') AS expected_upgrade_count,
           COUNT(*) FILTER (WHERE expected_action = 'exempt_vex') AS expected_exempt_vex_count,
           COUNT(*) FILTER (WHERE expected_action = 'mitigate') AS expected_mitigate_count,
           COUNT(*) FILTER (WHERE expected_action = 'manual_review') AS expected_manual_review_count
    FROM triage_feedbacks
    WHERE TRUE
"""

_CORRECTION_FLOWS_SELECT_SQL = """
    SELECT original_action, expected_action, COUNT(*) AS count
    FROM triage_feedbacks
    WHERE TRUE
"""

_CORRECTION_FLOWS_TAIL_SQL = """
    GROUP BY original_action, expected_action
    ORDER BY count DESC, original_action, expected_action
    LIMIT :flow_limit
"""


def _rate(numerator: int, denominator: int) -> float:
    """零分母返回 0.0，并钳制异常历史数据造成的越界比率。"""
    if denominator <= 0:
        return 0.0
    return round(min(1.0, max(0.0, numerator / denominator)), 4)


def _row(db: Session, sql: str, params: dict[str, Any]) -> dict[str, Any]:
    row = db.execute(text(sql), params).mappings().first()
    if row is None:  # 无条件 COUNT 聚合恒有一行，仅防御异常驱动行为
        raise RuntimeError("效能聚合查询未返回结果行")
    return dict(row)


def get_metrics_summary(db: Session, scope: AccessScope) -> MetricsSummary:
    """聚合当前 JWT 可见范围内的 SBOM / HITL / 工单 / 纠错指标。"""
    params = scope.sql_params()
    sbom_sql = _SBOM_SUMMARY_SQL
    approval_sql = _HITL_SUMMARY_SQL
    ticket_sql = _TICKET_SUMMARY_SQL
    flows_sql = _CORRECTION_FLOWS_SELECT_SQL
    if not scope.is_global_auditor:
        sbom_sql += _DIRECT_SCOPE_FILTER
        approval_sql += _APPROVAL_SCOPE_EXISTS
        ticket_sql += _TICKET_SCOPE_EXISTS_T
        flows_sql += _DIRECT_SCOPE_FILTER
    flows_sql += _CORRECTION_FLOWS_TAIL_SQL

    sbom = _row(db, sbom_sql, params)
    hitl = _row(db, approval_sql, params)
    tickets = _row(db, ticket_sql, params)
    feedbacks = _row(db, _FEEDBACK_SUMMARY_SQL + (
        "" if scope.is_global_auditor else _DIRECT_SCOPE_FILTER
    ), params)
    flow_rows = db.execute(
        text(flows_sql), {**params, "flow_limit": 6}
    ).mappings().all()

    total_vulns = int(sbom["total_vulns"])
    dev_only_count = int(sbom["dev_only_count"])
    total_approvals = int(hitl["total_approvals"])
    approved_count = int(hitl["approved_count"])
    rejected_count = int(hitl["rejected_count"])
    total_tickets = int(tickets["total_tickets"])
    auto_approved_count = int(tickets["auto_approved_count"])
    corrected_ticket_count = int(feedbacks["corrected_ticket_count"])

    return MetricsSummary(
        scope=ScopeMetrics(
            role=scope.role,
            tenant_id=scope.tenant_id,
            is_global_auditor=scope.is_global_auditor,
        ),
        sbom=SbomMetrics(
            total_vulns=total_vulns,
            dev_only_count=dev_only_count,
            runtime_direct_count=int(sbom["runtime_direct_count"]),
            runtime_transitive_count=int(sbom["runtime_transitive_count"]),
            unknown_scope_count=int(sbom["unknown_scope_count"]),
            denoise_rate=_rate(dev_only_count, total_vulns),
        ),
        hitl=HitlMetrics(
            total_approvals=total_approvals,
            pending_count=int(hitl["pending_count"]),
            approved_count=approved_count,
            rejected_count=rejected_count,
            resolution_rate=_rate(
                approved_count + rejected_count, total_approvals
            ),
            by_proposed_action=ProposedActionCounts(
                upgrade=int(hitl["proposed_upgrade_count"]),
                exempt_vex=int(hitl["proposed_exempt_vex_count"]),
                manual_review=int(hitl["proposed_manual_review_count"]),
            ),
        ),
        tickets=TicketMetrics(
            total_tickets=total_tickets,
            auto_approved_count=auto_approved_count,
            human_approved_count=int(tickets["human_approved_count"]),
            auto_approval_rate=_rate(auto_approved_count, total_tickets),
            by_action=TicketActionCounts(
                upgrade=int(tickets["ticket_upgrade_count"]),
                exempt_vex=int(tickets["ticket_exempt_vex_count"]),
                mitigate=int(tickets["ticket_mitigate_count"]),
            ),
        ),
        feedbacks=FeedbackMetrics(
            total_feedbacks=int(feedbacks["total_feedbacks"]),
            corrected_ticket_count=corrected_ticket_count,
            stream_feedback_count=int(feedbacks["stream_feedback_count"]),
            ticket_misjudgment_rate=_rate(corrected_ticket_count, total_tickets),
            by_expected_action=ExpectedActionCounts(
                upgrade=int(feedbacks["expected_upgrade_count"]),
                exempt_vex=int(feedbacks["expected_exempt_vex_count"]),
                mitigate=int(feedbacks["expected_mitigate_count"]),
                manual_review=int(feedbacks["expected_manual_review_count"]),
            ),
            top_correction_flows=[
                CorrectionFlow(
                    original_action=str(row["original_action"]),
                    expected_action=str(row["expected_action"]),
                    count=int(row["count"]),
                )
                for row in flow_rows
            ],
        ),
        generated_at=datetime.now(timezone.utc).isoformat(
            timespec="milliseconds"
        ).replace("+00:00", "Z"),
    )
