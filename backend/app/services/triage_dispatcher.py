"""Day 18 前置：统一「双轨分流器」——单条 SSE 与批量 Celery 共用的唯一落库入口。

红线（继承 Day 8 并扩展）：
  - should_require_hitl 为纯代码级确定性判断，绝不依赖 LLM 自觉；
  - 命中人工门禁：幂等写入/更新 hitl_approvals(status='pending')，
    返回 {"outcome": "pending_approval", "approval_id": ...}，绝不写 vuln_tickets；
  - 自动绿灯（LOW/MEDIUM upgrade + 离线版本校验通过 + 相似度 >= 0.72）：
    幂等写入/更新 vuln_tickets(approval_source='auto_approved', ticket_status='open')，
    返回 {"outcome": "auto_ticketed", "ticket_id": ..., "approval_source": "auto_approved"}；
  - 幂等防重：同一 (tenant_id, cve_id, package_name) 仅一条 pending 待审记录，
    同一漏洞（vuln_id 优先，回退业务键）仅一张正式工单——先查后插 + 复用更新，
    人工工单另有 Day 8 approval_id UNIQUE 数据库兜底；
  - 本模块不 commit：事务边界由调用方持有（SSE 独立会话 / Celery 单条会话 /
    审批路由单事务）。

SQL 列名与 backend/db/init.sql 严格一致，全部参数绑定。
"""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.schemas.triage import VulnTriageResult
from app.services.hitl import (
    REASON_HIGH_RISK_UPGRADE,
    REASON_VEX,
    should_require_hitl as _day8_trigger_reason,
)
from app.services.triage_guardrail import (
    LOW_SIMILARITY_THRESHOLD,
    check_version_exists,
    ecosystem_for_vuln,
)

logger = logging.getLogger(__name__)

# 新增触发原因常量（与 hitl_approvals.trigger_reason 对齐）
REASON_MANUAL_REVIEW = "manual_review_requires_approval"
REASON_LOW_CONFIDENCE = "low_confidence_requires_approval"
REASON_UNVERIFIED_VERSION = "unverified_version_requires_approval"

# 自动绿灯允许的严重级别（大写比较）
AUTO_GREEN_SEVERITIES = {"LOW", "MEDIUM"}

# 自动工单的 reviewer 标识（非人工审批，明确可审计）
AUTO_REVIEWER = "auto_green_channel"

OUTCOME_PENDING = "pending_approval"
OUTCOME_AUTO = "auto_ticketed"


def hitl_trigger_reason(
    action: str,
    severity: str | None,
    similarity_score: float | None,
    target_version_verified: bool,
) -> str | None:
    """确定性 HITL 触发判断（返回触发原因，未命中返回 None）。

    满足任一即进人工门禁：
      A. action ∈ {exempt_vex, manual_review}（VEX 豁免 / 降级人工复核）；
      B. action == upgrade 且 severity ∈ {HIGH, CRITICAL}（高危升级）；
      C. similarity_score < 0.72（低置信度，含缺失/非法值 fail-closed）；
      D. 未通过离线版本号存在性校验（upgrade 场景；其余动作视为不适用=通过）。

    自动绿灯（返回 None）仅当：action == upgrade 且 severity ∈ {LOW, MEDIUM}
    且离线版本校验通过且 similarity_score >= 0.72。

    兜底：severity 缺失时 upgrade 一律按高危处理（继承 Day 8，宁可多审）；
    未知动作一律进人工门禁（fail-closed）。
    """
    action = (action or "").strip()
    sev = str(severity or "").strip().upper()
    if action == "exempt_vex":
        return REASON_VEX
    if action == "manual_review":
        return REASON_MANUAL_REVIEW
    if action != "upgrade":
        # 未知动作：fail-closed 进人工门禁，绝不自动放行
        return REASON_MANUAL_REVIEW
    if sev in {"HIGH", "CRITICAL"} or sev == "":
        return REASON_HIGH_RISK_UPGRADE
    try:
        sim = float(similarity_score)
    except (TypeError, ValueError):
        sim = -1.0  # 相似度缺失/非法：按低置信度处理
    if sim < LOW_SIMILARITY_THRESHOLD:
        return REASON_LOW_CONFIDENCE
    if not target_version_verified:
        return REASON_UNVERIFIED_VERSION
    if sev not in AUTO_GREEN_SEVERITIES:
        # 未知严重级别：保守要求人工审批，绝不因元数据异常放行
        return REASON_HIGH_RISK_UPGRADE
    return None


def should_require_hitl(
    action: str,
    severity: str | None,
    similarity_score: float | None,
    target_version_verified: bool,
) -> bool:
    """规则判定：True 进人工门禁，False 进自动绿灯（纯函数，绝不依赖 LLM）。"""
    return hitl_trigger_reason(
        action, severity, similarity_score, target_version_verified
    ) is not None


# --- SQL（列名与 init.sql 严格一致，全部参数绑定） ---------------------------

# 幂等键：vuln_id 优先（同一漏洞行），回退 (tenant_id, cve_id, package_name)
# 业务键（兼容无 vuln_id 的历史/外部数据）。同键仅一条 pending。
_SELECT_PENDING_BY_KEY_SQL = text(
    """
    SELECT id FROM hitl_approvals
    WHERE status = 'pending'
      AND tenant_id = :tenant_id AND cve_id = :cve_id AND package_name = :package_name
      AND (vuln_id = :vuln_id OR (vuln_id IS NULL AND CAST(:vuln_id AS int) IS NULL))
    ORDER BY created_at DESC, id
    LIMIT 1
    FOR UPDATE
    """
)

_UPDATE_PENDING_SQL = text(
    """
    UPDATE hitl_approvals
    SET severity = :severity, proposed_action = :proposed_action,
        proposed_fixed_version = :proposed_fixed_version,
        trigger_reason = :trigger_reason,
        proposal_json = CAST(:proposal_json AS jsonb),
        vuln_id = COALESCE(:vuln_id, vuln_id),
        updated_at = NOW()
    WHERE id = :id AND status = 'pending'
    """
)

_INSERT_PENDING_SQL = text(
    """
    INSERT INTO hitl_approvals
        (id, cve_id, package_name, severity, proposed_action,
         proposed_fixed_version, trigger_reason, proposal_json, status,
         tenant_id, classification, vuln_id)
    VALUES
        (:id, :cve_id, :package_name, :severity, :proposed_action,
         :proposed_fixed_version, :trigger_reason, CAST(:proposal_json AS jsonb),
         'pending', :tenant_id, :classification, :vuln_id)
    RETURNING id
    """
)

_SELECT_TICKET_BY_VULN_SQL = text(
    """
    SELECT id FROM vuln_tickets
    WHERE vuln_id = :vuln_id
    ORDER BY id DESC
    LIMIT 1
    FOR UPDATE
    """
)

_SELECT_TICKET_BY_KEY_SQL = text(
    """
    SELECT id FROM vuln_tickets
    WHERE tenant_id = :tenant_id AND cve_id = :cve_id AND package_name = :package_name
    ORDER BY id DESC
    LIMIT 1
    FOR UPDATE
    """
)

_UPDATE_AUTO_TICKET_SQL = text(
    """
    UPDATE vuln_tickets
    SET final_action = :final_action, final_fixed_version = :final_fixed_version,
        vex_justification = NULL, final_rationale = :final_rationale,
        approval_source = 'auto_approved', reviewer = :reviewer,
        review_comment = :review_comment, ticket_status = 'open',
        vuln_id = COALESCE(:vuln_id, vuln_id)
    WHERE id = :id
    RETURNING id
    """
)

_INSERT_AUTO_TICKET_SQL = text(
    """
    INSERT INTO vuln_tickets
        (approval_id, cve_id, package_name, final_action, final_fixed_version,
         vex_justification, final_rationale, reviewer, review_comment,
         ticket_status, approval_source, tenant_id, classification, vuln_id)
    VALUES
        (NULL, :cve_id, :package_name, :final_action, :final_fixed_version,
         NULL, :final_rationale, :reviewer, :review_comment,
         'open', 'auto_approved', :tenant_id, :classification, :vuln_id)
    RETURNING id
    """
)


def _vuln_scope_values(vuln_meta: dict[str, Any]) -> tuple[str, str]:
    """租户/密级取自漏洞行（fetch_vuln 已带出）；缺失时 shared/public 兜底。"""
    return (
        str(vuln_meta.get("tenant_id") or "shared"),
        str(vuln_meta.get("classification") or "public"),
    )


def dispatch_triage_outcome(
    db: Session,
    *,
    triage_result: VulnTriageResult,
    vuln_meta: dict[str, Any],
    similarity_score: float,
    proposal: dict[str, Any],
    target_version_verified: bool | None = None,
    scope: Any | None = None,
) -> dict[str, Any]:
    """单一核心入口：研判结束后按确定性规则双轨分流（不 commit）。

    - similarity_score：本次研判合规召回最高相似度（outcome.max_similarity）；
    - target_version_verified：离线版本存在性校验结论；None 时本函数对
      upgrade 动作现场查 pkg_registry_index 硬校验（绝不默认放行）；
      非 upgrade 动作视为不适用（True）。

    返回：
      {"outcome": "pending_approval", "approval_id": str, "trigger_reason": str}
      {"outcome": "auto_ticketed", "ticket_id": int, "approval_source": "auto_approved"}
    """
    action = triage_result.action
    severity = str(vuln_meta.get("severity") or "")
    if action != "upgrade":
        verified = True  # 版本校验仅约束升级动作
    elif target_version_verified is None:
        ecosystem = ecosystem_for_vuln(db, vuln_meta, scope)
        verified = check_version_exists(
            db, ecosystem, triage_result.pkg_name,
            triage_result.recommended_version or "",
        )
    else:
        verified = bool(target_version_verified)

    reason = hitl_trigger_reason(action, severity, similarity_score, verified)
    tenant_id, classification = _vuln_scope_values(vuln_meta)
    key = {
        "tenant_id": tenant_id,
        "cve_id": triage_result.cve_id,
        "package_name": triage_result.pkg_name,
    }
    vuln_id = vuln_meta.get("id")

    if reason is not None:
        # --- 人工门禁：幂等写入/更新 pending，绝不写 vuln_tickets -------------
        row = db.execute(
            _SELECT_PENDING_BY_KEY_SQL, {**key, "vuln_id": vuln_id}
        ).first()
        params = {
            "severity": vuln_meta.get("severity"),
            "proposed_action": action,
            "proposed_fixed_version": triage_result.recommended_version,
            "trigger_reason": reason,
            "proposal_json": json.dumps(proposal, ensure_ascii=False),
            "vuln_id": vuln_id,
        }
        if row is not None:
            approval_id = row[0]
            db.execute(_UPDATE_PENDING_SQL, {"id": approval_id, **params})
        else:
            approval_id = str(uuid.uuid4())
            db.execute(
                _INSERT_PENDING_SQL,
                {
                    "id": approval_id,
                    "cve_id": triage_result.cve_id,
                    "package_name": triage_result.pkg_name,
                    "classification": classification,
                    **key,
                    **params,
                },
            )
        logger.info(
            "[DISPATCH] pending_approval cve_id=%s pkg=%s reason=%s approval_id=%s",
            triage_result.cve_id, triage_result.pkg_name, reason, approval_id,
        )
        return {
            "outcome": OUTCOME_PENDING,
            "approval_id": approval_id,
            "trigger_reason": reason,
        }

    # --- 自动绿灯：幂等写入/更新正式工单（auto_approved，已生效待执行） -------
    ticket_row = None
    if vuln_id is not None:
        ticket_row = db.execute(_SELECT_TICKET_BY_VULN_SQL, {"vuln_id": vuln_id}).first()
    if ticket_row is None:
        ticket_row = db.execute(_SELECT_TICKET_BY_KEY_SQL, key).first()
    ticket_params = {
        "final_action": action,
        "final_fixed_version": triage_result.recommended_version,
        "final_rationale": triage_result.rationale,
        "reviewer": AUTO_REVIEWER,
        "review_comment": (
            f"自动绿灯：{severity.upper()} 级 upgrade，离线版本校验通过，"
            f"合规召回相似度 {float(similarity_score):.4f} >= {LOW_SIMILARITY_THRESHOLD}，"
            "按双轨分流规则自动建单（approval_source=auto_approved）。"
        ),
        "vuln_id": vuln_id,
    }
    if ticket_row is not None:
        ticket_id = db.execute(
            _UPDATE_AUTO_TICKET_SQL, {"id": ticket_row[0], **ticket_params}
        ).scalar_one()
    else:
        ticket_id = db.execute(
            _INSERT_AUTO_TICKET_SQL,
            {
                "cve_id": triage_result.cve_id,
                "package_name": triage_result.pkg_name,
                "classification": classification,
                **key,
                **ticket_params,
            },
        ).scalar_one()
    logger.info(
        "[DISPATCH] auto_ticketed cve_id=%s pkg=%s ticket_id=%s",
        triage_result.cve_id, triage_result.pkg_name, ticket_id,
    )
    return {
        "outcome": OUTCOME_AUTO,
        "ticket_id": int(ticket_id),
        "approval_source": "auto_approved",
    }
