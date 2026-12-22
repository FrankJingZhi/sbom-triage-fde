"""Day 22：误判纠错入库 + .jsonl 评测集导出服务层。

红线：
  - submitted_by / tenant_id / classification 全部由服务端裁决（JWT + 库内工单/
    漏洞行继承），绝不取请求体传入值；
  - 读取与导出一律走 resolve_access_scope 硬过滤（SQL 层收敛，不做内存二次过滤），
    越权 ticket_id / vuln_id 一律按「不存在」处理返回 404（不泄露存在性）；
  - 评测集每行必须是合法 JSON：reason 含中文/双引号/真实换行时由 json.dumps
    转义（\\n 两字符），绝不产生额外物理换行破坏 JSONL 行结构。

SQL 列名与 backend/db/init.sql 严格一致，全部参数绑定。
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import AccessScope
# 工单可见性口径复用 Day 14 闭环的唯一事实源（含 scan 级历史数据兜底），
# 避免同一张 vuln_tickets 出现两套宽严不一的过滤规则。
from app.services.hitl import _TICKET_SCOPE_EXISTS_T

SELECT_TICKET_FOR_FEEDBACK_SQL = text(
    """
    SELECT id, cve_id, package_name, final_action, approval_source,
           tenant_id, classification, vuln_id
    FROM vuln_tickets t
    WHERE t.id = :id
    """
)

SELECT_VULN_SCOPE_SQL = text(
    """
    SELECT id, tenant_id, classification
    FROM sbom_vulns
    WHERE id = :vuln_id
      AND classification = ANY(:allowed_classifications)
      AND (CAST(:allowed_tenants AS varchar[]) IS NULL
           OR tenant_id = ANY(:allowed_tenants))
    """
)

INSERT_FEEDBACK_SQL = text(
    """
    INSERT INTO triage_feedbacks
        (ticket_id, vuln_id, cve_id, package_name, original_action,
         expected_action, expected_fixed_version, approval_source, reason,
         submitted_by, tenant_id, classification)
    VALUES
        (:ticket_id, :vuln_id, :cve_id, :package_name, :original_action,
         :expected_action, :expected_fixed_version, :approval_source, :reason,
         :submitted_by, :tenant_id, :classification)
    RETURNING id, ticket_id, vuln_id, cve_id, package_name, original_action,
              expected_action, expected_fixed_version, approval_source, reason,
              submitted_by, tenant_id, classification, created_at
    """
)

LIST_FEEDBACKS_SQL = text(
    """
    SELECT id, ticket_id, vuln_id, cve_id, package_name, original_action,
           expected_action, expected_fixed_version, approval_source, reason,
           submitted_by, tenant_id, classification, created_at
    FROM triage_feedbacks
    WHERE (CAST(:expected_action AS text) IS NULL
           OR expected_action = :expected_action)
      AND (CAST(:approval_source AS text) IS NULL
           OR approval_source = :approval_source)
    ORDER BY created_at DESC, id DESC
    """
)

# triage_feedbacks 自带隔离列（入库时由服务端裁决写入），直接按列硬过滤；
# 与 GET /api/tickets 的工单可见性口径同源，工单纠错样本不会跨租户泄漏。
_FEEDBACK_SCOPE_EXISTS = """
      AND classification = ANY(:allowed_classifications)
      AND (CAST(:allowed_tenants AS varchar[]) IS NULL
           OR tenant_id = ANY(:allowed_tenants))
"""


class FeedbackError(Exception):
    """纠错业务异常：携带 HTTP 状态码与说明，由路由层转 HTTPException。"""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _visible_ticket(db: Session, ticket_id: int, scope: AccessScope) -> dict[str, Any]:
    """按权限范围取工单行；越权/不存在统一 404（不泄露记录存在性）。"""
    sql = str(SELECT_TICKET_FOR_FEEDBACK_SQL.text)
    params: dict[str, Any] = {"id": ticket_id}
    if not scope.is_global_auditor:
        # 谓词以 AND 起首，直接追加在 WHERE 之后即可
        sql = sql + _TICKET_SCOPE_EXISTS_T
        params.update(scope.sql_params())
    row = db.execute(text(sql), params).mappings().first()
    if row is None:
        raise FeedbackError(404, f"可见范围内不存在工单 ticket_id={ticket_id}")
    return dict(row)


def _vuln_scope_row(db: Session, vuln_id: int, scope: AccessScope) -> dict[str, Any]:
    """按权限范围校验 vuln_id 归属；越权/不存在统一 404。"""
    params: dict[str, Any] = {"vuln_id": vuln_id}
    # 全局审计视角下 allowed_tenants 为 NULL / 密级为全枚举，谓词天然恒真，
    # 因此统一绑定范围参数即可，无需按角色分叉 SQL
    params.update(scope.sql_params())
    row = db.execute(SELECT_VULN_SCOPE_SQL, params).mappings().first()
    if row is None:
        raise FeedbackError(404, f"可见范围内不存在漏洞 vuln_id={vuln_id}")
    return dict(row)


def create_feedback(
    db: Session,
    req: Any,
    *,
    scope: AccessScope,
    submitted_by: str,
    default_tenant_id: str,
) -> dict[str, Any]:
    """落库一条误判纠错（201 由路由层负责）。

    入口 A（req.ticket_id 非空）：从工单行回填 cve_id / package_name /
    original_action(=final_action) / approval_source / tenant_id /
    classification / vuln_id，客户端同名字段一律被库内值覆盖。
    入口 B（无 ticket_id）：校验三要素必填（Schema 层已挡），
    隔离字段取工单无关的漏洞行或当前用户默认范围。
    """
    ticket_id = req.ticket_id
    vuln_id = req.vuln_id
    reason = req.reason
    expected_action = req.expected_action
    expected_fixed_version = req.expected_fixed_version

    if ticket_id is not None:
        ticket = _visible_ticket(db, ticket_id, scope)
        cve_id = ticket["cve_id"]
        package_name = ticket["package_name"]
        original_action = ticket["final_action"]
        approval_source = ticket["approval_source"]
        tenant_id = ticket["tenant_id"]
        classification = ticket["classification"]
        # 工单回链优先，未传时继承工单自身的漏洞回链
        vuln_id = vuln_id if vuln_id is not None else ticket["vuln_id"]
    else:
        cve_id = req.cve_id
        package_name = req.package_name
        original_action = req.original_action
        approval_source = req.approval_source or "triage_stream"
        if vuln_id is not None:
            vuln_row = _vuln_scope_row(db, vuln_id, scope)
            tenant_id = vuln_row["tenant_id"]
            classification = vuln_row["classification"]
        else:
            # 无漏洞回链时落到当前用户自己的租户（sec_auditor 的权限范围租户为
            # 通配 '*'，不能作为写入值，故这里取 JWT 的 tenant_id 而非 scope）
            tenant_id = default_tenant_id
            classification = "public"

    row = db.execute(
        INSERT_FEEDBACK_SQL,
        {
            "ticket_id": ticket_id,
            "vuln_id": vuln_id,
            "cve_id": cve_id,
            "package_name": package_name,
            "original_action": original_action,
            "expected_action": expected_action,
            "expected_fixed_version": expected_fixed_version,
            "approval_source": approval_source,
            "reason": reason,
            "submitted_by": submitted_by,
            "tenant_id": tenant_id,
            "classification": classification,
        },
    ).mappings().first()
    db.commit()
    return dict(row)


def list_feedbacks(
    db: Session,
    scope: AccessScope,
    *,
    expected_action: str | None = None,
    approval_source: str | None = None,
) -> list[dict[str, Any]]:
    """纠错样本列表（created_at DESC，SQL 层租户/密级硬过滤）。"""
    base = str(LIST_FEEDBACKS_SQL.text)
    sql = base if scope.is_global_auditor else base.replace(
        "ORDER BY", _FEEDBACK_SCOPE_EXISTS + "    ORDER BY", 1
    )
    rows = db.execute(
        text(sql),
        {
            "expected_action": expected_action,
            "approval_source": approval_source,
            **scope.sql_params(),
        },
    ).mappings().all()
    return [dict(row) for row in rows]


def _iso(value: Any) -> Any:
    """时间字段序列化为 ISO8601 字符串（JSONL 不能携带 datetime 对象）。"""
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def to_jsonl_lines(items: list[dict[str, Any]]) -> list[str]:
    """把纠错行转成评测集样本行（每行一个 JSON 对象，不含结尾换行）。

    字段顺序即评测集契约顺序；ensure_ascii=False 保留中文可读性，
    reason 内的双引号/真实换行由 json.dumps 转义为 \\\" / \\n，
    保证按 splitlines() 切分后逐行 json.loads 全部合法。
    """
    lines: list[str] = []
    for item in items:
        sample = {
            "feedback_id": item["id"],
            "ticket_id": item["ticket_id"],
            "cve_id": item["cve_id"],
            "package_name": item["package_name"],
            "original_action": item["original_action"],
            "expected_action": item["expected_action"],
            "expected_fixed_version": item["expected_fixed_version"],
            "approval_source": item["approval_source"],
            "reason": item["reason"],
            "submitted_by": item["submitted_by"],
            "tenant_id": item["tenant_id"],
            "created_at": _iso(item["created_at"]),
        }
        lines.append(json.dumps(sample, ensure_ascii=False))
    return lines


def export_jsonl(
    db: Session,
    scope: AccessScope,
    *,
    expected_action: str | None = None,
    approval_source: str | None = None,
) -> str:
    """导出 .jsonl 文本（0 条记录 -> 空字符串，仍是合法的 0 行 JSONL）。"""
    items = list_feedbacks(
        db, scope, expected_action=expected_action, approval_source=approval_source
    )
    lines = to_jsonl_lines(items)
    if not lines:
        return ""
    return "".join(line + "\n" for line in lines)
