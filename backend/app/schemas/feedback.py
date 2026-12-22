"""Day 22：误判纠错（triage_feedbacks）请求/响应 Schema。

枚举三处严格一致（本文件 / backend/db/init.sql CHECK / 迁移脚本）：
  - 动作：upgrade / exempt_vex / mitigate / manual_review
    （比审批出口多一个 manual_review：右栏流式研判的降级结论本身就是待纠错对象）；
  - 审批来源：auto_approved / human_approved / triage_stream
    （triage_stream = 本次研判只产出结论、尚未生成正式工单）；
  - 密级：public / internal_dev / internal_0day。

红线：本 Schema 绝不包含 tenant_id / classification / submitted_by 字段——
身份与权限只来自验签 JWT（见 app.api.feedbacks），客户端伪造一律 403。
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

# 研判/处置动作枚举（与 triage_feedbacks.original_action / expected_action CHECK 一致）
FEEDBACK_ACTIONS: tuple[str, ...] = (
    "upgrade",
    "exempt_vex",
    "mitigate",
    "manual_review",
)

# 纠错样本来源（与 triage_feedbacks.approval_source CHECK 一致）
FEEDBACK_SOURCES: tuple[str, ...] = (
    "auto_approved",
    "human_approved",
    "triage_stream",
)

FeedbackAction = Literal["upgrade", "exempt_vex", "mitigate", "manual_review"]
ApprovalSource = Literal["auto_approved", "human_approved", "triage_stream"]


def _normalize_optional_str(value: str | None) -> str | None:
    """可选字符串归一：strip 后空串落 None（避免把空白写进评测集）。"""
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


class FeedbackCreateRequest(BaseModel):
    """POST /api/feedbacks 请求体。

    两种入口共用同一请求体：
      A. 工单看板纠错：传 ticket_id，cve_id / package_name / original_action
         由服务端从 vuln_tickets 行回填（客户端即便传入也以库内值为准）；
      B. 右栏流式研判纠错：不传 ticket_id，必须显式给出
         cve_id / package_name / original_action（缺项 422）。
    """

    ticket_id: Optional[int] = Field(default=None, ge=1)
    vuln_id: Optional[int] = Field(default=None, ge=1)
    cve_id: Optional[str] = Field(default=None, max_length=64)
    package_name: Optional[str] = Field(default=None, max_length=255)
    original_action: Optional[FeedbackAction] = Field(default=None)
    expected_action: FeedbackAction = Field(..., description="人工认定的正确处置")
    expected_fixed_version: Optional[str] = Field(default=None, max_length=128)
    approval_source: Optional[ApprovalSource] = Field(default=None)
    reason: str = Field(
        ..., description="误判理由（纠错样本核心字段，strip 后至少 2 个字符）"
    )

    @field_validator("cve_id", "package_name", "expected_fixed_version")
    @classmethod
    def _strip_optional(cls, value: str | None) -> str | None:
        return _normalize_optional_str(value)

    @field_validator("reason")
    @classmethod
    def _require_reason(cls, value: str) -> str:
        """理由必须实质非空：空白/单字符无法作为评测样本，直接 422。"""
        stripped = (value or "").strip()
        if len(stripped) < 2:
            raise ValueError("reason 不能为空，且至少 2 个字符")
        return stripped

    @model_validator(mode="after")
    def _require_locator_without_ticket(self) -> "FeedbackCreateRequest":
        """无 ticket_id 时必须自带漏洞定位与原判动作（否则样本无法成文）。"""
        if self.ticket_id is None:
            missing = [
                name
                for name, value in (
                    ("cve_id", self.cve_id),
                    ("package_name", self.package_name),
                    ("original_action", self.original_action),
                )
                if not value
            ]
            if missing:
                raise ValueError(
                    "未传 ticket_id 时必须提供 " + "/".join(missing)
                    + "（右栏流式研判纠错入口的必填上下文）"
                )
        return self


class FeedbackItem(BaseModel):
    """triage_feedbacks 单行（GET /api/feedbacks 列表项 / POST 回执）。"""

    id: int
    ticket_id: Optional[int] = None
    vuln_id: Optional[int] = None
    cve_id: str
    package_name: str
    original_action: str
    expected_action: str
    expected_fixed_version: Optional[str] = None
    approval_source: str
    reason: str
    submitted_by: str
    tenant_id: str
    classification: str
    created_at: datetime


class FeedbackListResponse(BaseModel):
    """GET /api/feedbacks 响应体（created_at DESC，total = 本次可见条数）。"""

    items: list[FeedbackItem]
    total: int
