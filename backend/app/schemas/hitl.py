"""Day 8：HITL（人工审批）相关 Schema。

- HitlApproveRequest：POST /api/hitl/approve 入参（覆写字段为 Day 10 可编辑
  审批卡片预留；reviewer 为第 3 周 JWT 角色预留）。
- 动作枚举与 app.schemas.triage.VulnTriageResult.action 严格对齐。
"""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator

# 与 VulnTriageResult.action 完全一致的动作枚举
TRIAGE_ACTIONS = ("upgrade", "exempt_vex", "manual_review")


class HitlApproveRequest(BaseModel):
    """POST /api/hitl/approve 请求体。"""

    approval_id: str = Field(..., min_length=1, description="hitl_approvals 主键（UUID 文本）")
    decision: Literal["approved", "rejected"] = Field(
        default="approved", description="审批结论：通过 / 驳回"
    )
    reviewer: str = Field(
        default="sec_auditor", min_length=1, description="审批人（第 3 周 JWT 角色预留）"
    )
    override_action: Optional[str] = Field(
        default=None, description="覆写最终动作（Day 10 可编辑审批卡片预留）"
    )
    override_fixed_version: Optional[str] = Field(
        default=None, description="覆写最终修复版本（Day 10 可编辑审批卡片预留）"
    )
    review_comment: Optional[str] = Field(default=None, description="审批意见")

    @field_validator("override_action")
    @classmethod
    def _validate_override_action(cls, value: str | None) -> str | None:
        """覆写动作若提供，必须落在研判动作枚举内，防止脏数据入库。"""
        if value is None:
            return None
        stripped = value.strip()
        if stripped not in TRIAGE_ACTIONS:
            raise ValueError(f"override_action 仅支持 {'/'.join(TRIAGE_ACTIONS)}")
        return stripped

    @field_validator("override_fixed_version")
    @classmethod
    def _normalize_override_version(cls, value: str | None) -> str | None:
        """覆写版本去空白；空串归一为 None（回退到提案版本）。"""
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None
