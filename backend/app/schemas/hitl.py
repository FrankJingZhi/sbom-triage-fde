"""Day 8：HITL（人工审批）相关 Schema。

- HitlApproveRequest：POST /api/hitl/approve 入参（覆写字段为 Day 10 可编辑
  审批卡片预留；reviewer 为第 3 周 JWT 角色预留）。
- 动作枚举与 app.schemas.triage.VulnTriageResult.action 严格对齐。
"""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

# 研判动作枚举（与 VulnTriageResult.action 一致）
TRIAGE_ACTIONS = ("upgrade", "exempt_vex", "manual_review")
# 闭环升级：审批覆写出口枚举——人工批准只允许这三条正式处置出口
# （mitigate = 无官方补丁时的补偿性缓解措施；manual_review 不是处置出口）
APPROVAL_FINAL_ACTIONS = ("upgrade", "exempt_vex", "mitigate")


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
    # 闭环升级：字面别名入参（与 override_* 等价，final_* 优先；Day 10 契约不变）
    final_action: Optional[str] = Field(
        default=None, description="覆写最终动作：upgrade/exempt_vex/mitigate"
    )
    final_target_version: Optional[str] = Field(
        default=None, description="覆写最终目标版本（upgrade 时必填，可人工背书）"
    )
    final_rationale: Optional[str] = Field(
        default=None, description="VEX 豁免理由 / mitigate 补偿性缓解措施"
    )

    @model_validator(mode="after")
    def _merge_final_aliases(self) -> "HitlApproveRequest":
        """final_* 别名归一到既有覆写字段（显式提供时优先于 override_*）。"""
        if self.final_action is not None:
            self.override_action = self.final_action
        if self.final_target_version is not None:
            self.override_fixed_version = self.final_target_version
        if self.final_rationale is not None and self.final_rationale.strip():
            self.review_comment = self.final_rationale
        return self

    @field_validator("final_action")
    @classmethod
    def _validate_final_action(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if stripped not in APPROVAL_FINAL_ACTIONS:
            raise ValueError(f"final_action 仅支持 {'/'.join(APPROVAL_FINAL_ACTIONS)}")
        return stripped

    @field_validator("override_action")
    @classmethod
    def _validate_override_action(cls, value: str | None) -> str | None:
        """覆写动作若提供，必须落在研判动作枚举内，防止脏数据入库。"""
        if value is None:
            return None
        stripped = value.strip()
        if stripped not in APPROVAL_FINAL_ACTIONS:
            raise ValueError(f"override_action 仅支持 {'/'.join(APPROVAL_FINAL_ACTIONS)}")
        return stripped

    @field_validator("override_fixed_version")
    @classmethod
    def _normalize_override_version(cls, value: str | None) -> str | None:
        """覆写版本去空白；空串归一为 None（回退到提案版本）。"""
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None
