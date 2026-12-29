"""Day 25：研判效能看板响应模型。

字段与 backend/db/init.sql 的四张业务表及 CHECK 枚举严格对齐；
所有计数非负，所有比率均由服务端归一到 [0, 1] 并保留四位小数。
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class ScopeMetrics(BaseModel):
    role: str
    tenant_id: str
    is_global_auditor: bool


class SbomMetrics(BaseModel):
    total_vulns: int = Field(ge=0)
    dev_only_count: int = Field(ge=0)
    runtime_direct_count: int = Field(ge=0)
    runtime_transitive_count: int = Field(ge=0)
    unknown_scope_count: int = Field(ge=0)
    denoise_rate: float = Field(ge=0.0, le=1.0)


class ProposedActionCounts(BaseModel):
    upgrade: int = Field(ge=0)
    exempt_vex: int = Field(ge=0)
    manual_review: int = Field(ge=0)


class HitlMetrics(BaseModel):
    total_approvals: int = Field(ge=0)
    pending_count: int = Field(ge=0)
    approved_count: int = Field(ge=0)
    rejected_count: int = Field(ge=0)
    resolution_rate: float = Field(ge=0.0, le=1.0)
    by_proposed_action: ProposedActionCounts


class TicketActionCounts(BaseModel):
    upgrade: int = Field(ge=0)
    exempt_vex: int = Field(ge=0)
    mitigate: int = Field(ge=0)


class TicketMetrics(BaseModel):
    total_tickets: int = Field(ge=0)
    auto_approved_count: int = Field(ge=0)
    human_approved_count: int = Field(ge=0)
    auto_approval_rate: float = Field(ge=0.0, le=1.0)
    by_action: TicketActionCounts


class ExpectedActionCounts(BaseModel):
    upgrade: int = Field(ge=0)
    exempt_vex: int = Field(ge=0)
    mitigate: int = Field(ge=0)
    manual_review: int = Field(ge=0)


class CorrectionFlow(BaseModel):
    original_action: str
    expected_action: str
    count: int = Field(ge=0)


class FeedbackMetrics(BaseModel):
    total_feedbacks: int = Field(ge=0)
    corrected_ticket_count: int = Field(ge=0)
    stream_feedback_count: int = Field(ge=0)
    ticket_misjudgment_rate: float = Field(ge=0.0, le=1.0)
    by_expected_action: ExpectedActionCounts
    top_correction_flows: list[CorrectionFlow]


class MetricsSummary(BaseModel):
    scope: ScopeMetrics
    sbom: SbomMetrics
    hitl: HitlMetrics
    tickets: TicketMetrics
    feedbacks: FeedbackMetrics
    generated_at: str
