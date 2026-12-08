"""研判相关 Schema：SSE 流式接口入参 + Day 6 结构化研判强校验模型。"""

from __future__ import annotations

import re
from typing import Literal, Optional

from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator


class TriageRequest(BaseModel):
    """POST /api/v1/triage/stream 入参。

    定位规则：vuln_id 优先（精确主键），否则按 cve_id 在该 scan_id 内取
    最早一条记录；二者至少提供其一。
    """

    scan_id: str = Field(..., min_length=1, description="扫描批次标识")
    cve_id: str | None = Field(default=None, description="漏洞编号（CVE/GHSA 等）")
    vuln_id: int | None = Field(default=None, ge=1, description="sbom_vulns 主键")
    top_k: int = Field(default=5, ge=1, le=20, description="合规子块召回数量")
    question: str | None = Field(
        default=None,
        max_length=2000,
        description="人工追问（可选）：提供时优先围绕该问题作答，仍须定位到具体漏洞",
    )

    @model_validator(mode="after")
    def _require_locator(self) -> "TriageRequest":
        """vuln_id 与 cve_id 至少提供一个，否则无法定位漏洞。"""
        if self.vuln_id is None and not (self.cve_id and self.cve_id.strip()):
            raise ValueError("vuln_id 与 cve_id 至少提供一个")
        return self


# CVE 编号硬校验：大写 CVE 前缀 + 4 位年份 + 至少 4 位序号，不允许空格/小写
_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


class VulnTriageResult(BaseModel):
    """Instructor 结构化研判输出模型（Day 6）。

    LLM 输出必须逐字段通过硬校验后才可落库/下发：
      - cve_id 必须是合法 CVE 编号；
      - source_parent_ids 必须非空且全为正整数（合规溯源红线，绝不允许 []）；
      - action=upgrade 时必须给出非空 recommended_version。
    """

    cve_id: str = Field(..., description="漏洞编号，须匹配 ^CVE-\\d{4}-\\d{4,}$")
    pkg_name: str = Field(..., description="组件名（strip 后非空）")
    action: Literal["upgrade", "exempt_vex", "manual_review"] = Field(
        ..., description="研判动作：升级 / VEX 豁免 / 人工复核"
    )
    recommended_version: Optional[str] = Field(
        default=None, description="建议升级版本（action=upgrade 时必填）"
    )
    confidence: float = Field(..., ge=0.0, le=1.0, description="研判置信度 [0,1]")
    rationale: str = Field(..., description="研判依据，strip 后至少 10 个字符")
    source_parent_ids: list[int] = Field(
        ..., description="合规溯源父块 ID 列表，非空且元素均为正整数"
    )

    @field_validator("cve_id")
    @classmethod
    def _validate_cve_id(cls, value: str) -> str:
        """强制合法 CVE 编号：拒绝小写、空格、GHSA 等非法格式。"""
        if not _CVE_PATTERN.match(value):
            raise ValueError(f"非法 CVE 编号格式：{value!r}，须匹配 ^CVE-\\d{{4}}-\\d{{4,}}$")
        return value

    @field_validator("pkg_name")
    @classmethod
    def _validate_pkg_name(cls, value: str) -> str:
        """组件名 strip 后必须非空。"""
        stripped = value.strip()
        if not stripped:
            raise ValueError("pkg_name 不能为空")
        return stripped

    @field_validator("rationale")
    @classmethod
    def _validate_rationale(cls, value: str) -> str:
        """研判依据 strip 后至少 10 个字符，防止空话/占位符。"""
        stripped = value.strip()
        if len(stripped) < 10:
            raise ValueError("rationale 至少需要 10 个字符")
        return stripped

    @field_validator("source_parent_ids")
    @classmethod
    def _validate_parent_ids(cls, value: list[int]) -> list[int]:
        """溯源父块 ID 必须全部为正整数（compliance_parents.id 从 1 起）。"""
        for parent_id in value:
            if parent_id <= 0:
                raise ValueError(f"source_parent_ids 元素必须为正整数，收到 {parent_id}")
        return value

    @model_validator(mode="after")
    def _validate_cross_fields(self, info: ValidationInfo) -> "VulnTriageResult":
        """跨字段一致性校验 + Day 7 离线版本存在性硬校验。

        info.context 可选键：
          - guardrail_fallback: True 时表示确定性护栏降级输出（仅 manual_review），
            允许 source_parent_ids 为空（零召回场景）；LLM 输出绝不享受此例外。
          - ecosystem / check_version_exists / get_valid_versions：
            升级类动作的离线版本校验回调（查 pkg_registry_index）。
        """
        ctx = info.context or {}
        guardrail_fallback = bool(ctx.get("guardrail_fallback"))

        # 合规溯源红线：LLM 输出绝不允许空列表；仅护栏降级 manual_review 例外
        if not self.source_parent_ids:
            if not (guardrail_fallback and self.action == "manual_review"):
                raise ValueError("source_parent_ids 不能为空（合规溯源红线）")

        if self.action == "upgrade":
            if not (self.recommended_version and self.recommended_version.strip()):
                raise ValueError("action=upgrade 时 recommended_version 必须非空")
            check = ctx.get("check_version_exists")
            if callable(check):
                ecosystem = ctx.get("ecosystem") or "npm"
                version = self.recommended_version.strip()
                if not check(ecosystem, self.pkg_name, version):
                    get_valid = ctx.get("get_valid_versions")
                    valid_versions = (
                        get_valid(ecosystem, self.pkg_name) if callable(get_valid) else []
                    )
                    raise ValueError(
                        f"推荐版本 {version} 不存在于离线制品库 pkg_registry_index，"
                        f"请仅从以下真实可用版本中选择：{valid_versions}；"
                        f"若无可用安全版本请降级为 manual_review"
                    )
        if self.action == "exempt_vex":
            if not self.rationale.strip():
                raise ValueError("action=exempt_vex 时 rationale 不能为空")
        return self
