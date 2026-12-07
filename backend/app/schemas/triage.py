"""SSE 流式研判接口的入参 Schema。"""

from __future__ import annotations

from pydantic import BaseModel, Field, model_validator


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
