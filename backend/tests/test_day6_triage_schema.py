"""Day 6：VulnTriageResult 强校验模型单元测试（纯 Schema 校验，不依赖 DB/LLM）。

运行方式（仓库根目录）：
    uv --project backend run pytest backend/tests/test_day6_triage_schema.py -v
或 backend/.venv/Scripts/python.exe -m pytest backend/tests/test_day6_triage_schema.py -v
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.schemas.triage import VulnTriageResult


def _valid_payload() -> dict:
    """场景 1 基线：一条完全合规的升级研判数据。"""
    return {
        "cve_id": "CVE-2021-23337",
        "pkg_name": "lodash",
        "action": "upgrade",
        "recommended_version": "4.17.21",
        "confidence": 0.92,
        "rationale": "HIGH 级命令注入漏洞，依据规范第 3.2 节须升级至官方修复版本 4.17.21。",
        "source_parent_ids": [1, 3],
    }


class TestVulnTriageResult:
    def test_valid_payload_passes(self):
        """场景 1：正常合规研判数据 -> 校验通过，字段值正确。"""
        result = VulnTriageResult(**_valid_payload())
        assert result.cve_id == "CVE-2021-23337"
        assert result.pkg_name == "lodash"
        assert result.action == "upgrade"
        assert result.recommended_version == "4.17.21"
        assert result.confidence == 0.92
        assert result.source_parent_ids == [1, 3]
        assert "4.17.21" in result.rationale

    @pytest.mark.parametrize(
        "bad_cve",
        ["CVE-21-123", "GHSA-xxxx", "cve-2021-23337", "CVE-2021-23337 ", " CVE-2021-23337"],
    )
    def test_invalid_cve_format_rejected(self, bad_cve: str):
        """场景 2：非法 CVE 格式 -> ValidationError。"""
        payload = _valid_payload()
        payload["cve_id"] = bad_cve
        with pytest.raises(ValidationError):
            VulnTriageResult(**payload)

    def test_empty_source_parent_ids_rejected(self):
        """场景 3：空溯源 ID 列表（合规溯源红线）-> ValidationError。"""
        payload = _valid_payload()
        payload["source_parent_ids"] = []
        with pytest.raises(ValidationError):
            VulnTriageResult(**payload)

    @pytest.mark.parametrize("bad_id", [0, -1])
    def test_non_positive_parent_id_rejected(self, bad_id: int):
        """场景 3 补充：溯源 ID 含非正整数 -> ValidationError。"""
        payload = _valid_payload()
        payload["source_parent_ids"] = [1, bad_id]
        with pytest.raises(ValidationError):
            VulnTriageResult(**payload)

    @pytest.mark.parametrize("bad_version", [None, "", "   "])
    def test_upgrade_without_version_rejected(self, bad_version):
        """场景 4：action=upgrade 但 recommended_version 为空 -> ValidationError。"""
        payload = _valid_payload()
        payload["recommended_version"] = bad_version
        with pytest.raises(ValidationError):
            VulnTriageResult(**payload)

    def test_invalid_action_rejected(self):
        """场景 5：非法 action 枚举值 -> ValidationError。"""
        payload = _valid_payload()
        payload["action"] = "ignore"
        with pytest.raises(ValidationError):
            VulnTriageResult(**payload)

    @pytest.mark.parametrize("bad_confidence", [-0.1, 1.5])
    def test_confidence_out_of_range_rejected(self, bad_confidence: float):
        """补充：confidence 超出 [0,1] -> ValidationError。"""
        payload = _valid_payload()
        payload["confidence"] = bad_confidence
        with pytest.raises(ValidationError):
            VulnTriageResult(**payload)

    def test_short_rationale_rejected(self):
        """补充：rationale 不足 10 个字符 -> ValidationError。"""
        payload = _valid_payload()
        payload["rationale"] = "太短"
        with pytest.raises(ValidationError):
            VulnTriageResult(**payload)

    def test_exempt_vex_without_version_passes(self):
        """补充：exempt_vex 不要求 recommended_version，依据充分即通过。"""
        payload = _valid_payload()
        payload["action"] = "exempt_vex"
        payload["recommended_version"] = None
        payload["rationale"] = "该组件为 dev_only 依赖且漏洞函数不可达，依据条款允许 VEX 豁免。"
        result = VulnTriageResult(**payload)
        assert result.action == "exempt_vex"
        assert result.recommended_version is None
