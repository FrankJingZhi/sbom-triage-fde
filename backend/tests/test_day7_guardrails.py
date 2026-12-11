"""Day 7：确定性护栏单元测试（纯本地，不依赖 DB / LLM 网络）。

覆盖三道“刻意破坏”验收：
  1. 虚构版本拦截与重试：LLM 第 1 次吐出 99.99.99（库内不存在），
     validator 抛 ValueError 并带出真实版本列表，第 2 次修正后通过；
  2. 3 次重试全假版本：Instructor 重试耗尽后安全降级 manual_review，不崩溃；
  3. 低相似度短路：相似度 < 0.72 时 mock_llm.assert_not_called()。

运行方式（仓库根目录）：
    uv --project backend run pytest backend/tests/test_day7_guardrails.py -v
"""

from __future__ import annotations

import json
import logging
from unittest.mock import MagicMock

import instructor
import pytest
from instructor.core.exceptions import InstructorRetryException
from openai import OpenAI
from openai.types.chat import ChatCompletion, ChatCompletionMessage
from openai.types.chat.chat_completion import Choice
from pydantic import ValidationError

from app.schemas.triage import VulnTriageResult
from app.services import structured_triage, triage_guardrail
from app.services.structured_triage import run_structured_triage
from app.services.triage_guardrail import (
    LOW_SIMILARITY_THRESHOLD,
    check_version_exists,
    get_valid_versions,
    run_guarded_triage,
)

_REAL_VERSIONS = ["4.17.21", "4.17.20"]


def _payload(version: str = "4.17.21") -> dict:
    return {
        "cve_id": "CVE-2021-23337",
        "pkg_name": "lodash",
        "action": "upgrade",
        "recommended_version": version,
        "confidence": 0.9,
        "rationale": "HIGH 级命令注入漏洞，依据规范第 3.2 节升级至官方修复版本。",
        "source_parent_ids": [1],
    }


def _validation_context() -> dict:
    """离线版本校验上下文：仅 4.17.21 / 4.17.20 真实存在。"""
    return {
        "ecosystem": "npm",
        "check_version_exists": lambda eco, pkg, ver: ver in _REAL_VERSIONS,
        "get_valid_versions": lambda eco, pkg: list(_REAL_VERSIONS),
    }


def _chat_response(payload: dict) -> ChatCompletion:
    """构造 OpenAI 兼容网关的真实响应对象（content 为 JSON 字符串）。"""
    return ChatCompletion(
        id="chatcmpl-day7-test",
        object="chat.completion",
        created=0,
        model="test-model",
        choices=[
            Choice(
                index=0,
                finish_reason="stop",
                message=ChatCompletionMessage(
                    role="assistant",
                    content=json.dumps(payload, ensure_ascii=False),
                ),
            )
        ],
    )


def _mock_instructor(monkeypatch, responses: list[ChatCompletion]):
    """把 structured_triage._build_client 替换为消费固定响应序列的 mock。"""
    mock_openai = MagicMock(spec=OpenAI)
    mock_openai.chat.completions.create.side_effect = list(responses)
    client = instructor.from_openai(mock_openai, mode=instructor.Mode.JSON)
    monkeypatch.setattr(structured_triage, "_build_client", lambda: client)
    monkeypatch.setenv("LLM_MODEL", "test-model")
    return mock_openai


def _vuln() -> dict:
    return {
        "id": 1,
        "scan_id": "scan-test",
        "cve_id": "CVE-2021-23337",
        "pkg_name": "lodash",
        "installed_version": "4.17.20",
        "fixed_version": "4.17.21",
        "severity": "HIGH",
        "dep_scope": "runtime_direct",
        "pkg_path": "package.json",
    }


def _citation(similarity: float) -> dict:
    return {
        "parent_id": 1,
        "similarity": similarity,
        "doc_name": "开源组件安全处置规范",
        "section_title": "3.2 修复时限",
        "page_num": 2,
        "content_md": "HIGH 及以上级别漏洞须在 7 个自然日内升级至官方修复版本。",
        "content_preview": "HIGH 及以上级别漏洞须在 7 个自然日内升级至官方修复版本。",
        "index": 1,
    }


def _embedding_mock() -> MagicMock:
    client = MagicMock()
    client.embed_query.return_value = [0.0] * 1024
    return client


class TestOfflineVersionHelpers:
    """离线版本查询辅助函数：SQL 参数绑定与版本号清洗口径。"""

    def test_check_version_exists_true(self):
        db = MagicMock()
        db.execute.return_value.first.return_value = (1,)
        assert check_version_exists(db, "npm", "lodash", "4.17.21") is True
        params = db.execute.call_args.args[1]
        assert params == {"ecosystem": "npm", "pkg_name": "lodash", "version": "4.17.21"}

    def test_check_version_exists_false_and_normalizes_v_prefix(self):
        db = MagicMock()
        db.execute.return_value.first.return_value = None
        assert check_version_exists(db, "NPM", " lodash ", "v4.17.21") is False
        params = db.execute.call_args.args[1]
        assert params == {"ecosystem": "npm", "pkg_name": "lodash", "version": "4.17.21"}

    def test_get_valid_versions(self):
        db = MagicMock()
        db.execute.return_value.all.return_value = [("4.17.21",), ("4.17.20",)]
        assert get_valid_versions(db, "npm", "lodash") == ["4.17.21", "4.17.20"]
        params = db.execute.call_args.args[1]
        assert params["limit"] == 10


class TestSchemaOfflineValidation:
    """model_validator 离线版本硬校验：错误消息必须带出真实版本列表。"""

    def test_fake_version_raises_with_real_version_list(self):
        with pytest.raises(ValidationError) as excinfo:
            VulnTriageResult.model_validate(_payload("99.99.99"), context=_validation_context())
        message = str(excinfo.value)
        assert "99.99.99" in message
        assert "pkg_registry_index" in message
        assert "4.17.21" in message
        assert "manual_review" in message

    def test_real_version_passes(self):
        result = VulnTriageResult.model_validate(_payload("4.17.21"), context=_validation_context())
        assert result.recommended_version == "4.17.21"

    def test_no_context_keeps_day6_contract(self):
        """无校验上下文时保持 Day 6 行为：任意非空版本通过，空溯源仍拒绝。"""
        result = VulnTriageResult.model_validate(_payload("1.2.3"))
        assert result.recommended_version == "1.2.3"
        payload = _payload()
        payload["source_parent_ids"] = []
        with pytest.raises(ValidationError):
            VulnTriageResult.model_validate(payload)

    def test_guardrail_fallback_allows_empty_citations_for_manual_review_only(self):
        payload = {
            "cve_id": "CVE-2021-23337",
            "pkg_name": "lodash",
            "action": "manual_review",
            "recommended_version": None,
            "confidence": 0.0,
            "rationale": "零召回，护栏降级，请人工复核后再行研判。",
            "source_parent_ids": [],
        }
        result = VulnTriageResult.model_validate(payload, context={"guardrail_fallback": True})
        assert result.action == "manual_review"
        payload["action"] = "upgrade"
        payload["recommended_version"] = "4.17.21"
        with pytest.raises(ValidationError):
            VulnTriageResult.model_validate(payload, context={"guardrail_fallback": True})


class TestBreakFakeVersionThenRetry:
    """刻意破坏测试 1：第 1 次假版本被拦截，第 2 次修正为真实版本后通过。"""

    def test_fake_then_real_version(self, monkeypatch):
        mock_openai = _mock_instructor(
            monkeypatch,
            [_chat_response(_payload("99.99.99")), _chat_response(_payload("4.17.21"))],
        )
        retries = {"count": 0}
        result = run_structured_triage(
            "CVE-2021-23337 lodash 4.17.20 HIGH",
            "parent_id=1 HIGH 及以上级别漏洞须在 7 个自然日内升级至官方修复版本。",
            max_retries=3,
            validation_context=_validation_context(),
            retry_hook=lambda: retries.__setitem__("count", retries["count"] + 1),
        )
        assert result.recommended_version == "4.17.21"
        assert mock_openai.chat.completions.create.call_count == 2
        assert retries["count"] == 1
        # 第 2 次调用必须携带错误反馈：假版本 + 真实可用版本列表
        second_messages = json.dumps(
            mock_openai.chat.completions.create.call_args_list[1].kwargs["messages"],
            ensure_ascii=False,
        )
        assert "99.99.99" in second_messages
        assert "4.17.21" in second_messages
        assert "pkg_registry_index" in second_messages


class TestBreakRetryExhaustedDegrade:
    """刻意破坏测试 2：连续假版本耗尽重试 -> 安全降级 manual_review，不崩溃。"""

    def test_all_fake_versions_degrade_to_manual_review(self, monkeypatch, caplog):
        mock_openai = _mock_instructor(
            monkeypatch, [_chat_response(_payload("99.99.99")) for _ in range(4)]
        )
        monkeypatch.setattr(triage_guardrail, "ecosystem_for_vuln", lambda db, vuln, scope=None: "npm")
        monkeypatch.setattr(triage_guardrail, "check_version_exists", lambda db, eco, pkg, ver: False)
        monkeypatch.setattr(triage_guardrail, "get_valid_versions", lambda db, eco, pkg: ["4.17.21"])
        with caplog.at_level(logging.WARNING, logger="app.services.triage_guardrail"):
            outcome = run_guarded_triage(
                MagicMock(),
                _vuln(),
                embedding_client=_embedding_mock(),
                retriever=lambda vec, top_k, scope=None: [_citation(0.91)],
            )
        assert outcome.guardrail == "retry_exhausted"
        assert outcome.result.action == "manual_review"
        assert outcome.result.recommended_version is None
        assert outcome.llm_called is True
        assert outcome.retry_count == 3
        # max_retries=3 => 初次 + 3 次重试 = 4 次真实调用
        assert mock_openai.chat.completions.create.call_count == 4
        assert "GUARDRAIL_RETRY_EXHAUSTED" in caplog.text
        assert outcome.result.source_parent_ids == [1]

    def test_structured_triage_alone_raises_after_retries(self, monkeypatch):
        mock_openai = _mock_instructor(
            monkeypatch, [_chat_response(_payload("99.99.99")) for _ in range(4)]
        )
        with pytest.raises(InstructorRetryException):
            run_structured_triage(
                "CVE-2021-23337 lodash 4.17.20 HIGH",
                "parent_id=1 条款内容。",
                max_retries=3,
                validation_context=_validation_context(),
            )
        assert mock_openai.chat.completions.create.call_count == 4


class TestBreakLowSimilarityShortCircuit:
    """刻意破坏测试 3：相似度 < 0.72 时代码级短路，LLM 绝不被调用。"""

    def test_off_topic_question_never_calls_llm(self, caplog):
        mock_llm = MagicMock()
        with caplog.at_level(logging.WARNING, logger="app.services.triage_guardrail"):
            outcome = run_guarded_triage(
                MagicMock(),
                _vuln(),
                question="请给我一份红烧肉的菜谱",
                llm_runner=mock_llm,
                embedding_client=_embedding_mock(),
                retriever=lambda vec, top_k, scope=None: [_citation(0.31)],
            )
        mock_llm.assert_not_called()
        assert outcome.llm_called is False
        assert outcome.guardrail == "low_similarity"
        assert outcome.max_similarity == pytest.approx(0.31)
        assert outcome.result.action == "manual_review"
        assert "GUARDRAIL_LOW_SIMILARITY" in caplog.text
        assert '"threshold": 0.72' in caplog.text
        assert '"llm_called": false' in caplog.text

    def test_zero_recall_max_similarity_zero(self, caplog):
        mock_llm = MagicMock()
        with caplog.at_level(logging.WARNING, logger="app.services.triage_guardrail"):
            outcome = run_guarded_triage(
                MagicMock(),
                _vuln(),
                question="2026年世界杯冠军是谁",
                llm_runner=mock_llm,
                embedding_client=_embedding_mock(),
                retriever=lambda vec, top_k, scope=None: [],
            )
        mock_llm.assert_not_called()
        assert outcome.max_similarity == 0.0
        assert outcome.result.action == "manual_review"
        assert outcome.result.source_parent_ids == []
        assert "GUARDRAIL_LOW_SIMILARITY" in caplog.text

    def test_boundary_below_threshold_still_blocks(self):
        mock_llm = MagicMock()
        outcome = run_guarded_triage(
            MagicMock(),
            _vuln(),
            llm_runner=mock_llm,
            embedding_client=_embedding_mock(),
            retriever=lambda vec, top_k, scope=None: [_citation(LOW_SIMILARITY_THRESHOLD - 0.001)],
        )
        mock_llm.assert_not_called()
        assert outcome.result.action == "manual_review"

    def test_high_similarity_calls_llm(self, monkeypatch):
        """对照组：相似度达标时正常走 LLM，真实版本通过校验。"""
        mock_llm = MagicMock(return_value=VulnTriageResult.model_validate(_payload("4.17.21")))
        monkeypatch.setattr(triage_guardrail, "ecosystem_for_vuln", lambda db, vuln, scope=None: "npm")
        outcome = run_guarded_triage(
            MagicMock(),
            _vuln(),
            llm_runner=mock_llm,
            embedding_client=_embedding_mock(),
            retriever=lambda vec, top_k, scope=None: [_citation(0.88)],
        )
        mock_llm.assert_called_once()
        assert outcome.llm_called is True
        assert outcome.guardrail is None
        assert outcome.result.action == "upgrade"
        assert outcome.result.recommended_version == "4.17.21"
        kwargs = mock_llm.call_args.kwargs
        assert kwargs["max_retries"] == 3
        assert callable(kwargs["validation_context"]["check_version_exists"])

