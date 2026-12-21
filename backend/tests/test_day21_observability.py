"""Day 21：观测脱敏、延迟口径与故障降级的纯本地回归测试。"""

from __future__ import annotations

import asyncio
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.core.sanitizer import RequestSanitizer
from app.observability import langfuse_client as lf
from app.observability.triage_observer import BatchTriageObserver, SseTriageObserver
from app.schemas.triage import VulnTriageResult
from app.services import triage as triage_service
from app.services import triage_guardrail, triage_sse
from app.services.triage_guardrail import GuardedTriageOutcome

FAKE_AKSK = "AKIAIOSFODNN7EXAMPLE"
FAKE_GIT = "git@git.corp.local:sec/billing.git"
FAKE_IP = "10.24.8.15:9000"

_VULN = {
    "id": 1,
    "scan_id": "scan-day21-test",
    "cve_id": "CVE-2026-21001",
    "pkg_name": "day21-test-pkg",
    "installed_version": "1.0.0",
    "fixed_version": "2.0.0",
    "severity": "HIGH",
    "dep_scope": "runtime_direct",
    "pkg_path": "package.json",
}


class RecordingObservation:
    def __init__(self, client, kind: str, name: str, kwargs: dict):
        self.client = client
        self.kind = kind
        self.name = name
        self.kwargs = kwargs
        self.updates: list[dict] = []
        self.ends: list[dict] = []
        self.children: list[RecordingObservation] = []

    def _child(self, kind: str, name: str, kwargs: dict):
        child = RecordingObservation(self.client, kind, name, kwargs)
        self.children.append(child)
        self.client.observations.append(child)
        return child

    def span(self, *, name: str, **kwargs):
        return self._child("SPAN", name, kwargs)

    def generation(self, *, name: str, **kwargs):
        return self._child("GENERATION", name, kwargs)

    def update(self, **kwargs) -> None:
        self.updates.append(kwargs)

    def end(self, **kwargs) -> None:
        self.ends.append(kwargs)


class RecordingClient:
    def __init__(self) -> None:
        self.traces: list[RecordingObservation] = []
        self.observations: list[RecordingObservation] = []

    def trace(self, **kwargs):
        trace = RecordingObservation(self, "TRACE", kwargs.get("name", ""), kwargs)
        self.traces.append(trace)
        return trace

    def dump(self) -> str:
        return json.dumps(
            {
                "traces": [
                    {"kwargs": t.kwargs, "updates": t.updates, "ends": t.ends}
                    for t in self.traces
                ],
                "observations": [
                    {"kwargs": o.kwargs, "updates": o.updates, "ends": o.ends}
                    for o in self.observations
                ],
            },
            ensure_ascii=False,
            default=str,
        )


def test_trace_payloads_sanitize_values_metadata_and_dict_keys(monkeypatch):
    client = RecordingClient()
    monkeypatch.setattr(lf, "get_langfuse", lambda: client)
    sanitizer = lf.TraceSanitizer()

    trace = lf.start_trace(
        name="triage.test",
        input={"question": f"检查 {FAKE_IP}，密钥 {FAKE_AKSK}"},
        metadata={FAKE_IP: {"repo": FAKE_GIT}},
        sanitizer=sanitizer,
    )
    span = lf.start_span(
        trace,
        name="vector_retrieval",
        sanitizer=sanitizer,
        metadata={f"node={FAKE_IP}": FAKE_AKSK},
    )
    lf.safe_update(
        trace,
        sanitizer=sanitizer,
        status_message=f"访问 {FAKE_IP} 失败",
    )
    lf.safe_end(span, sanitizer=sanitizer, output={FAKE_IP: FAKE_GIT})

    assert set(trace.kwargs["metadata"]) == {"__IP_1__"}
    assert set(span.kwargs["metadata"]) == {"node=__IP_1__"}
    blob = client.dump()
    for secret in (FAKE_AKSK, FAKE_GIT, FAKE_IP, "git.corp.local"):
        assert secret not in blob
    assert "__AKSK_1__" in blob
    assert "__GIT_1__" in blob


def test_sanitize_failure_is_fail_closed_without_raw_fallback(monkeypatch):
    client = RecordingClient()
    monkeypatch.setattr(lf, "get_langfuse", lambda: client)

    class BrokenSanitizer:
        def mask(self, _payload):
            raise RuntimeError("broken sanitizer")

    raw = f"node={FAKE_IP} key={FAKE_AKSK}"
    trace = lf.start_trace(
        name="triage.fail_closed",
        input=raw,
        metadata={"raw": raw},
        sanitizer=BrokenSanitizer(),
    )
    span = lf.start_span(
        trace,
        name="span",
        sanitizer=BrokenSanitizer(),
        status_message=raw,
    )

    assert trace.kwargs["input"] == lf.SANITIZE_FAILED_DROPPED
    assert trace.kwargs["metadata"] == lf.SANITIZE_FAILED_DROPPED
    assert span.kwargs["status_message"] == lf.SANITIZE_FAILED_DROPPED
    assert FAKE_IP not in client.dump()
    assert FAKE_AKSK not in client.dump()


def test_client_exceptions_never_escape_into_business(monkeypatch):
    class ExplodingClient:
        def trace(self, **_kwargs):
            raise RuntimeError("langfuse unavailable")

    class ExplodingObservation:
        def update(self, **_kwargs):
            raise RuntimeError("update failed")

        def end(self, **_kwargs):
            raise RuntimeError("end failed")

    monkeypatch.setattr(lf, "get_langfuse", lambda: ExplodingClient())
    assert isinstance(lf.start_trace(name="explode"), lf.NoOpTrace)
    lf.safe_update(ExplodingObservation(), metadata={"x": 1})
    lf.safe_end(ExplodingObservation(), output={"x": 1})

    business = []
    with SseTriageObserver(vuln=_VULN, top_k=5):
        business.append("triage-completed")
    assert business == ["triage-completed"]


def test_collector_finalize_is_idempotent_and_uses_response_latency(monkeypatch):
    monkeypatch.setenv("LLM_INPUT_COST_PER_1M", "1.413")
    monkeypatch.setenv("LLM_OUTPUT_COST_PER_1M", "4.24")
    client = RecordingClient()
    parent = RecordingObservation(client, "TRACE", "test", {})
    collector = lf.LLMTraceCollector(
        parent, model="qwen4-max", sanitizer=lf.TraceSanitizer()
    )
    collector.on_completion_kwargs(
        model="qwen4-max",
        messages=[{"role": "user", "content": "请研判"}],
        temperature=0.2,
    )
    collector.on_completion_response(
        SimpleNamespace(
            usage=SimpleNamespace(prompt_tokens=100, completion_tokens=20),
            choices=[SimpleNamespace(message=SimpleNamespace(content='{"ok":true}'))],
        )
    )

    first = collector.finalize()
    second = collector.finalize()

    assert second == first
    assert len(parent.children) == 1
    generation = parent.children[0]
    assert len(generation.ends) == 1
    end_kwargs = generation.ends[0]
    assert "completion_start_time" not in end_kwargs
    metadata = end_kwargs["metadata"]
    assert metadata["response_latency_ms"] >= 0
    assert "ttft_ms" not in metadata
    assert first["avg_response_latency_ms"] == metadata["response_latency_ms"]
    # 100 * 1.413 / 1M + 20 * 4.24 / 1M = 0.0002261 USD
    assert first["total_cost_usd"] == pytest.approx(0.0002261)


def test_trace_sanitizers_are_isolated_across_concurrent_tenants():
    barrier = threading.Barrier(2)

    def worker(ip: str, aksk: str):
        sanitizer = lf.TraceSanitizer()
        barrier.wait(timeout=5)
        first = sanitizer.mask({ip: {"credential": aksk}})
        second = sanitizer.mask({"repeated": ip, "credential": aksk})
        return first, second

    with ThreadPoolExecutor(max_workers=2) as pool:
        future_a = pool.submit(worker, "10.10.0.1", "AKIAIOSFODNN7EXAMPLE")
        future_b = pool.submit(worker, "10.20.0.2", "LTAI5tFakeAliyunKey123456")
        a_first, a_second = future_a.result(timeout=5)
        b_first, b_second = future_b.result(timeout=5)

    assert a_first == {"__IP_1__": {"credential": "__AKSK_1__"}}
    assert b_first == {"__IP_1__": {"credential": "__AKSK_1__"}}
    assert a_second == {"repeated": "__IP_1__", "credential": "__AKSK_1__"}
    assert b_second == {"repeated": "__IP_1__", "credential": "__AKSK_1__"}
    # 相同占位符属于两套独立映射，绝不代表跨租户是同一资产。
    assert "10.20.0.2" not in json.dumps(a_first)
    assert "10.10.0.1" not in json.dumps(b_first)


def test_guarded_embedding_sanitizes_question_with_request_mapping():
    embedding = MagicMock()
    embedding.embed_query.return_value = [0.0] * 1024
    sanitizer = RequestSanitizer()
    question = f"节点 {FAKE_IP} 使用密钥 {FAKE_AKSK}，是否符合处置规范？"

    outcome = triage_guardrail.run_guarded_triage(
        MagicMock(),
        _VULN,
        question,
        embedding_client=embedding,
        retriever=lambda *_args: [],
        sanitizer=sanitizer,
    )

    sent = embedding.embed_query.call_args.args[0]
    assert FAKE_IP not in sent and FAKE_AKSK not in sent
    assert sanitizer.desanitize(sent) == question
    # 后续 Prompt 再处理同一追问时复用已有编号，不生成第二张业务映射。
    assert sanitizer.sanitize(question) == sent
    assert outcome.llm_called is False


def test_free_text_embedding_sanitizes_combined_query(monkeypatch):
    embedding = MagicMock()
    embedding.embed_query.return_value = [0.0] * 1024
    monkeypatch.setattr(triage_service, "get_embedding_client", lambda: embedding)
    monkeypatch.setattr(triage_service, "retrieve_citations", lambda *_args: [])
    sanitizer = RequestSanitizer()
    question = f"请检查 {FAKE_IP} 与 {FAKE_AKSK}"

    async def collect():
        return [
            frame
            async for frame in triage_service._stream_triage_frames(
                _VULN, 5, question, None, sanitizer=sanitizer
            )
        ]

    frames = asyncio.run(collect())
    raw_query = triage_service.build_query(_VULN, question)
    sent = embedding.embed_query.call_args.args[0]
    assert FAKE_IP not in sent and FAKE_AKSK not in sent
    assert sanitizer.desanitize(sent) == raw_query
    assert any(frame.startswith("event: done") for frame in frames)


class RecordingSseObserver:
    def __init__(self, events: list[str]) -> None:
        self.events = events

    def guarded_observer(self):
        return None

    def record_triage_outcome(self, _outcome) -> None:
        pass

    def record_error(self) -> None:
        pass

    def record_dispatch(self, _dispatch) -> None:
        pass

    def record_dispatch_error(self) -> None:
        pass

    def mark_first_result(self) -> None:
        self.events.append("mark_first_result")


def test_sse_first_result_is_marked_at_triage_result_not_meta(monkeypatch):
    result = VulnTriageResult(
        cve_id=_VULN["cve_id"],
        pkg_name=_VULN["pkg_name"],
        action="upgrade",
        recommended_version="2.0.0",
        confidence=0.9,
        rationale="符合模拟合规条款，应升级到已验证的安全版本。",
        source_parent_ids=[1],
    )
    outcome = GuardedTriageOutcome(
        result=result,
        llm_called=True,
        max_similarity=0.9,
        guardrail=None,
        citations=[],
        trace_summary={},
    )
    monkeypatch.setattr(triage_sse, "_run_guarded_sync", lambda *_args: outcome)
    monkeypatch.setattr(
        triage_sse,
        "_dispatch_sync",
        lambda *_args: {
            "outcome": "auto_ticketed",
            "ticket_id": "ticket-test",
            "approval_source": "auto",
            "trigger_reason": None,
        },
    )
    events: list[str] = []

    async def collect():
        async for frame in triage_sse._stream_structured_frames(
            _VULN, 5, None, None, obs=RecordingSseObserver(events)
        ):
            event_name = frame.split("\n", 1)[0].removeprefix("event: ").strip()
            events.append(f"frame:{event_name}")

    asyncio.run(collect())
    marker = events.index("mark_first_result")
    assert events[marker:marker + 2] == ["mark_first_result", "frame:triage_result"]
    assert events.index("frame:meta") < marker


def test_sse_does_not_flush_per_request_but_celery_still_does(monkeypatch):
    client = RecordingClient()
    flush = MagicMock()
    monkeypatch.setattr(lf, "get_langfuse", lambda: client)
    monkeypatch.setattr(lf, "flush_langfuse", flush)

    async def run_sse():
        async with SseTriageObserver(vuln=_VULN, top_k=5) as observer:
            observer.mark_first_result()

    asyncio.run(run_sse())
    flush.assert_not_called()
    trace_meta = client.traces[-1].updates[-1]["metadata"]
    assert trace_meta["sse_first_result_ms"] >= 0
    assert "sse_first_event_ms" not in trace_meta

    with BatchTriageObserver(
        task_id="task-test", tenant_id="tenant-test", role="sec_auditor", mode="mock"
    ):
        pass
    flush.assert_called_once_with()
