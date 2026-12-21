"""Day 21 重构：研判领域观察者（业务层零感知 Langfuse 的关注点分离封装）。

设计目标（类前端 Sentry 封装）：
  - 业务文件只写 `with SseTriageObserver(...) as obs:` /
    `with BatchTriageObserver(...) as obs:` 与单行语义事件
    （record_retrieval / record_llm_attempt / record_version_check /
    record_dispatch / record_denoise / item_scope / record_triage_outcome）；
  - 所有 Span/Generation 生命周期、响应时延、Day 13 脱敏、Token/费用
    估算、metadata 拼装、Fail-Open 异常吞吐全部内聚在本目录；
  - Trace 名称（triage.sse.single / triage.batch.celery）与 Span 树结构稳定；
    非流式延迟字段统一为 response_latency_ms，验收脚本同步使用同一口径。

Fail-Open 双保险：langfuse_client 内部已吞异常；观察者所有公开方法再包
一层 _safe 守卫，任何观测故障（含替身/monkeypatch 场景）绝不外溢业务。
"""

from __future__ import annotations

import asyncio
import functools
import json
import logging
import os
import time
from contextlib import contextmanager
from typing import Any, Iterator

from app.observability import langfuse_client as lf

logger = logging.getLogger(__name__)


def _safe(method):
    """观测方法统一 Fail-Open 守卫：吞掉一切异常，返回 None。"""

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        try:
            return method(self, *args, **kwargs)
        except Exception:  # noqa: BLE001 —— 观测绝不影响业务
            logger.debug(
                "[OBSERVER] %s 失败（已忽略）", method.__name__, exc_info=True
            )
            return None

    return wrapper


def _summary_fields(summary: dict[str, Any] | None) -> dict[str, Any]:
    """从 usage/cost 汇总中提取标准字段（非 None 才写入，与初版一致）。"""
    summary = summary or {}
    return {
        k: summary.get(k)
        for k in (
            "total_input_tokens", "total_output_tokens",
            "total_cost_usd", "avg_response_latency_ms", "usage_estimated",
        )
        if summary.get(k) is not None
    }


# =============================================================================
# LLM attempt 观察者：替代原 LLMTraceCollector 的业务侧句柄
# =============================================================================

class LlmAttemptObserver:
    """一次结构化研判的 LLM 过程观察者（Instructor hooks 的语义适配层）。

    由 guarded_triage 创建（obs.llm_attempts()），透传给默认 runner 的
    trace_collector kwarg；hooks 回调仅做语义转发，Generation/响应时延/usage/
    版本校验 Span 的全部细节都在本类与 langfuse_client 内。
    """

    def __init__(
        self, parent: Any, *, model: str = "", sanitizer: Any | None = None
    ) -> None:
        self._impl = lf.LLMTraceCollector(parent, model=model, sanitizer=sanitizer)

    # -- Instructor hooks（名字与 runner 挂载契约一致） -----------------------

    @_safe
    def on_completion_kwargs(self, **kwargs: Any) -> None:
        self._impl.on_completion_kwargs(**kwargs)

    @_safe
    def on_completion_response(self, response: Any) -> None:
        self._impl.on_completion_response(response)

    @_safe
    def on_parse_error(self, error: Exception, **hook_kwargs: Any) -> None:
        self._impl.on_parse_error(error, **hook_kwargs)

    @_safe
    def finalize(self, *, final_result: Any = None) -> dict[str, Any]:
        return self._impl.finalize(final_result=final_result)


# =============================================================================
# SSE 单条研判观察者
# =============================================================================

class SseTriageObserver:
    """单条 SSE 研判的领域观察者（同步 with / 异步 async with 均可）。

    用法（业务层）：
        async with SseTriageObserver(vuln=..., top_k=..., question=...,
                                     tenant_id=..., username=..., chaos_mode=...) as obs:
            ...
            obs.record_triage_outcome(outcome)
            obs.record_dispatch(dispatch)

    退出语义（__exit__/__aexit__ 内聚处理）：
      - asyncio.CancelledError / GeneratorExit -> aborted=True；
      - 其他异常 -> error=True；
      - 正常收口 -> 按 dispatch/outcome 推导 final_action；
      - 闭合 triage_dispatch Span 并更新 Trace 终态；FastAPI 长驻进程不做
        逐请求 flush，由 SDK 每秒批量上报，进程关停时统一冲刷。
    """

    def __init__(
        self,
        *,
        vuln: dict[str, Any],
        top_k: int,
        question: str | None = None,
        tenant_id: str | None = None,
        username: str | None = None,
        chaos_mode: str | None = None,
    ) -> None:
        self._vuln = vuln
        self._tenant_id = str(tenant_id or vuln.get("tenant_id") or "shared")
        self._started = time.perf_counter()
        self._outcome: Any | None = None
        self._dispatch: dict[str, Any] | None = None
        self._aborted = False
        self._error = False
        self._dispatch_error = False
        self._finalized = False
        self._first_result_ms: float | None = None
        # Trace 作用域脱敏器（请求级私有 + 锁）：生命周期 = 本 Trace，
        # 显式传参给 lf 出口与护栏链路，跨 asyncio.to_thread 传实例。
        self._sanitizer = self._new_sanitizer()
        self._trace = lf.start_trace(
            name="triage.sse.single",
            user_id=username or "unknown",
            session_id=f"{self._tenant_id}:{vuln.get('cve_id')}",
            tags=["sse", self._tenant_id],
            input={
                "cve_id": vuln.get("cve_id"),
                "pkg_name": vuln.get("pkg_name"),
                "installed_version": vuln.get("installed_version"),
                "severity": vuln.get("severity"),
                "dep_scope": vuln.get("dep_scope"),
                "top_k": top_k,
                "question": question,
            },
            metadata={"channel": "sse_structured", "chaos_mode": chaos_mode},
            sanitizer=self._sanitizer,
        )

    @staticmethod
    def _new_sanitizer() -> Any:
        """创建 Trace 作用域脱敏器；失败返回 None（出口退化为临时实例）。"""
        try:
            return lf.TraceSanitizer()
        except Exception:  # noqa: BLE001 —— Fail-Open
            logger.debug("[OBSERVER] Sanitizer 创建失败（降级临时实例）", exc_info=True)
            return None

    # -- 业务语义事件（全部单行调用、Fail-Open） ------------------------------

    @_safe
    def mark_first_result(self) -> None:
        """triage_result 首次下发前的时延（不含无业务意义的 meta 帧）。"""
        if self._first_result_ms is None:
            self._first_result_ms = round(
                (time.perf_counter() - self._started) * 1000, 3
            )

    @_safe
    def record_triage_outcome(self, outcome: Any) -> None:
        """护栏研判产出（含 trace_summary / guardrail / max_similarity）。"""
        self._outcome = outcome

    @_safe
    def record_dispatch(self, dispatch: dict[str, Any]) -> None:
        """双轨分流器输出（outcome / ticket_id / approval_id / trigger_reason）。"""
        self._dispatch = dispatch

    @_safe
    def record_dispatch_error(self) -> None:
        self._dispatch_error = True

    @_safe
    def record_error(self) -> None:
        self._error = True

    @_safe
    def mark_aborted(self) -> None:
        """客户端断开（断连探测命中）语义标记。"""
        self._aborted = True

    def llm_attempts(self) -> LlmAttemptObserver:
        """护栏/runner 链路的 LLM 过程观察者（Generation/响应时延/版本校验）。"""
        return LlmAttemptObserver(
            self._trace, model=os.getenv("LLM_MODEL", ""), sanitizer=self._sanitizer
        )

    def guarded_observer(self) -> "GuardedRunObserver":
        """run_guarded_triage 的观测句柄（vector_retrieval + LLM attempts）。"""
        return GuardedRunObserver(self._trace, self._sanitizer)

    # -- 生命周期 -------------------------------------------------------------

    def __enter__(self) -> "SseTriageObserver":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self._absorb_exception(exc_type)
        self._finalize_once()
        self._release()
        return False  # 绝不吞业务异常

    async def __aenter__(self) -> "SseTriageObserver":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        self._absorb_exception(exc_type)
        self._finalize_once()
        self._release()
        return False

    def _finalize_once(self) -> None:
        """幂等终态：晚到调用不得把 aborted/error 改回成功。"""
        if self._finalized:
            return
        self._finalized = True
        self._close()

    @_safe
    def _release(self) -> None:
        """回收顺序：停写 -> finalize -> 清映射释放。

        Trace 句柄换成 NoOp，晚到事件安全丢弃（不再写已定稿的 Trace）。
        """
        self._trace = lf.NoOpTrace()
        if self._sanitizer is not None:
            self._sanitizer.close()
            self._sanitizer = None

    def _absorb_exception(self, exc_type: Any) -> None:
        if exc_type is None:
            return
        if issubclass(exc_type, (asyncio.CancelledError, GeneratorExit)):
            self._aborted = True
        else:
            self._error = True

    def _final_action(self) -> str:
        """final_action 优先级：error > aborted > 分流结果 > 结果动作 > aborted。"""
        if self._error:
            return "error"
        if self._aborted:
            return "aborted"
        if self._dispatch is not None:
            return self._dispatch.get("outcome")
        if self._dispatch_error:
            return "error"
        if self._outcome is not None:
            return self._outcome.result.action
        return "aborted"

    @_safe
    def _close(self) -> None:
        """闭合 triage_dispatch Span，并写入 Trace 终态与首结果时延。"""
        outcome, dispatch = self._outcome, self._dispatch
        final_action = self._final_action()

        if dispatch is not None or outcome is not None:
            dispatch_meta = {
                "final_action": final_action,
                "outcome": (dispatch or {}).get("outcome"),
                "ticket_id": (dispatch or {}).get("ticket_id"),
                "approval_id": (dispatch or {}).get("approval_id"),
                "trigger_reason": (dispatch or {}).get("trigger_reason"),
                "guardrail": getattr(outcome, "guardrail", None),
                "max_similarity": (
                    round(outcome.max_similarity, 6) if outcome is not None else None
                ),
            }
            span = lf.start_span(
                self._trace, name="triage_dispatch",
                sanitizer=self._sanitizer, metadata=dispatch_meta,
            )
            lf.safe_end(span, output=dispatch_meta, sanitizer=self._sanitizer)

        summary = getattr(outcome, "trace_summary", None) or {}
        lf.safe_update(
            self._trace,
            sanitizer=self._sanitizer,
            tags=["sse", self._tenant_id, str(final_action)],
            output={
                "final_action": final_action,
                "outcome": (dispatch or {}).get("outcome"),
                "ticket_id": (dispatch or {}).get("ticket_id"),
                "approval_id": (dispatch or {}).get("approval_id"),
                "action": getattr(getattr(outcome, "result", None), "action", None),
                "aborted": bool(self._aborted),
            },
            metadata={
                "aborted": bool(self._aborted),
                "error": bool(self._error),
                "elapsed_ms": int((time.perf_counter() - self._started) * 1000),
                "final_action": final_action,
                "llm_called": getattr(outcome, "llm_called", None),
                "degraded": getattr(outcome, "degraded", None),
                "retry_count": getattr(outcome, "retry_count", None),
                # 用户看到首个研判结果的时延，而非静态 meta 帧时延
                "sse_first_result_ms": self._first_result_ms,
                **_summary_fields(summary),
            },
        )


# =============================================================================
# 护栏链路观察者（run_guarded_triage 内部使用）
# =============================================================================

class GuardedRunObserver:
    """run_guarded_triage 的观测句柄：vector_retrieval + LLM attempt 树。

    业务侧只见 record_retrieval(...) / llm_attempts()；Span 字段拼装、
    阈值/耗时/相似度 metadata 全部在这里。
    """

    def __init__(self, parent: Any, sanitizer: Any | None = None) -> None:
        self._parent = parent
        self._sanitizer = sanitizer
        self._retrieval_started = time.perf_counter()
        self._retrieval_started_dt = lf.utcnow()

    @_safe
    def record_retrieval(
        self,
        *,
        query: str,
        top_k: int,
        threshold: float,
        citations: list[dict[str, Any]],
        max_similarity: float,
    ) -> None:
        """向量检索完成事件（Embedding + pgvector 全程耗时在此结算）。"""
        low_similarity = max_similarity < threshold
        span = lf.start_span(
            self._parent, name="vector_retrieval",
            sanitizer=self._sanitizer,
            start_time=self._retrieval_started_dt,
            input={"query": query, "top_k": top_k},
            metadata={"threshold": threshold, "top_k": top_k},
        )
        lf.safe_end(
            span,
            output={
                "recalled_parent_count": len(citations),
                "top_similarity": round(max_similarity, 6),
                "threshold": threshold,
                "low_similarity_intercept": low_similarity,
            },
            metadata={
                "elapsed_ms": round(
                    (time.perf_counter() - self._retrieval_started) * 1000, 3
                ),
                "top_k": top_k,
                "top_similarity": round(max_similarity, 6),
                "threshold": threshold,
                "recalled_parent_count": len(citations),
                "manual_review_on_low_similarity": low_similarity,
            },
            sanitizer=self._sanitizer,
        )

    def llm_attempts(self) -> LlmAttemptObserver:
        return LlmAttemptObserver(
            self._parent, model=os.getenv("LLM_MODEL", ""), sanitizer=self._sanitizer
        )


# =============================================================================
# Celery 批量研判观察者
# =============================================================================

class BatchItemObserver:
    """单条漏洞的观测句柄（vuln_item_triage Span 的语义包装）。"""

    def __init__(self, batch: "BatchTriageObserver", item: Any, index: int) -> None:
        self._batch = batch
        self._item = item if isinstance(item, dict) else {}
        self._started = time.perf_counter()
        self._summary: dict[str, Any] | None = None
        self._sanitizer = batch._sanitizer
        data = self._item
        self._span = lf.start_span(
            batch._trace,
            name="vuln_item_triage",
            sanitizer=self._sanitizer,
            input={
                "index": index,
                "cve_id": data.get("cve_id"),
                "pkg_name": data.get("pkg_name"),
                "dep_scope": data.get("dep_scope"),
                "mode": batch._mode,
            },
            metadata={"index": index, "mode": batch._mode},
        )

    @property
    def span(self) -> Any:
        """底层 Span 句柄（仅供 guarded_observer 挂载子树，业务不直接操作）。"""
        return self._span

    def guarded_observer(self) -> GuardedRunObserver:
        return GuardedRunObserver(self._span, self._sanitizer)

    @_safe
    def record_triage_outcome(self, outcome: Any) -> None:
        """real 模式护栏产出：吸收 trace_summary（token/cost/响应时延）。"""
        self._summary = getattr(outcome, "trace_summary", None)

    @_safe
    def record_mock_llm(self, record: dict[str, Any]) -> None:
        """mock 模式模拟 Generation（mock_mode=True + 确定性 token/cost）。"""
        result = record.get("triage_result") or {}
        item = self._item
        input_text = (
            f"mock 漏洞上下文：{item.get('cve_id')} {item.get('pkg_name')} "
            f"{item.get('installed_version')} severity={item.get('severity')} "
            f"dep_scope={item.get('dep_scope')}"
        )
        output_text = json.dumps(result, ensure_ascii=False)
        uc = lf.estimate_usage_and_cost(
            None, None, input_text=input_text, output_text=output_text
        )
        now = lf.utcnow()
        gen = lf.start_generation(
            self._span,
            name="llm_triage_attempt_1",
            sanitizer=self._sanitizer,
            model=os.getenv("LLM_MODEL", "") or "mock-llm",
            input=input_text,
            start_time=now,
            metadata={"mock_mode": True},
        )
        response_latency_ms = 5.0  # mock 固定模拟整体响应时延（确定性）
        lf.safe_end(
            gen,
            sanitizer=self._sanitizer,
            end_time=now,
            output=output_text,
            usage=lf.usage_payload(uc),
            metadata={
                **uc["metadata"], "mock_mode": True,
                "response_latency_ms": response_latency_ms, "attempt": 1,
                "response_latency_semantics": "mock_fixed_delay",
            },
        )
        self._summary = {
            "total_input_tokens": uc["usage_details"]["input"],
            "total_output_tokens": uc["usage_details"]["output"],
            "total_cost_usd": uc["cost_details"]["total"],
            "avg_response_latency_ms": response_latency_ms,
            "usage_estimated": True,
            "mock_mode": True,
        }

    @_safe
    def mark_worker_shutdown(self) -> None:
        """Worker 温关停：本条 Span 以 WARNING 收尾（非业务失败）。"""
        lf.safe_end(
            self._span, sanitizer=self._sanitizer,
            level="WARNING", status_message="worker shutdown",
        )
        self._span = lf.NoOpSpan()  # 防止 close 重复闭合

    @_safe
    def close(self, record: dict[str, Any]) -> None:
        """闭合 vuln_item_triage 并把本条 usage/cost/响应时延汇入批次。"""
        record = record or {}
        summary = self._summary or {}
        meta = {
            "cve_id": record.get("cve_id"),
            "pkg_name": record.get("pkg_name"),
            "dep_scope": record.get("dep_scope"),
            "status": record.get("status"),
            "outcome": record.get("outcome") or (
                "ignored_dev" if record.get("status") == "skipped_dev_only" else None
            ),
            "retry_count": record.get("retry_count"),
            "guardrail": record.get("guardrail"),
            "elapsed_ms": round((time.perf_counter() - self._started) * 1000, 3),
            "mock_mode": record.get("mode") == "mock",
            **_summary_fields(summary),
        }
        lf.safe_end(
            self._span,
            sanitizer=self._sanitizer,
            output={
                "status": record.get("status"),
                "outcome": meta["outcome"],
                "action": (record.get("triage_result") or {}).get("action"),
                "ticket_id": record.get("ticket_id"),
                "approval_id": record.get("approval_id"),
            },
            metadata=meta,
            level="ERROR" if record.get("status") == "failed" else "DEFAULT",
            status_message=record.get("error"),
        )
        self._batch._accumulate(summary)


class BatchTriageObserver:
    """Celery 批量研判的领域观察者（batch / upload 两任务共用）。

    用法（业务层）：
        with BatchTriageObserver(task_id=..., tenant_id=..., role=...,
                                 mode=..., total=..., batch_id=...) as obs:
            ...
            with obs.item_scope(raw_item, index) as item_obs:
                record = ...          # 业务研判
                item_obs.close(record)
            obs.record_denoise(total_vulns=..., ignored_dev_count=..., triaged_count=...)
            obs.set_counters(auto_ticketed=..., pending_approval=..., failed=...)

    退出语义：异常 -> status=FAILED（Worker 关停类异常 -> INTERRUPTED）；
    自动汇总 denoise_compression_rate / 双轨计数 / 总 Token/费用 / 平均
    整体响应时延到 Trace 顶层 metadata，并 flush_langfuse()。
    """

    def __init__(
        self,
        *,
        task_id: str,
        tenant_id: str,
        role: str,
        mode: str,
        total: int = 0,
        batch_id: str | None = None,
        filename: str | None = None,
    ) -> None:
        self._mode = mode
        self._tenant_id = tenant_id
        self._total = total
        self._status = "COMPLETED"
        self._auto_ticketed = 0
        self._pending_approval = 0
        self._ignored_dev = 0
        self._failed = 0
        self._denoise: dict[str, Any] | None = None
        self._denoise_started = time.perf_counter()
        self._denoise_span: Any | None = None
        self._totals = {
            "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0,
            "response_latencies": [],
        }
        self._finalized = False
        # Trace 作用域脱敏器：Celery 任务边界显式创建，try/finally 释放，
        # 严禁跨任务/进程复用（Day 13 请求级隔离红线）
        self._sanitizer = SseTriageObserver._new_sanitizer()
        batch_mode = os.getenv("BATCH_TRIAGE_MODE", "").strip() or mode
        self._batch_mode = batch_mode
        if filename is not None:
            trace_input: dict[str, Any] = {"filename": filename, "mode": mode, "source": "upload"}
        else:
            trace_input = {"batch_id": batch_id, "total": total, "mode": mode}
        self._trace = lf.start_trace(
            name="triage.batch.celery",
            user_id=f"celery:{role}",
            session_id=task_id,
            tags=["celery_batch", tenant_id, batch_mode],
            input=trace_input,
            metadata={"task_id": task_id, "role": role, "batch_mode": batch_mode},
            sanitizer=self._sanitizer,
        )
        if filename is not None:
            # upload 任务：解析 + 去噪是真实阶段，开 Span 计时
            self._denoise_span = lf.start_span(
                self._trace, name="sbom_parse_and_denoise",
                sanitizer=self._sanitizer, input={"filename": filename},
            )

    # -- 业务语义事件 ---------------------------------------------------------

    @contextmanager
    def item_scope(self, item: Any, index: int) -> Iterator[BatchItemObserver]:
        """逐条漏洞观测上下文（Span 创建/异常兜底内聚，业务只见 record/close）。"""
        item_obs = BatchItemObserver(self, item, index)
        try:
            yield item_obs
        except BaseException as exc:
            # Worker 关停类异常：WARNING 收尾；其余异常路径由业务
            # _failure_record + close 正常闭合（此处仅兜底未 close 的 Span）
            if isinstance(exc, (KeyboardInterrupt, SystemExit)) or (
                type(exc).__name__ in ("WorkerTerminate", "WorkerShutdown")
            ):
                item_obs.mark_worker_shutdown()
            raise

    @_safe
    def record_denoise(
        self, *, total_vulns: int, ignored_dev_count: int, triaged_count: int
    ) -> None:
        """解析/去噪阶段完成事件（含 denoise_compression_rate）。"""
        rate = round(ignored_dev_count / total_vulns, 6) if total_vulns else 0.0
        payload = {
            "total_vulns": total_vulns,
            "ignored_dev_count": ignored_dev_count,
            "triaged_count": triaged_count,
            "denoise_compression_rate": rate,
        }
        self._denoise = payload
        self._total = total_vulns
        self._ignored_dev = ignored_dev_count
        if self._denoise_span is not None:
            lf.safe_end(
                self._denoise_span,
                sanitizer=self._sanitizer,
                output=payload,
                metadata={
                    "elapsed_ms": round(
                        (time.perf_counter() - self._denoise_started) * 1000, 3
                    ),
                    **payload,
                },
            )
            self._denoise_span = None
        else:
            # batch 任务无独立解析阶段：按最终计数补记全景 Span（与初版一致）
            span = lf.start_span(
                self._trace, name="sbom_parse_and_denoise",
                sanitizer=self._sanitizer, metadata=payload,
            )
            lf.safe_end(span, output=payload, sanitizer=self._sanitizer)

    @_safe
    def set_counters(
        self,
        *,
        auto_ticketed: int | None = None,
        pending_approval: int | None = None,
        ignored_dev: int | None = None,
        failed: int | None = None,
        total: int | None = None,
    ) -> None:
        """任务收尾前同步业务计数器（Trace 顶层双轨统计事实源）。"""
        if auto_ticketed is not None:
            self._auto_ticketed = auto_ticketed
        if pending_approval is not None:
            self._pending_approval = pending_approval
        if ignored_dev is not None:
            self._ignored_dev = ignored_dev
        if failed is not None:
            self._failed = failed
        if total is not None:
            self._total = total

    @_safe
    def set_status(self, status: str) -> None:
        """业务终态覆写（INTERRUPTED / FAILED；默认 COMPLETED）。"""
        self._status = status

    def _accumulate(self, summary: dict[str, Any]) -> None:
        try:
            self._totals["input_tokens"] += summary.get("total_input_tokens", 0)
            self._totals["output_tokens"] += summary.get("total_output_tokens", 0)
            self._totals["cost_usd"] += summary.get("total_cost_usd", 0.0)
            if summary.get("avg_response_latency_ms") is not None:
                self._totals["response_latencies"].append(
                    summary["avg_response_latency_ms"]
                )
        except Exception:  # noqa: BLE001 —— Fail-Open
            logger.debug("[OBSERVER] 批次累计失败（已忽略）", exc_info=True)

    # -- 生命周期 -------------------------------------------------------------

    def __enter__(self) -> "BatchTriageObserver":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None:
            if issubclass(exc_type, (KeyboardInterrupt, SystemExit)) or (
                exc_type.__name__ in ("WorkerTerminate", "WorkerShutdown")
            ):
                self._status = "INTERRUPTED"
            else:
                self._status = "FAILED"
        # finalize_once：幂等，晚到调用不得覆写已定稿的终态
        if not self._finalized:
            self._finalized = True
            self._close()
        lf.flush_langfuse()  # 有界：超时也保证 Worker 退出
        self._release()
        return False  # 绝不吞业务异常

    @_safe
    def _release(self) -> None:
        """回收顺序：停写 -> finalize -> 有界 flush -> 清映射释放。"""
        self._trace = lf.NoOpTrace()
        if self._sanitizer is not None:
            self._sanitizer.close()
            self._sanitizer = None

    @_safe
    def _close(self) -> None:
        if self._denoise_span is not None:
            lf.safe_end(
                self._denoise_span, sanitizer=self._sanitizer,
                level="WARNING", status_message=self._status,
            )
            self._denoise_span = None
        total = self._total
        compression = round(self._ignored_dev / total, 6) if total else 0.0
        response_latencies = self._totals["response_latencies"]
        lf.safe_update(
            self._trace,
            sanitizer=self._sanitizer,
            tags=["celery_batch", self._tenant_id, self._batch_mode, self._status.lower()],
            output={
                "status": self._status,
                "total": total,
                "auto_ticketed_count": self._auto_ticketed,
                "pending_approval_count": self._pending_approval,
                "ignored_dev_count": self._ignored_dev,
                "failed_count": self._failed,
            },
            metadata={
                "denoise_compression_rate": compression,
                "auto_ticketed_count": self._auto_ticketed,
                "pending_approval_count": self._pending_approval,
                "ignored_dev_count": self._ignored_dev,
                "failed_count": self._failed,
                "total_input_tokens": self._totals["input_tokens"],
                "total_output_tokens": self._totals["output_tokens"],
                "total_cost_usd": round(self._totals["cost_usd"], 8),
                "avg_response_latency_ms": (
                    round(sum(response_latencies) / len(response_latencies), 3)
                    if response_latencies else None
                ),
                "batch_mode": self._batch_mode,
            },
        )
