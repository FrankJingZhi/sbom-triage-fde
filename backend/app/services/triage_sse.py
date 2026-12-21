"""Day 8：结构化护栏 SSE 研判链路（在 Day 7 护栏之后做确定性 HITL 挂起）。

与既有 free-text 流（app.services.triage.stream_triage）并行存在，互不影响：
  - free-text 流保持 Day 3 的 meta -> citations -> delta* -> done 不变；
  - 本链路复用 run_guarded_triage（Day 7 低相似度短路 + 离线版本硬校验），
    帧顺序：meta -> citations -> triage_result -> (hitl_pending) -> done。

HITL 红线：统一双轨分流器（triage_dispatcher）判定进人工门禁时仅写
hitl_approvals(pending)，绝不写 vuln_tickets；推送 hitl_pending 后以
done(hitl_required=true) 优雅收尾。自动绿灯（LOW/MEDIUM upgrade + 离线
版本校验通过 + 相似度 >= 0.72）幂等写 vuln_tickets(auto_approved)，
推送 auto_ticketed 帧后以 done(outcome=auto_ticketed) 收尾。

Day 9 扩展：
  - 0-day 无安全版本：run_guarded_triage 重试耗尽后确定性降级 manual_review
    （degraded=true / retry_count=3），triage_result 帧带 degraded 标识；
    Day 18 前置：manual_review 降级统一进人工门禁（hitl_approvals pending，
    绝不写 vuln_tickets），流以 hitl_pending + done 平滑收尾；
  - chaos_mode（仅 ENABLE_FAULT_INJECTION=true 时由路由解析传入）：
    mid_stream_error 在 meta 帧后抛异常，由最外层兜底转标准 error 帧；
  - 最外层 try/except：记录完整后端日志，推送 event: error
    （code / message / retryable），绝不向前端泄露 traceback。
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from collections.abc import AsyncIterator
from typing import Any

from fastapi import Request

from app.access import GLOBAL_AUDIT_SCOPE, AccessScope, log_security_audit
from app.core.sanitizer import RequestSanitizer
from app.db.session import SessionLocal
from app.services.chaos import CHAOS_MID_STREAM_CODE, maybe_raise_mid_stream
from app.services.hitl import create_pending_approval, should_require_hitl
from app.services.triage_dispatcher import dispatch_triage_outcome
from app.services.triage import (
    _DEFAULT_DENOISE_HINT,
    _DENOISE_HINTS,
    _client_disconnected,
    _safe_error_message,
    _sources_frame,
    _sse_frame,
)
from app.services.triage_guardrail import GuardedTriageOutcome, run_guarded_triage
from app.observability.triage_observer import GuardedRunObserver, SseTriageObserver

logger = logging.getLogger(__name__)

# 进入 proposal_json / meta 的漏洞元信息字段（与 sbom_vulns 列对齐）
_VULN_META_KEYS = (
    "id", "scan_id", "cve_id", "pkg_name", "installed_version",
    "fixed_version", "severity", "dep_scope", "pkg_path",
    "tenant_id", "classification",
)


def _run_guarded_sync(
    vuln: dict[str, Any],
    question: str | None,
    top_k: int,
    scope: AccessScope | None = None,
    sanitizer: RequestSanitizer | None = None,
    observer: GuardedRunObserver | None = None,
) -> GuardedTriageOutcome:
    """同步执行 Day 7 护栏结构化研判（独立会话），供线程池调用。

    Day 12：scope 为用户权限范围，检索/回查 SQL 强制租户/密级硬过滤。
    Day 13：sanitizer 为请求级脱敏器，透传给护栏链路在外发前统一脱敏。
    Day 21：observer 为可选领域观测句柄（无侵入，默认 None 零开销）。
    """
    with SessionLocal() as session:
        return run_guarded_triage(
            session, vuln, question, top_k, scope=scope, sanitizer=sanitizer,
            observer=observer,
        )


def _insert_pending_sync(
    triage_result: Any,
    vuln_meta: dict[str, Any],
    trigger_reason: str,
    proposal: dict[str, Any],
) -> str:
    """独立会话插入 pending 挂起记录并提交，返回 approval_id。

    Day 18 前置：主链路已切换到统一双轨分流器（_dispatch_sync）；
    本函数保留为 Day 8 兼容入口（既有测试替身/离线脚本仍可直接调用）。
    """
    with SessionLocal() as session:
        approval_id = create_pending_approval(
            session,
            triage_result=triage_result,
            vuln_meta=vuln_meta,
            trigger_reason=trigger_reason,
            proposal=proposal,
        )
        session.commit()
    return approval_id


def _dispatch_sync(
    triage_result: Any,
    vuln_meta: dict[str, Any],
    proposal: dict[str, Any],
    similarity_score: float,
    scope: AccessScope | None = None,
) -> dict[str, Any]:
    """独立会话执行统一双轨分流并提交（SSE 线程池调用）。

    与批量 Celery 共用同一核心入口 dispatch_triage_outcome（消除双端分叉）；
    pending_approval 绝不写 vuln_tickets，auto_ticketed 幂等写
    vuln_tickets(auto_approved, open)。
    """
    with SessionLocal() as session:
        outcome = dispatch_triage_outcome(
            session,
            triage_result=triage_result,
            vuln_meta=vuln_meta,
            similarity_score=similarity_score,
            proposal=proposal,
            scope=scope,
        )
        session.commit()
    return outcome


def _strip_citations(citations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """citations 帧只推预览，完整 content_md 留给 proposal / Prompt。"""
    return [
        {key: value for key, value in c.items() if key != "content_md"}
        for c in citations
    ]


async def _stream_structured_frames(
    vuln: dict[str, Any],
    top_k: int,
    question: str | None,
    chaos_mode: str | None,
    request: Request | None = None,
    scope: AccessScope | None = None,
    obs: SseTriageObserver | None = None,
) -> AsyncIterator[str]:
    """内部帧生成器：meta -> citations -> sources -> (redaction_audit)
    -> triage_result -> (hitl_pending) -> done。

    Day 13：请求级 RequestSanitizer 贯穿护栏结构化链路。
    Day 15：redaction_audit 前置到 sources 之后、triage_result 之前推送
    （与 sources 同级的顶层事件），data 为精确位置映射 audit_payload +
    records 元信息（兼容 Day 13）；仅真实外发 LLM 的链路推送，拒答/短路
    链路绝不推送（审计原文绝不在拒答链路下发）。既有帧名与相对顺序不变。
    """
    started = time.perf_counter()
    model = os.getenv("LLM_MODEL", "")
    # Day 13：每次研判请求入口创建独立脱敏器（严禁全局共享映射）
    sanitizer = RequestSanitizer()

    # 1. meta：与 free-text 流一致的漏洞详情 + 降噪提示
    dep_scope = vuln.get("dep_scope") or ""
    yield _sse_frame(
        "meta",
        {
            "id": vuln["id"],
            "scan_id": vuln["scan_id"],
            "cve_id": vuln["cve_id"],
            "pkg_name": vuln["pkg_name"],
            "installed_version": vuln["installed_version"],
            "fixed_version": vuln.get("fixed_version"),
            "severity": vuln["severity"],
            "dep_scope": vuln.get("dep_scope"),
            "denoise_hint": _DENOISE_HINTS.get(dep_scope, _DEFAULT_DENOISE_HINT),
        },
    )
    # Day 9：初始事件推完后的可控中途故障注入（开关关闭时 chaos_mode 恒为 None）
    maybe_raise_mid_stream(chaos_mode)

    # Day 10：客户端已断开（前端停止生成）-> 优雅断流，不再执行结构化研判
    if await _client_disconnected(request):
        logger.info("SSE client disconnected, aborting stream (cve_id=%s)", vuln.get("cve_id"))
        if obs is not None:
            obs.mark_aborted()
        return

    # 2. Day 7 护栏结构化研判（含低相似度短路 + 离线版本硬校验），放入线程池
    # Day 21：obs.guarded_observer() 无侵入透传（检索/LLM/版本校验语义事件）
    try:
        outcome = await asyncio.to_thread(
            _run_guarded_sync, vuln, question, top_k, scope, sanitizer,
            obs.guarded_observer() if obs is not None else None,
        )
        if obs is not None:
            obs.record_triage_outcome(outcome)
    except Exception as exc:
        logger.exception("结构化研判执行失败 cve_id=%s", vuln.get("cve_id"))
        if obs is not None:
            obs.record_error()
        yield _sse_frame("error", {"message": f"结构化研判失败：{_safe_error_message(exc)}"})
        yield _sse_frame(
            "done",
            {"citation_count": 0, "model": model, "hitl_required": False,
             "elapsed_ms": int((time.perf_counter() - started) * 1000)},
        )
        return

    # Day 10：结构化研判完成后探测断连，客户端已停止则不再推帧/写挂起
    if await _client_disconnected(request):
        logger.info("SSE client disconnected, aborting stream (cve_id=%s)", vuln.get("cve_id"))
        if obs is not None:
            obs.mark_aborted()
        return

    citations = _strip_citations(outcome.citations)
    yield _sse_frame("citations", {"citations": citations})
    # Day 14：同内容 sources 别名帧（拒答/零召回时严格为 sources: []，
    # 且先于任何拒答文案与 triage_result 推送）
    yield _sources_frame(outcome.citations)

    # Day 15：安全脱敏审计帧——与 sources 同级前置推送（先于任何研判结论），
    # data = audit_payload（original/sanitized 精确切片区间）+ records 元信息。
    # 仅 LLM 真实外发链路携带载荷；拒答/短路链路 payload 为 None 不推送。
    if outcome.redaction_audit_payload is not None:
        yield _sse_frame(
            "redaction_audit",
            {**outcome.redaction_audit_payload, "records": outcome.redaction_audit},
        )

    # Day 14：结构化安全审计（身份/召回数/LLM/拒答全记录，验收可核查）
    log_security_audit(
        event=(
            "TRIAGE_STRUCTURED_REFUSED"
            if not outcome.llm_called
            else "TRIAGE_STRUCTURED_LLM_CALLED"
        ),
        channel="triage.structured",
        scope=scope or GLOBAL_AUDIT_SCOPE,
        sql_recall_count=len(outcome.citations),
        llm_called=outcome.llm_called,
        refused=not outcome.llm_called,
        cve_id=vuln.get("cve_id"),
        guardrail=outcome.guardrail,
        max_similarity=round(outcome.max_similarity, 6),
        degraded=outcome.degraded,
    )

    result = outcome.result
    if obs is not None:
        obs.mark_first_result()
    yield _sse_frame(
        "triage_result",
        {
            "result": result.model_dump(),
            "guardrail": outcome.guardrail,
            "llm_called": outcome.llm_called,
            "max_similarity": round(outcome.max_similarity, 6),
            "retry_count": outcome.retry_count,
            "degraded": outcome.degraded,
        },
    )

    # 3. 统一双轨分流（纯代码级确定性规则，绝不依赖 LLM 自觉）：
    #    人工门禁（exempt_vex / manual_review 降级 / 高危升级 / 低置信度 /
    #    版本未校验）-> 幂等写 hitl_approvals(pending)，绝不写 vuln_tickets；
    #    自动绿灯（LOW/MEDIUM upgrade + 版本校验通过 + 相似度 >= 0.72）
    #    -> 幂等写 vuln_tickets(auto_approved)。
    proposal = {
        "triage_result": result.model_dump(),
        "vuln_meta": {key: vuln.get(key) for key in _VULN_META_KEYS},
        "citations": citations,
        "guardrail": outcome.guardrail,
        "max_similarity": round(outcome.max_similarity, 6),
        "llm_called": outcome.llm_called,
        "retry_count": outcome.retry_count,
        "degraded": outcome.degraded,
        "source": "sse_structured",
    }
    try:
        dispatch = await asyncio.to_thread(
            _dispatch_sync, result, vuln, proposal,
            round(outcome.max_similarity, 6), scope,
        )
        if obs is not None:
            obs.record_dispatch(dispatch)
    except Exception as exc:
        logger.exception("双轨分流入库失败 cve_id=%s", vuln.get("cve_id"))
        if obs is not None:
            obs.record_dispatch_error()
        yield _sse_frame("error", {"message": f"HITL 挂起入库失败：{_safe_error_message(exc)}"})
        yield _sse_frame(
            "done",
            {"citation_count": len(citations), "model": model, "hitl_required": False,
             "elapsed_ms": int((time.perf_counter() - started) * 1000)},
        )
        return

    if dispatch["outcome"] == "pending_approval":
        approval_id = dispatch["approval_id"]
        # 仅写 hitl_approvals(pending)，绝不写 vuln_tickets
        yield _sse_frame(
            "hitl_pending",
            {
                "approval_id": approval_id,
                "status": "pending",
                "trigger_reason": dispatch["trigger_reason"],
                "cve_id": result.cve_id,
                "package_name": result.pkg_name,
                "proposal": proposal,
            },
        )
        yield _sse_frame(
            "done",
            {
                "citation_count": len(citations), "model": model,
                "hitl_required": True, "approval_id": approval_id,
                "outcome": "pending_approval",
                "elapsed_ms": int((time.perf_counter() - started) * 1000),
            },
        )
        return

    # 4. 自动绿灯：推送 ticket_id 与 approval_source（正式工单已生效待执行）
    yield _sse_frame(
        "auto_ticketed",
        {
            "ticket_id": dispatch["ticket_id"],
            "approval_source": dispatch["approval_source"],
            "cve_id": result.cve_id,
            "package_name": result.pkg_name,
            "final_action": result.action,
            "final_target_version": result.recommended_version,
        },
    )
    yield _sse_frame(
        "done",
        {
            "citation_count": len(citations), "model": model, "hitl_required": False,
            "outcome": "auto_ticketed", "ticket_id": dispatch["ticket_id"],
            "approval_source": dispatch["approval_source"],
            "elapsed_ms": int((time.perf_counter() - started) * 1000),
        },
    )


async def stream_structured_triage(
    vuln: dict[str, Any],
    top_k: int,
    question: str | None = None,
    chaos_mode: str | None = None,
    request: Request | None = None,
    scope: AccessScope | None = None,
    username: str | None = None,
) -> AsyncIterator[str]:
    """Day 9：最外层统一兜底的结构化 SSE 生成器。

    任何未捕获异常（含 mid_stream_error 故障注入）都会：
      1. 记录完整后端异常日志（logger.exception，含堆栈，仅落服务端）；
      2. 推送标准 error 帧（code / message / retryable=true，不含裸栈）；
      3. 推送 done 帧后正常结束生成器，释放连接，绝不卡死。
    """
    started = time.perf_counter()
    # Day 21 重构：领域观察者收口全部观测细节（Trace/终态），
    # 业务层只上报语义事件；CancelledError/GeneratorExit 由观察者标 aborted。
    scope_tenant = getattr(scope, "tenant_id", None) or str(vuln.get("tenant_id") or "shared")
    async with SseTriageObserver(
        vuln=vuln, top_k=top_k, question=question,
        tenant_id=scope_tenant,
        username=username or getattr(scope, "role", None),
        chaos_mode=chaos_mode,
    ) as obs:
        try:
            async for frame in _stream_structured_frames(
                vuln, top_k, question, chaos_mode, request=request, scope=scope,
                obs=obs,
            ):
                yield frame
        except asyncio.CancelledError:
            # Day 10：客户端断开导致服务端任务被取消：INFO 简洁收尾，绝不刷异常堆栈
            logger.info(
                "SSE client disconnected, aborting stream (cve_id=%s)", vuln.get("cve_id")
            )
            obs.mark_aborted()
            return
        except Exception:
            logger.exception(
                "结构化 SSE 流中途异常 cve_id=%s chaos_mode=%s",
                vuln.get("cve_id"), chaos_mode,
            )
            obs.record_error()
            yield _sse_frame(
                "error",
                {
                    "code": (
                        CHAOS_MID_STREAM_CODE
                        if chaos_mode == "mid_stream_error"
                        else "STREAM_INTERNAL_ERROR"
                    ),
                    "message": "服务端流式处理异常，已安全中断，可重新发起研判",
                    "retryable": True,
                },
            )
            yield _sse_frame(
                "done",
                {
                    "citation_count": 0,
                    "model": os.getenv("LLM_MODEL", ""),
                    "hitl_required": False,
                    "elapsed_ms": int((time.perf_counter() - started) * 1000),
                },
            )
