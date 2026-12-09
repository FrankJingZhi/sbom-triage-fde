"""Day 8：结构化护栏 SSE 研判链路（在 Day 7 护栏之后做确定性 HITL 挂起）。

与既有 free-text 流（app.services.triage.stream_triage）并行存在，互不影响：
  - free-text 流保持 Day 3 的 meta -> citations -> delta* -> done 不变；
  - 本链路复用 run_guarded_triage（Day 7 低相似度短路 + 离线版本硬校验），
    帧顺序：meta -> citations -> triage_result -> (hitl_pending) -> done。

HITL 红线：命中 should_require_hitl 时仅写 hitl_approvals(pending)，
绝不写 vuln_tickets；推送 hitl_pending 后以 done(hitl_required=true) 优雅收尾。
"""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import AsyncIterator
from typing import Any

from app.db.session import SessionLocal
from app.services.hitl import create_pending_approval, should_require_hitl
from app.services.triage import (
    _DEFAULT_DENOISE_HINT,
    _DENOISE_HINTS,
    _safe_error_message,
    _sse_frame,
)
from app.services.triage_guardrail import GuardedTriageOutcome, run_guarded_triage

# 进入 proposal_json / meta 的漏洞元信息字段（与 sbom_vulns 列对齐）
_VULN_META_KEYS = (
    "id", "scan_id", "cve_id", "pkg_name", "installed_version",
    "fixed_version", "severity", "dep_scope", "pkg_path",
)


def _run_guarded_sync(
    vuln: dict[str, Any], question: str | None, top_k: int
) -> GuardedTriageOutcome:
    """同步执行 Day 7 护栏结构化研判（独立会话），供线程池调用。"""
    with SessionLocal() as session:
        return run_guarded_triage(session, vuln, question, top_k)


def _insert_pending_sync(
    triage_result: Any,
    vuln_meta: dict[str, Any],
    trigger_reason: str,
    proposal: dict[str, Any],
) -> str:
    """独立会话插入 pending 挂起记录并提交，返回 approval_id。"""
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


def _strip_citations(citations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """citations 帧只推预览，完整 content_md 留给 proposal / Prompt。"""
    return [
        {key: value for key, value in c.items() if key != "content_md"}
        for c in citations
    ]


async def stream_structured_triage(
    vuln: dict[str, Any], top_k: int, question: str | None = None
) -> AsyncIterator[str]:
    """结构化护栏 SSE 生成器：meta -> citations -> triage_result -> (hitl_pending) -> done。"""
    started = time.perf_counter()
    model = os.getenv("LLM_MODEL", "")

    # 1. meta：与 free-text 流一致的漏洞详情 + 降噪提示
    scope = vuln.get("dep_scope") or ""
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
            "denoise_hint": _DENOISE_HINTS.get(scope, _DEFAULT_DENOISE_HINT),
        },
    )

    # 2. Day 7 护栏结构化研判（含低相似度短路 + 离线版本硬校验），放入线程池
    try:
        outcome = await asyncio.to_thread(_run_guarded_sync, vuln, question, top_k)
    except Exception as exc:
        yield _sse_frame("error", {"message": f"结构化研判失败：{_safe_error_message(exc)}"})
        yield _sse_frame(
            "done",
            {"citation_count": 0, "model": model, "hitl_required": False,
             "elapsed_ms": int((time.perf_counter() - started) * 1000)},
        )
        return

    citations = _strip_citations(outcome.citations)
    yield _sse_frame("citations", {"citations": citations})

    result = outcome.result
    yield _sse_frame(
        "triage_result",
        {
            "result": result.model_dump(),
            "guardrail": outcome.guardrail,
            "llm_called": outcome.llm_called,
            "max_similarity": round(outcome.max_similarity, 6),
            "retry_count": outcome.retry_count,
        },
    )

    # 3. Day 8 确定性 HITL 触发判断（纯代码级，绝不依赖 LLM 自觉）
    trigger_reason = should_require_hitl(result, vuln)
    if trigger_reason is not None:
        proposal = {
            "triage_result": result.model_dump(),
            "vuln_meta": {key: vuln.get(key) for key in _VULN_META_KEYS},
            "citations": citations,
            "guardrail": outcome.guardrail,
            "max_similarity": round(outcome.max_similarity, 6),
            "llm_called": outcome.llm_called,
            "retry_count": outcome.retry_count,
        }
        try:
            approval_id = await asyncio.to_thread(
                _insert_pending_sync, result, vuln, trigger_reason, proposal
            )
        except Exception as exc:
            yield _sse_frame("error", {"message": f"HITL 挂起入库失败：{_safe_error_message(exc)}"})
            yield _sse_frame(
                "done",
                {"citation_count": len(citations), "model": model, "hitl_required": False,
                 "elapsed_ms": int((time.perf_counter() - started) * 1000)},
            )
            return
        # 仅写 hitl_approvals(pending)，绝不写 vuln_tickets
        yield _sse_frame(
            "hitl_pending",
            {
                "approval_id": approval_id,
                "status": "pending",
                "trigger_reason": trigger_reason,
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
                "elapsed_ms": int((time.perf_counter() - started) * 1000),
            },
        )
        return

    # 4. 未命中 HITL：正常收尾（不建单，低危自动处置不在 Day 8 范围）
    yield _sse_frame(
        "done",
        {
            "citation_count": len(citations), "model": model, "hitl_required": False,
            "elapsed_ms": int((time.perf_counter() - started) * 1000),
        },
    )
