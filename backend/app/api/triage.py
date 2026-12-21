"""SSE 流式研判路由：POST /api/v1/triage/stream 与 /structured-stream。

Day 9：两个流式接口均支持可控故障注入（ENABLE_FAULT_INJECTION=true 时生效）：
  - X-Chaos-Mode: http_500        -> 建流前直接返回干净 500 JSON；
  - X-Chaos-Mode: mid_stream_error -> 流中途异常，由生成器兜底转 error 帧。
开关关闭（默认）时请求头一律忽略，Day 1-8 主流程行为不变。
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.access import reject_forged_scope_params, resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.db.session import get_db
from app.schemas.triage import TriageRequest
from app.services.chaos import (
    CHAOS_HTTP_500,
    chaos_http_500_response,
    resolve_chaos_mode,
)
from app.services.triage import fetch_vuln, stream_triage
from app.services.triage_sse import stream_structured_triage

# Day 12：研判接口一律拒绝客户端伪造 tenant_id / classification（403）
router = APIRouter(
    prefix="/api/v1/triage",
    tags=["triage"],
    dependencies=[Depends(reject_forged_scope_params)],
)

_SSE_HEADERS = {
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
}


@router.post("/stream")
def triage_stream(
    req: TriageRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
    x_chaos_mode: str | None = Header(default=None, alias="X-Chaos-Mode"),
) -> StreamingResponse:
    """漏洞合规研判：先同步定位漏洞（查不到返回 404 JSON），再返回 SSE 流。

    同步路由由 FastAPI 放入线程池执行，数据库定位不会阻塞事件循环；
    SSE 生成器内部自行管理检索会话与异步 LLM 流。
    """
    log_auth_context(current_user, path=request.url.path)
    scope = resolve_access_scope(current_user)
    chaos_mode = resolve_chaos_mode(x_chaos_mode)
    if chaos_mode == CHAOS_HTTP_500:
        # 建流前直接返回干净 500 JSON（不含 traceback）
        return chaos_http_500_response()
    vuln = fetch_vuln(db, req.scan_id, req.cve_id, req.vuln_id, scope)
    if vuln is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"sbom_vulns 中未找到记录：scan_id={req.scan_id}, "
                f"vuln_id={req.vuln_id}, cve_id={req.cve_id}"
            ),
        )
    return StreamingResponse(
        stream_triage(
            vuln, req.top_k, req.question,
            chaos_mode=chaos_mode, request=request, scope=scope,
        ),
        media_type="text/event-stream",
        headers=_SSE_HEADERS,
    )


@router.post("/structured-stream")
def triage_structured_stream(
    req: TriageRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
    x_chaos_mode: str | None = Header(default=None, alias="X-Chaos-Mode"),
) -> StreamingResponse:
    """Day 8：结构化护栏研判 SSE（Day 7 护栏 + 确定性 HITL 挂起）。

    帧顺序：meta -> citations -> triage_result -> (hitl_pending) -> done。
    命中高危升级 / VEX 豁免时仅写 hitl_approvals(pending)，done 帧带
    hitl_required=true 与 approval_id；既有 free-text /stream 不受影响。
    Day 9：0-day 重试耗尽时 triage_result 帧带 degraded=true 的 manual_review。
    """
    log_auth_context(current_user, path=request.url.path)
    scope = resolve_access_scope(current_user)
    chaos_mode = resolve_chaos_mode(x_chaos_mode)
    if chaos_mode == CHAOS_HTTP_500:
        return chaos_http_500_response()
    vuln = fetch_vuln(db, req.scan_id, req.cve_id, req.vuln_id, scope)
    if vuln is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"sbom_vulns 中未找到记录：scan_id={req.scan_id}, "
                f"vuln_id={req.vuln_id}, cve_id={req.cve_id}"
            ),
        )
    return StreamingResponse(
        stream_structured_triage(
            vuln, req.top_k, req.question,
            chaos_mode=chaos_mode, request=request, scope=scope,
            username=current_user.username,
        ),
        media_type="text/event-stream",
        headers=_SSE_HEADERS,
    )
