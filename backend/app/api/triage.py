"""SSE 流式研判路由：POST /api/v1/triage/stream。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.schemas.triage import TriageRequest
from app.services.triage import fetch_vuln, stream_triage

router = APIRouter(prefix="/api/v1/triage", tags=["triage"])


@router.post("/stream")
def triage_stream(req: TriageRequest, db: Session = Depends(get_db)) -> StreamingResponse:
    """漏洞合规研判：先同步定位漏洞（查不到返回 404 JSON），再返回 SSE 流。

    同步路由由 FastAPI 放入线程池执行，数据库定位不会阻塞事件循环；
    SSE 生成器内部自行管理检索会话与异步 LLM 流。
    """
    vuln = fetch_vuln(db, req.scan_id, req.cve_id, req.vuln_id)
    if vuln is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"sbom_vulns 中未找到记录：scan_id={req.scan_id}, "
                f"vuln_id={req.vuln_id}, cve_id={req.cve_id}"
            ),
        )
    return StreamingResponse(
        stream_triage(vuln, req.top_k, req.question),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
