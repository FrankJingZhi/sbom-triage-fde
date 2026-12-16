"""闭环升级：正式工单查询路由（前端「正式工单结果页」/ Day 18 插件统一数据源）。

GET /api/tickets —— created_at DESC，支持 ?action= 与 ?approval_source= 筛选；
JWT 鉴权 + 租户/密级硬过滤（sec_auditor 跨租户全量审计视角）。
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.access import reject_forged_scope_params, resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.db.session import get_db
from app.services import hitl as hitl_service

router = APIRouter(
    prefix="/api/tickets",
    tags=["tickets"],
    dependencies=[Depends(reject_forged_scope_params)],
)

_ACTIONS = ("upgrade", "exempt_vex", "mitigate")
_APPROVAL_SOURCES = ("human_approved", "auto_approved")


@router.get("")
def list_tickets(
    request: Request,
    action: str | None = Query(default=None, description="upgrade/exempt_vex/mitigate"),
    approval_source: str | None = Query(
        default=None, description="human_approved/auto_approved"
    ),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """正式工单列表：扁平完备字段，created_at DESC，租户硬过滤。"""
    log_auth_context(current_user, path=request.url.path)
    if action is not None and action not in _ACTIONS:
        raise HTTPException(
            status_code=422, detail=f"action 仅支持 {'/'.join(_ACTIONS)}"
        )
    if approval_source is not None and approval_source not in _APPROVAL_SOURCES:
        raise HTTPException(
            status_code=422,
            detail=f"approval_source 仅支持 {'/'.join(_APPROVAL_SOURCES)}",
        )
    items = hitl_service.list_formal_tickets(
        db, resolve_access_scope(current_user),
        action=action, approval_source=approval_source,
    )
    return {"items": items, "total": len(items)}
