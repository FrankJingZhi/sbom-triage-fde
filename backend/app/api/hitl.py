"""Day 8：HITL 审批与查询路由（闭环升级）。

POST /api/hitl/approve   —— 单事务审批（404/409 幂等硬约束；覆写出口
                            upgrade / exempt_vex / mitigate，manual_review
                            待审项须人工选定出口；驳回绝不建单）
GET  /api/hitl/approvals —— 待审批列表（?status=pending|approved|rejected|all）
GET  /api/hitl/pending   —— Day 8 兼容别名（同数据源同口径）
GET  /api/hitl/tickets   —— 已入库工单列表（Day 8 兼容）
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.access import reject_forged_scope_params, resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.db.session import get_db
from app.schemas.hitl import HitlApproveRequest
from app.services import hitl as hitl_service

# Day 14：HITL 查询/审批同样拒绝客户端伪造 role / tenant_id / classification
router = APIRouter(
    prefix="/api/hitl",
    tags=["hitl"],
    dependencies=[Depends(reject_forged_scope_params)],
)

_APPROVAL_STATUSES = ("pending", "approved", "rejected", "all")


@router.post("/approve")
def approve(
    req: HitlApproveRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """审批入库：approved 写 vuln_tickets（覆写值优先）；rejected 绝不建单。

    Day 14：reviewer 强制取服务端验签 JWT 用户名（客户端伪造值一律忽略）；
    审批范围按 resolve_access_scope 硬过滤，越权 approval_id 一律 404。
    """
    log_auth_context(current_user, path=request.url.path)
    req.reviewer = current_user.username
    try:
        return hitl_service.approve(db, req, resolve_access_scope(current_user))
    except hitl_service.ApprovalError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc


@router.get("/pending")
def list_pending(
    request: Request,
    status: str = Query(default="pending", description="pending/approved/rejected/all"),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """列出 hitl_approvals（默认仅 pending，供验收与 Day 10 前端接入）。"""
    log_auth_context(current_user, path=request.url.path)
    if status not in _APPROVAL_STATUSES:
        raise HTTPException(
            status_code=422, detail=f"status 仅支持 {'/'.join(_APPROVAL_STATUSES)}"
        )
    items = hitl_service.list_approvals(
        db, None if status == "all" else status, resolve_access_scope(current_user)
    )
    return {"items": items, "total": len(items)}


@router.get("/approvals")
def list_approvals(
    request: Request,
    status: str = Query(default="pending", description="pending/approved/rejected/all"),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """闭环升级：待审批列表统一入口（与 /pending 同数据源同口径）。

    默认仅 pending；JWT 鉴权 + 租户/密级硬过滤，sec_auditor 跨租户全量。
    """
    log_auth_context(current_user, path=request.url.path)
    if status not in _APPROVAL_STATUSES:
        raise HTTPException(
            status_code=422, detail=f"status 仅支持 {'/'.join(_APPROVAL_STATUSES)}"
        )
    items = hitl_service.list_approvals(
        db, None if status == "all" else status, resolve_access_scope(current_user)
    )
    return {"items": items, "total": len(items)}


@router.get("/tickets")
def list_tickets(
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """列出 vuln_tickets 已入库工单。"""
    log_auth_context(current_user, path=request.url.path)
    items = hitl_service.list_tickets(db, resolve_access_scope(current_user))
    return {"items": items, "total": len(items)}
