"""Day 22：误判纠错入库与评测集导出路由。

POST /api/feedbacks                    —— 提交一条误判纠错（201）
GET  /api/feedbacks                    —— 纠错样本列表（created_at DESC）
GET  /api/feedbacks/export.jsonl       —— 导出 .jsonl 离线评测集（附件下载）

红线：
  - submitted_by 强制取验签 JWT 用户名，绝不信任请求体；
  - tenant_id / classification 由 resolve_access_scope + 库内工单/漏洞行裁决，
    路由挂载 reject_forged_scope_params：客户端传 tenant_id / classification /
    role / override_filter 一律 403；
  - 列表与导出同口径硬过滤，跨租户样本绝不进入导出文件。
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.access import reject_forged_scope_params, resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.db.session import get_db
from app.schemas.feedback import (
    FEEDBACK_ACTIONS,
    FEEDBACK_SOURCES,
    FeedbackCreateRequest,
)
from app.services import feedback as feedback_service

router = APIRouter(
    prefix="/api/feedbacks",
    tags=["feedbacks"],
    dependencies=[Depends(reject_forged_scope_params)],
)

JSONL_MEDIA_TYPE = "application/x-ndjson; charset=utf-8"
EXPORT_FILENAME = "triage_eval_dataset.jsonl"


def _validate_filters(expected_action: str | None, approval_source: str | None) -> None:
    """可选筛选参数枚举校验（非法值 422，绝不静默忽略）。"""
    if expected_action is not None and expected_action not in FEEDBACK_ACTIONS:
        raise HTTPException(
            status_code=422,
            detail=f"expected_action 仅支持 {'/'.join(FEEDBACK_ACTIONS)}",
        )
    if approval_source is not None and approval_source not in FEEDBACK_SOURCES:
        raise HTTPException(
            status_code=422,
            detail=f"approval_source 仅支持 {'/'.join(FEEDBACK_SOURCES)}",
        )


@router.post("", status_code=status.HTTP_201_CREATED)
def create_feedback(
    req: FeedbackCreateRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """入库一条误判纠错样本（工单看板入口 / 右栏流式研判入口共用）。"""
    log_auth_context(current_user, path=request.url.path)
    try:
        item = feedback_service.create_feedback(
            db,
            req,
            scope=resolve_access_scope(current_user),
            submitted_by=current_user.username,
            default_tenant_id=current_user.tenant_id,
        )
    except feedback_service.FeedbackError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc
    return item


@router.get("")
def list_feedbacks(
    request: Request,
    expected_action: str | None = Query(
        default=None, description="upgrade/exempt_vex/mitigate/manual_review"
    ),
    approval_source: str | None = Query(
        default=None, description="auto_approved/human_approved/triage_stream"
    ),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """纠错样本列表：created_at DESC，按 JWT 权限范围硬过滤。"""
    log_auth_context(current_user, path=request.url.path)
    _validate_filters(expected_action, approval_source)
    items = feedback_service.list_feedbacks(
        db,
        resolve_access_scope(current_user),
        expected_action=expected_action,
        approval_source=approval_source,
    )
    return {"items": items, "total": len(items)}


@router.get("/export.jsonl")
def export_feedbacks_jsonl(
    request: Request,
    expected_action: str | None = Query(default=None),
    approval_source: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> Response:
    """导出 .jsonl 离线评测集（当前可见范围内全部样本）。

    0 条记录同样返回 200 + 空文本（合法的 0 行 JSONL），前端据此区分
    「无数据」与「请求失败」。
    """
    log_auth_context(current_user, path=request.url.path)
    _validate_filters(expected_action, approval_source)
    body = feedback_service.export_jsonl(
        db,
        resolve_access_scope(current_user),
        expected_action=expected_action,
        approval_source=approval_source,
    )
    return Response(
        content=body,
        media_type=JSONL_MEDIA_TYPE,
        headers={
            "Content-Disposition": f'attachment; filename="{EXPORT_FILENAME}"',
            "Cache-Control": "no-store",
        },
    )
