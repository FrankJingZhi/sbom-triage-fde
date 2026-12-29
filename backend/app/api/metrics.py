"""Day 25：研判效能看板只读聚合路由。"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.access import reject_forged_scope_params, resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.db.session import get_db
from app.schemas.metrics import MetricsSummary
from app.services import metrics as metrics_service

router = APIRouter(
    prefix="/api/metrics",
    tags=["metrics"],
    dependencies=[Depends(reject_forged_scope_params)],
)


@router.get("/summary", response_model=MetricsSummary)
def get_summary(
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> MetricsSummary:
    log_auth_context(current_user, path=request.url.path)
    return metrics_service.get_metrics_summary(
        db, resolve_access_scope(current_user)
    )
