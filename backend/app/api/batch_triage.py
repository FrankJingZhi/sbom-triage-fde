"""Day 16：批量异步研判投递 + 任务状态查询路由。

- POST /api/triage/batch：JWT 鉴权（Day 11）+ 防伪造权限参数（Day 12/14），
  仅校验参数后调用 triage_sbom_batch_task.delay(...)，立刻返回
  202 + {"task_id", "batch_id", "status": "QUEUED"}；tenant_id / role
  只从验签 JWT 提取并显式透传给 Worker，绝不接受客户端传入。
- GET /api/triage/tasks/{task_id}：合并 Celery 状态与 Redis 进度
  （sbom:batch:{task_id}:progress）；tenant_id 归属硬校验——非本租户
  （非全局审计角色）一律 404，不泄露他人任务的存在性。
  进度 Key 过期后兜底用 result backend 保存的 kwargs（result_extended）
  校验归属；两处都查不到归属信息时同样 404（fail-closed）。
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.access import reject_forged_scope_params, resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.celery_app import celery_app
from app.services.batch_progress import read_progress, write_progress
from app.tasks.sbom_triage import MAX_BATCH_ITEMS, MAX_ITEM_DELAY_MS

logger = logging.getLogger(__name__)

# Day 12/14：一律拒绝客户端伪造 tenant_id / classification / role 等（403）
router = APIRouter(
    prefix="/api/triage",
    tags=["batch-triage"],
    dependencies=[Depends(reject_forged_scope_params)],
)


class BatchTriageRequest(BaseModel):
    """POST /api/triage/batch 入参（权限字段绝不在此出现）。"""

    vuln_items: list[dict[str, Any]] = Field(
        ..., min_length=1, max_length=MAX_BATCH_ITEMS,
        description="批量漏洞条目；单条结构问题由 Worker 隔离，不拒绝整批",
    )
    batch_id: str | None = Field(
        default=None, min_length=1, max_length=128,
        description="批次标识（缺省自动生成 batch-<uuid12>）",
    )
    mode: Literal["real", "mock"] = Field(
        default="real", description="real=真实研判链路；mock=压测/断网调试，不耗 LLM Token"
    )
    item_delay_ms: int = Field(
        default=0, ge=0, le=MAX_ITEM_DELAY_MS,
        description="mock 模式单条模拟耗时（毫秒）",
    )


def _get_task_meta(task_id: str) -> dict[str, Any]:
    """读取 Celery result backend 元信息（模块级函数，便于测试替身）。"""
    return celery_app.backend.get_task_meta(task_id)


def _not_found(task_id: str) -> HTTPException:
    """统一 404：不区分不存在/越权，绝不泄露他人任务存在性。"""
    return HTTPException(status_code=404, detail=f"任务不存在：{task_id}")


def _check_owner(current_user: CurrentUser, owner_tenant: str | None, task_id: str) -> None:
    """租户归属硬校验：归属未知 fail-closed；审计角色全局可见。"""
    scope = resolve_access_scope(current_user)
    if owner_tenant is None:
        raise _not_found(task_id)
    if not scope.is_global_auditor and owner_tenant != current_user.tenant_id:
        logger.warning(
            "[BATCH] 拒绝跨租户任务查询 task_id=%s requester_tenant=%s owner_tenant=%s",
            task_id, current_user.tenant_id, owner_tenant,
        )
        raise _not_found(task_id)


@router.post("/batch", status_code=202)
def submit_batch_triage(
    req: BatchTriageRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """投递批量研判：仅校验参数 + delay，立刻 202 返回，不做任何研判/落库。"""
    log_auth_context(current_user, path=request.url.path)
    batch_id = req.batch_id or f"batch-{uuid.uuid4().hex[:12]}"
    # 延迟导入任务函数：路由模块可独立于 Worker 依赖链被测试替身 patch
    from app.tasks.sbom_triage import triage_sbom_batch_task

    try:
        async_result = triage_sbom_batch_task.delay(
            batch_id=batch_id,
            vuln_items=req.vuln_items,
            tenant_id=current_user.tenant_id,
            role=current_user.role,
            mode=req.mode,
            item_delay_ms=req.item_delay_ms,
        )
    except Exception as exc:  # broker 不可达等：干净 503，不逃逸 500
        logger.exception("[BATCH] 投递失败 batch_id=%s", batch_id)
        raise HTTPException(
            status_code=503, detail=f"任务队列不可用：{type(exc).__name__}"
        ) from exc
    task_id = async_result.id
    # PENDING 占位（SET NX）：Worker 若已开跑写 RUNNING 则不覆盖
    try:
        write_progress(
            task_id, batch_id=batch_id, tenant_id=current_user.tenant_id,
            status="PENDING", stage="denoising", total=len(req.vuln_items),
            processed=0, succeeded=0, skipped_dev_only=0, failed=0,
            only_if_absent=True,
        )
    except Exception:
        logger.warning("[BATCH] PENDING 占位进度写入失败 task_id=%s", task_id)
    logger.info(
        "[BATCH] queued task_id=%s batch_id=%s tenant_id=%s role=%s mode=%s items=%d",
        task_id, batch_id, current_user.tenant_id, current_user.role,
        req.mode, len(req.vuln_items),
    )
    return {"task_id": task_id, "batch_id": batch_id, "status": "QUEUED"}


@router.get("/tasks/{task_id}")
def get_batch_task_status(
    task_id: str,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """任务状态：Celery 状态 + Redis 进度合并；租户归属校验后才返回。"""
    log_auth_context(current_user, path=request.url.path)
    try:
        progress = read_progress(task_id)
    except Exception:
        logger.warning("[BATCH] 进度读取 Redis 失败 task_id=%s", task_id)
        progress = None
    meta: dict[str, Any] = {}
    try:
        meta = _get_task_meta(task_id)
    except Exception:
        logger.warning("[BATCH] result backend 读取失败 task_id=%s", task_id)
    celery_status = str(meta.get("status") or "PENDING")

    # 归属事实源：进度 JSON 优先；过期后兜底 result_extended 保存的 kwargs
    owner_tenant = None
    if progress is not None:
        owner_tenant = progress.get("tenant_id")
    if owner_tenant is None:
        kwargs = meta.get("kwargs") or {}
        if isinstance(kwargs, dict):
            owner_tenant = kwargs.get("tenant_id")
    _check_owner(current_user, owner_tenant, task_id)

    result: dict[str, Any] | None = None
    error: str | None = None
    if celery_status == "SUCCESS":
        raw = meta.get("result")
        if isinstance(raw, dict):
            result = raw
    elif celery_status == "FAILURE":
        raw = meta.get("result")
        error = f"{type(raw).__name__}: {raw}"[:500] if raw is not None else "任务失败"

    # 对外统一状态：进度优先（PENDING/RUNNING/COMPLETED），Celery 终态兜底
    if progress is not None and progress.get("status"):
        status = progress["status"]
    elif celery_status == "SUCCESS":
        status = "COMPLETED"
    elif celery_status in ("FAILURE", "REVOKED"):
        status = celery_status
    elif celery_status == "STARTED":
        status = "RUNNING"
    else:
        status = "PENDING"

    return {
        "task_id": task_id,
        "batch_id": (progress or {}).get("batch_id")
        or (result or {}).get("batch_id"),
        "status": status,
        "celery_status": celery_status,
        "progress": progress,
        "result": result,
        "error": error,
    }
