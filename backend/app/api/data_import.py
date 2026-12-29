"""数据导入中心：POST /api/data-import/bootstrap-demo（一键导入演示基线）。

权限红线：仅 sec_auditor（resolve_access_scope(...).is_global_auditor）可执行，
其他角色一律 403；tenant_id / classification 等身份字段绝不接受客户端传入。
并发防重：threading.Lock 单实例非阻塞抢锁，占用中返回 409；
耗时解析/向量化经 run_in_threadpool 执行，不阻塞事件循环。
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

from app.access import resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.services.data_import import bootstrap_demo

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/data-import", tags=["data-import"])

# 单实例防重锁：并发重复触发直接 409，绝不排队堆积重 IO 任务
_BOOTSTRAP_LOCK = threading.Lock()


class BootstrapModules(BaseModel):
    """四分项开关（默认前三 true，internal_0day 可选默认 false）。"""

    sbom_baseline: bool = True
    day18_tickets: bool = True
    compliance_policies: bool = True
    internal_0day: bool = False


class BootstrapDemoRequest(BaseModel):
    modules: BootstrapModules = BootstrapModules()


@router.post("/bootstrap-demo")
async def bootstrap_demo_endpoint(
    request: Request,
    payload: BootstrapDemoRequest | None = None,
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """一键导入演示基线数据（分项独立 ok/skipped/error + 数量 + 耗时）。"""
    log_auth_context(current_user, path=request.url.path)
    scope = resolve_access_scope(current_user)
    if not scope.is_global_auditor:
        raise HTTPException(
            status_code=403,
            detail="仅安全审计员（sec_auditor）可执行一键初始化演示数据",
        )
    if not _BOOTSTRAP_LOCK.acquire(blocking=False):
        raise HTTPException(
            status_code=409,
            detail="已有一键导入任务正在执行，请等待完成后再试（防重复触发）",
        )
    try:
        modules = (payload or BootstrapDemoRequest()).modules.model_dump()
        return await run_in_threadpool(bootstrap_demo, modules)
    finally:
        _BOOTSTRAP_LOCK.release()
