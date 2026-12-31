"""Git 仓库在线扫描 API：投递、租户隔离进度查询与 JSON 报告下载。"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel

from app.access import reject_forged_scope_params, resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.celery_app import celery_app
from app.services.batch_progress import evaluate_staleness
from app.services.repo_scanner import (
    ScannerValidationError,
    derive_default_scan_id,
    read_scan_progress,
    delete_scan_credential,
    resolve_scan_report_path,
    sanitize_scan_token,
    scan_stale_threshold_seconds,
    store_scan_credential,
    validate_git_credentials,
    validate_git_ref,
    validate_repo_url,
    write_scan_progress,
)

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/scans",
    tags=["repo-scans"],
    dependencies=[Depends(reject_forged_scope_params)],
)


class RepoScanRequest(BaseModel):
    """扫描调度参数；tenant_id/classification/role 由路由级依赖拒绝。"""

    repo_url: str
    ref: str | None = None
    scan_id: str | None = None
    auto_ingest: bool = True
    sync_registry: bool = True
    git_token: str | None = None
    git_username: str | None = None


def _get_task_meta(task_id: str) -> dict[str, Any]:
    return celery_app.backend.get_task_meta(task_id)


def _not_found(task_id: str) -> HTTPException:
    return HTTPException(status_code=404, detail=f"扫描任务不存在：{task_id}")


def _check_owner(
    current_user: CurrentUser, owner_tenant: str | None, task_id: str
) -> None:
    scope = resolve_access_scope(current_user)
    if owner_tenant is None:
        raise _not_found(task_id)
    if not scope.is_global_auditor and owner_tenant != current_user.tenant_id:
        logger.warning(
            "[REPO-SCAN] 拒绝跨租户查询 task_id=%s requester=%s owner=%s",
            task_id,
            current_user.tenant_id,
            owner_tenant,
        )
        raise HTTPException(status_code=403, detail="无权访问其他租户的仓库扫描任务")


def _task_snapshot(
    task_id: str, current_user: CurrentUser
) -> tuple[dict[str, Any] | None, dict[str, Any], dict[str, Any] | None, str]:
    """合并 Redis/Celery 状态，并在返回任何任务信息前 fail-closed 校验归属。"""
    try:
        progress = read_scan_progress(task_id)
    except Exception:
        logger.warning("[REPO-SCAN] Redis 进度读取失败 task_id=%s", task_id)
        progress = None
    try:
        meta = _get_task_meta(task_id)
    except Exception:
        logger.warning("[REPO-SCAN] result backend 读取失败 task_id=%s", task_id)
        meta = {}
    if not isinstance(meta, dict):
        meta = {}
    celery_status = str(meta.get("status") or "PENDING")

    owner_tenant = (progress or {}).get("tenant_id")
    if owner_tenant is None:
        kwargs = meta.get("kwargs") or {}
        if isinstance(kwargs, dict):
            owner_tenant = kwargs.get("tenant_id")
    _check_owner(current_user, owner_tenant, task_id)

    raw_result = meta.get("result")
    result = raw_result if isinstance(raw_result, dict) else None
    return progress, meta, result, celery_status


def _public_status(
    progress: dict[str, Any] | None,
    result: dict[str, Any] | None,
    celery_status: str,
) -> str:
    if progress is not None and progress.get("status"):
        return str(progress["status"])
    if result is not None and result.get("status") in {"COMPLETED", "FAILED"}:
        return str(result["status"])
    if celery_status == "SUCCESS":
        return "COMPLETED"
    if celery_status in {"FAILURE", "REVOKED"}:
        return celery_status
    if celery_status == "STARTED":
        return "RUNNING"
    return "PENDING"


def _public_error(
    progress: dict[str, Any] | None,
    meta: dict[str, Any],
    result: dict[str, Any] | None,
    celery_status: str,
) -> str | None:
    progress_error = (progress or {}).get("error")
    if progress_error:
        return str(progress_error)
    if result is not None and result.get("error"):
        return str(result["error"])
    if celery_status == "FAILURE":
        raw = meta.get("result")
        return (f"{type(raw).__name__}: {raw}" if raw is not None else "任务失败")[:500]
    return None


@router.post("/repo", status_code=202)
def submit_repo_scan(
    req: RepoScanRequest,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """同步完成轻量校验后投递 Celery，立即返回 202 与轮询/下载地址。"""
    log_auth_context(current_user, path=request.url.path)
    try:
        repo_url = validate_repo_url(req.repo_url)
        ref = validate_git_ref(req.ref)
        git_token, git_username = validate_git_credentials(
            req.git_token, req.git_username
        )
        if req.scan_id is not None and req.scan_id.strip():
            scan_id = sanitize_scan_token(req.scan_id)[:128]
            if not scan_id:
                raise ScannerValidationError(
                    "scan_id 清洗后为空：仅允许字母/数字/._- 字符"
                )
        else:
            scan_id = derive_default_scan_id(repo_url, ref)
    except ScannerValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    # 延迟导入便于 API 单测替换任务，也避免路由加载 Worker 执行链。
    from app.tasks.repo_scan import scan_repo_trivy_task

    task_id = str(uuid.uuid4())
    try:
        if git_token:
            store_scan_credential(
                task_id, username=git_username or "oauth2", token=git_token
            )
        scan_repo_trivy_task.apply_async(
            kwargs={
                "repo_url": repo_url,
                "ref": ref,
                "scan_id": scan_id,
                "auto_ingest": req.auto_ingest,
                "sync_registry": req.sync_registry,
                "tenant_id": current_user.tenant_id,
                "role": current_user.role,
                "has_auth": bool(git_token),
            },
            task_id=task_id,
        )
    except Exception as exc:
        if git_token:
            try:
                delete_scan_credential(task_id)
            except Exception:
                logger.warning("[REPO-SCAN] 投递失败后临时凭据清理失败 task_id=%s", task_id)
        logger.exception("[REPO-SCAN] 投递失败 repo_url=%s", repo_url)
        raise HTTPException(
            status_code=503, detail=f"任务队列不可用：{type(exc).__name__}"
        ) from exc

    try:
        write_scan_progress(
            task_id,
            tenant_id=current_user.tenant_id,
            repo_url=repo_url,
            ref=ref,
            scan_id=scan_id,
            auto_ingest=req.auto_ingest,
            sync_registry=req.sync_registry,
            status="QUEUED",
            stage="queued",
            percent=5,
            only_if_absent=True,
        )
    except Exception:
        logger.warning("[REPO-SCAN] QUEUED 占位进度写入失败 task_id=%s", task_id)
    logger.info(
        "[REPO-SCAN] queued task_id=%s tenant_id=%s role=%s scan_id=%s",
        task_id,
        current_user.tenant_id,
        current_user.role,
        scan_id,
    )
    return {
        "task_id": task_id,
        "scan_id": scan_id,
        "repo_url": repo_url,
        "ref": ref,
        "status": "QUEUED",
        "stage": "queued",
        "poll_url": f"/api/scans/{task_id}",
        "report_url": f"/api/scans/{task_id}/report",
    }


@router.get("/{task_id}")
def get_repo_scan_status(
    task_id: str,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    log_auth_context(current_user, path=request.url.path)
    progress, meta, result, celery_status = _task_snapshot(task_id, current_user)
    status = _public_status(progress, result, celery_status)
    staleness = evaluate_staleness(
        status,
        (progress or {}).get("updated_at"),
        threshold=scan_stale_threshold_seconds(),
    )
    report_ready = bool(
        (progress or {}).get("report_ready")
        or (progress is None and result and result.get("report_ready"))
    )
    return {
        "task_id": task_id,
        "status": status,
        "celery_status": celery_status,
        "progress": progress,
        "result": result,
        "error": _public_error(progress, meta, result, celery_status),
        "is_stale": staleness["is_stale"],
        "stale_seconds": staleness["stale_seconds"],
        "stale_reason": staleness["stale_reason"],
        "report_download_url": (
            f"/api/scans/{task_id}/report" if report_ready else None
        ),
    }


def _download_filename(
    task_id: str,
    progress: dict[str, Any] | None,
    result: dict[str, Any] | None,
) -> str:
    source = (progress if progress is not None else result) or {}
    raw_name = source.get("report_filename")
    if not isinstance(raw_name, str) or not raw_name:
        scan_id = source.get("scan_id")
        raw_name = sanitize_scan_token(scan_id) if isinstance(scan_id, str) else task_id
    token = sanitize_scan_token(Path(raw_name).name) or task_id
    if token.lower().endswith(".json"):
        token = token[:-5]
    return f"{token or task_id}.json"


@router.get("/{task_id}/report")
def download_repo_scan_report(
    task_id: str,
    request: Request,
    current_user: CurrentUser = Depends(get_current_user),
) -> FileResponse:
    log_auth_context(current_user, path=request.url.path)
    progress, _meta, result, celery_status = _task_snapshot(task_id, current_user)
    status = _public_status(progress, result, celery_status)
    source = (progress if progress is not None else result) or {}
    if not source.get("report_ready"):
        if status in {"QUEUED", "PENDING", "RUNNING", "STARTED", "RETRY"}:
            raise HTTPException(status_code=409, detail="扫描尚未完成，报告暂不可下载")
        raise _not_found(task_id)
    try:
        report_path = resolve_scan_report_path(task_id)
    except ScannerValidationError:
        raise _not_found(task_id) from None
    if not report_path.is_file():
        raise HTTPException(status_code=404, detail="扫描报告文件不存在或已清理")
    return FileResponse(
        path=report_path,
        media_type="application/json",
        filename=_download_filename(task_id, progress, result),
    )
