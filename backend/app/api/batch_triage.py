"""Day 16：批量异步研判投递 + 任务状态查询路由。

- POST /api/triage/batch：JWT 鉴权（Day 11）+ 防伪造权限参数（Day 12/14），
  仅校验参数后调用 triage_sbom_batch_task.delay(...)，立刻返回
  202 + {"task_id", "batch_id", "status": "QUEUED"}；tenant_id / role
  只从验签 JWT 提取并显式透传给 Worker，绝不接受客户端传入。
- GET /api/triage/tasks/{task_id}：合并 Celery 状态与 Redis 进度
  （sbom:batch:{task_id}:progress）；进度不存在返回 404；tenant_id 归属
  硬校验——非本租户一律 403（Day 17 升级，原 Day 16 为 404）。
  显式例外：sec_auditor 为全局审计角色（resolve_access_scope 裁决
  is_global_auditor=True），按业务允许跨租户查看任务进度。
  进度 Key 过期后兜底用 result backend 保存的 kwargs（result_extended）
  校验归属；两处都查不到归属信息时 404（fail-closed）。

Day 19 新增：
- 心跳超时判定：非终态（queued/pending/processing/running）且
  now - progress.updated_at > BATCH_TASK_STALE_SECONDS（默认 90s）时，
  响应显式返回 is_stale=True / stale_seconds / stale_reason，不伪造成功状态。

Day 17 新增：
- POST /api/triage/upload：multipart/form-data 文件字段 file（.json，
  <=50MB），流式分块写入 backend/tmp/uploads/{task_id}.json + 快速 JSON
  合法性抽检（损坏/超限立刻删临时文件，400/413，绝不投递脏任务）；
  初始 QUEUED 进度写 Redis（TTL 86400）后仅以 task_id/file_path/tenant_id
  三个小字段投递 Celery，立刻 202 返回。
"""

from __future__ import annotations

import codecs
import json
import logging
import os
import uuid
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field

from app.access import reject_forged_scope_params, resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.celery_app import celery_app
from app.services.batch_progress import (
    evaluate_staleness,
    get_redis,
    progress_key,
    read_progress,
    write_progress,
    write_upload_progress,
)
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
    """租户归属硬校验：归属未知 fail-closed 404；跨租户 403（Day 17）。

    显式例外：sec_auditor 经 resolve_access_scope 裁决为全局审计角色
    （is_global_auditor=True），按业务允许跨租户查看；其余角色严格按
    tenant_id 隔离，不匹配一律 403。
    """
    scope = resolve_access_scope(current_user)
    if owner_tenant is None:
        raise _not_found(task_id)
    if not scope.is_global_auditor and owner_tenant != current_user.tenant_id:
        logger.warning(
            "[BATCH] 拒绝跨租户任务查询 task_id=%s requester_tenant=%s owner_tenant=%s",
            task_id, current_user.tenant_id, owner_tenant,
        )
        raise HTTPException(
            status_code=403,
            detail=f"无权查看该任务进度：任务归属其他租户（task_id={task_id}）",
        )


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
    """任务状态：Celery 状态 + Redis 进度合并 + 心跳超时判定；租户归属校验后才返回。"""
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

    # Day 19：心跳超时兜底——仅对非终态判定；updated_at 取进度 JSON（UTC ISO-8601）
    staleness = evaluate_staleness(status, (progress or {}).get("updated_at"))

    return {
        "task_id": task_id,
        "batch_id": (progress or {}).get("batch_id")
        or (result or {}).get("batch_id"),
        "status": status,
        "celery_status": celery_status,
        "progress": progress,
        "result": result,
        "error": error,
        "is_stale": staleness["is_stale"],
        "stale_seconds": staleness["stale_seconds"],
        "stale_reason": staleness["stale_reason"],
    }


# --- Day 17：批量 SBOM 上传接口 ----------------------------------------------

MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50MB 硬上限
_UPLOAD_CHUNK_BYTES = 1024 * 1024    # 1MB 流式分块
_REPO_ROOT = Path(__file__).resolve().parents[3]
UPLOAD_TMP_DIR = Path(
    os.getenv("UPLOAD_TMP_DIR", _REPO_ROOT / "backend" / "tmp" / "uploads")
)


def _sniff_json_structure(path: Path) -> None:
    """快速抽检（远小于 1s）：文件必须为合法 UTF-8 JSON 对象/数组且非空。

    - UTF-8 硬校验：增量解码器逐块 decode，非法字节序列立刻 400；
    - 头部抽检：首个非空白字符必须是 '{' 或 '['，否则立刻 400；
    - 小文件（<=1MB）整体 json.loads 严格校验，损坏直接 400；
    - 大文件尾部抽检：最后一个非空白字符必须是 '}' 或 ']'，
      截断/损坏的尾部立刻 400（完整解析由 Worker parsing 阶段兜底，
      失败标记 FAILED，绝不影响投递时延红线）。
    """
    size = path.stat().st_size
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    first_text = ""
    last_bytes = b""
    with path.open("rb") as fp:  # 二进制分块 + 显式 UTF-8 增量解码
        while True:
            chunk = fp.read(_UPLOAD_CHUNK_BYTES)
            if not chunk:
                break
            try:
                text = decoder.decode(chunk, final=False)
            except UnicodeDecodeError as exc:
                raise ValueError(f"文件不是合法 UTF-8 编码：{exc}") from exc
            if len(first_text) < 8192:
                first_text += text
            last_bytes = chunk
        try:
            first_text += decoder.decode(b"", final=True)
        except UnicodeDecodeError as exc:
            raise ValueError(f"文件不是合法 UTF-8 编码（尾部截断）：{exc}") from exc
    stripped = first_text.lstrip("\ufeff \t\r\n")
    if not stripped:
        raise ValueError("文件内容为空")
    if stripped[0] not in "{[":
        raise ValueError("文件头部不是合法 JSON 对象/数组（须以 { 或 [ 开头）")
    if size <= 1024 * 1024:
        try:
            data = json.loads(first_text)
        except ValueError as exc:
            raise ValueError(f"JSON 解析失败：{exc}") from exc
        if not isinstance(data, (dict, list)):
            raise ValueError("JSON 顶层必须是对象或数组")
    else:
        tail = last_bytes.rstrip()
        if not tail or tail[-1:] not in (b"}", b"]"):
            raise ValueError("文件尾部不是合法 JSON 结束符（疑似截断/损坏）")


@router.post("/upload", status_code=202)
async def upload_sbom_file(
    request: Request,
    file: UploadFile = File(..., description="Trivy/SBOM JSON 文件（.json，<=50MB）"),
    mode: Literal["real", "mock"] = Form("real"),
    item_delay_ms: int = Form(0),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """批量上传：流式落盘 + 快速抽检 -> 初始 QUEUED 进度 -> 仅小字段投递 Celery。

    tenant_id / role 只取验签 JWT；大 JSON 原文绝不进 Celery 参数。
    小型调度配置（role/triage_mode/item_delay_ms）随初始进度 JSON 写 Redis，
    Worker 启动时读取一次。
    """
    log_auth_context(current_user, path=request.url.path)
    filename = file.filename or ""
    if not filename.lower().endswith(".json"):
        raise HTTPException(status_code=400, detail="仅接受 .json 扩展名的 SBOM 文件")

    task_id = uuid.uuid4().hex
    UPLOAD_TMP_DIR.mkdir(parents=True, exist_ok=True)
    file_path = UPLOAD_TMP_DIR / f"{task_id}.json"

    # --- 流式分块写入 + 字节数硬限制（超限立刻删临时文件并 413） -------------
    written = 0
    try:
        with file_path.open("wb") as out:
            while True:
                chunk = await file.read(_UPLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"文件超过 50MB 上限（已接收 {written} 字节），已拒绝",
                    )
                out.write(chunk)
        if written == 0:
            raise HTTPException(status_code=400, detail="上传文件为空")
        # --- 快速合法性抽检：损坏 JSON 直接 400，严禁投递脏任务 --------------
        try:
            _sniff_json_structure(file_path)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"非法 SBOM JSON：{exc}") from exc
    except Exception:
        file_path.unlink(missing_ok=True)
        raise

    # --- 初始 QUEUED 进度（TTL 86400；含 Worker 启动所需小型调度配置） -------
    delay_ms = max(0, min(int(item_delay_ms), MAX_ITEM_DELAY_MS))
    try:
        write_upload_progress(
            task_id,
            tenant_id=current_user.tenant_id,
            filename=filename,
            status="QUEUED",
            stage="queued",
            percent=0,
            extra={
                "role": current_user.role,
                "triage_mode": mode,
                "item_delay_ms": delay_ms,
            },
        )
    except Exception as exc:
        file_path.unlink(missing_ok=True)
        logger.exception("[UPLOAD] 初始进度写入失败 task_id=%s", task_id)
        raise HTTPException(
            status_code=503, detail=f"进度存储不可用：{type(exc).__name__}"
        ) from exc

    # --- 仅 task_id / file_path / tenant_id 三个小字段投递 Celery ------------
    from app.tasks.sbom_triage import triage_sbom_upload_task

    try:
        triage_sbom_upload_task.apply_async(
            kwargs={
                "task_id": task_id,
                "file_path": str(file_path),
                "tenant_id": current_user.tenant_id,
            },
            task_id=task_id,  # Celery 任务 id 与进度键 task_id 对齐
        )
    except Exception as exc:  # broker 不可达：干净 503 + 清理现场
        file_path.unlink(missing_ok=True)
        try:
            get_redis().delete(progress_key(task_id))
        except Exception:
            logger.warning("[UPLOAD] 投递失败后进度清理失败 task_id=%s", task_id)
        logger.exception("[UPLOAD] 投递失败 task_id=%s", task_id)
        raise HTTPException(
            status_code=503, detail=f"任务队列不可用：{type(exc).__name__}"
        ) from exc

    logger.info(
        "[UPLOAD] queued task_id=%s tenant_id=%s role=%s mode=%s bytes=%d filename=%s",
        task_id, current_user.tenant_id, current_user.role, mode, written, filename,
    )
    return {
        "task_id": task_id,
        "status": "QUEUED",
        "stage": "queued",
        "poll_url": f"/api/triage/tasks/{task_id}",
    }
