"""Day 16/19：批量研判 Redis 进度读写（API 与 Worker 共用的唯一事实源）。

Key 契约：
    sbom:batch:{task_id}:progress
    - Day 16 /api/triage/batch：TTL 3600 秒（PROGRESS_TTL_SECONDS）
    - Day 17/19 /api/triage/upload：TTL 86400 秒（UPLOAD_PROGRESS_TTL_SECONDS）
    JSON 必含：task_id / tenant_id / status / stage / updated_at（UTC ISO-8601）
    Day 16 另含 batch_id / total / processed / succeeded / skipped_dev_only / failed
    Day 17 另含 filename / stage_label / percent / dev_only_skipped / failed_count / errors

status: QUEUED / PENDING / RUNNING / COMPLETED / FAILED（Celery FAILURE 兜底）
stage:  queued / parsing / denoising / triaging / completed / failed（Day 16: done）

租户红线：进度 JSON 自带 tenant_id，查询接口据此校验归属，
非本租户（非全局审计角色）一律 403（Day 17 升级；sec_auditor 全局审计例外），
防跨租户偷看任务进度。
"""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any

import redis

PROGRESS_TTL_SECONDS = 3600
UPLOAD_PROGRESS_TTL_SECONDS = 86400
DEFAULT_BATCH_TASK_STALE_SECONDS = 90

logger = logging.getLogger(__name__)

# 非终态集合（queued/pending/processing/running 大小写不敏感）；终态不做心跳超时判定
_NON_TERMINAL_STATUSES = frozenset({"queued", "pending", "processing", "running"})
_TERMINAL_STATUSES = frozenset({"completed", "succeeded", "failed", "failure", "success", "revoked"})


def utc_now_iso() -> str:
    """UTC ISO-8601 心跳时间戳（毫秒精度，+00:00 后缀）。"""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def parse_heartbeat(value: Any) -> datetime | None:
    """解析 updated_at；仅接受带时区的 ISO-8601，naive/非法一律 None。"""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        return None
    return dt.astimezone(timezone.utc)


def stale_threshold_seconds() -> int:
    """可配置心跳超时阈值：BATCH_TASK_STALE_SECONDS，默认 90 秒；非法回退默认。"""
    raw = os.getenv("BATCH_TASK_STALE_SECONDS", "").strip()
    if not raw:
        return DEFAULT_BATCH_TASK_STALE_SECONDS
    try:
        value = int(raw)
    except ValueError:
        logger.warning(
            "[BATCH] BATCH_TASK_STALE_SECONDS=%r 非法，回退默认 %s 秒",
            raw, DEFAULT_BATCH_TASK_STALE_SECONDS,
        )
        return DEFAULT_BATCH_TASK_STALE_SECONDS
    if value <= 0:
        logger.warning(
            "[BATCH] BATCH_TASK_STALE_SECONDS=%r 非正数，回退默认 %s 秒",
            raw, DEFAULT_BATCH_TASK_STALE_SECONDS,
        )
        return DEFAULT_BATCH_TASK_STALE_SECONDS
    return value


def evaluate_staleness(
    status: Any,
    updated_at: Any,
    *,
    now: datetime | None = None,
    threshold: int | None = None,
) -> dict[str, Any]:
    """非终态 + 心跳超阈值 => is_stale=True；绝不伪造成功状态。

    返回 {is_stale, stale_seconds, stale_reason}：
      - stale_seconds：距最后心跳的秒数（无法解析时为 None）；
      - stale_reason：仅 is_stale=True 时给出中文说明，否则 None。
    """
    limit = threshold if threshold is not None else stale_threshold_seconds()
    status_norm = str(status or "").strip().lower()
    if status_norm in _TERMINAL_STATUSES or status_norm not in _NON_TERMINAL_STATUSES:
        return {"is_stale": False, "stale_seconds": None, "stale_reason": None}
    heartbeat = parse_heartbeat(updated_at)
    if heartbeat is None:
        return {
            "is_stale": True,
            "stale_seconds": None,
            "stale_reason": "进度缺少有效 updated_at 心跳，无法确认 Worker 存活，疑似中断",
        }
    current = now or datetime.now(timezone.utc)
    elapsed = max(0.0, (current - heartbeat).total_seconds())
    if elapsed > limit:
        return {
            "is_stale": True,
            "stale_seconds": int(elapsed),
            "stale_reason": f"Worker 超过 {limit}s 无心跳更新，疑似中断",
        }
    return {"is_stale": False, "stale_seconds": int(elapsed), "stale_reason": None}


# 模块级惰性单例（redis-py 客户端线程安全）；prefork 子进程初始化时
# 必须调用 reset_redis_client() 丢弃继承自父进程的连接池。
_client: redis.Redis | None = None
_client_lock = threading.Lock()


def redis_url() -> str:
    """与 celery_app 同源：REDIS_URL 环境变量，默认本机 6379/0。"""
    return os.getenv("REDIS_URL", "redis://localhost:6379/0")


def get_redis() -> redis.Redis:
    """惰性构造 Redis 客户端（decode_responses=True，直接读写 str）。"""
    global _client
    if _client is None:
        with _client_lock:
            if _client is None:
                _client = redis.Redis.from_url(
                    redis_url(),
                    decode_responses=True,
                    socket_connect_timeout=5,
                    socket_timeout=5,
                )
    return _client


def reset_redis_client() -> None:
    """丢弃当前客户端与连接池（worker_process_init 信号中调用）。"""
    global _client
    with _client_lock:
        if _client is not None:
            try:
                _client.connection_pool.disconnect()
            except Exception:  # 断开失败不影响子进程重建客户端
                pass
        _client = None


def progress_key(task_id: str) -> str:
    return f"sbom:batch:{task_id}:progress"


def write_progress(
    task_id: str,
    *,
    batch_id: str,
    tenant_id: str,
    status: str,
    stage: str,
    total: int,
    processed: int,
    succeeded: int,
    skipped_dev_only: int,
    failed: int,
    only_if_absent: bool = False,
    auto_ticketed_count: int | None = None,
    pending_approval_count: int | None = None,
) -> dict[str, Any]:
    """写进度 JSON（SETEX TTL 3600；updated_at 统一 UTC ISO-8601）。

    only_if_absent=True 用于投递接口写 PENDING 占位：SET NX，
    避免与 Worker 已写入的 RUNNING 竞态覆盖。

    闭环升级：双轨分流计数 auto_ticketed_count / pending_approval_count
    仅在显式传入时写入（Day 16 基础字段契约不变，投递占位不带计数）。
    """
    payload = {
        "task_id": task_id,
        "batch_id": batch_id,
        "tenant_id": tenant_id,
        "status": status,
        "stage": stage,
        "total": total,
        "processed": processed,
        "succeeded": succeeded,
        "skipped_dev_only": skipped_dev_only,
        "failed": failed,
        "updated_at": utc_now_iso(),
    }
    if auto_ticketed_count is not None:
        payload["auto_ticketed_count"] = int(auto_ticketed_count)
    if pending_approval_count is not None:
        payload["pending_approval_count"] = int(pending_approval_count)
    value = json.dumps(payload, ensure_ascii=False)
    client = get_redis()
    if only_if_absent:
        client.set(
            progress_key(task_id), value, ex=PROGRESS_TTL_SECONDS, nx=True
        )
    else:
        client.setex(progress_key(task_id), PROGRESS_TTL_SECONDS, value)
    return payload


def read_progress(task_id: str) -> dict[str, Any] | None:
    """读进度 JSON；Key 不存在/已过期/内容损坏时返回 None。"""
    raw = get_redis().get(progress_key(task_id))
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


# --- Day 17/19：批量上传任务进度（与 Day 16 共用 Key 前缀，字段契约升级） -----
# Key 仍为 sbom:batch:{task_id}:progress；TTL 86400（每次写入刷新）。
# 新增字段：filename / stage_label / percent / dev_only_skipped /
#           failed_count / errors；updated_at 统一 UTC ISO-8601 心跳。
UPLOAD_STAGE_LABELS: dict[str, str] = {
    "queued": "已接收文件，等待 Worker 调度",
    "parsing": "正在解析 SBOM 依赖树与漏洞清单",
    "denoising": "正在执行规则前置去噪与入库",
    "triaging": "正在进行 AI 深度研判与版本校验",
    "completed": "批量研判完成",
    "failed": "批量研判失败",
}


def write_upload_progress(
    task_id: str,
    *,
    tenant_id: str,
    filename: str,
    status: str,
    stage: str,
    percent: int,
    total: int = 0,
    processed: int = 0,
    dev_only_skipped: int = 0,
    failed_count: int = 0,
    errors: list[dict[str, Any]] | None = None,
    stage_label: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Day 17/19 上传任务进度写入（SETEX TTL 86400，每次刷新 updated_at/TTL）。

    extra 仅用于投递接口在初始 QUEUED 进度中携带小型调度配置
    （triage_mode / item_delay_ms），Worker 启动时读取一次；
    严禁经此通道塞入大 JSON 原文（文件本体只走 file_path）。
    """
    payload: dict[str, Any] = {
        "task_id": task_id,
        "tenant_id": tenant_id,
        "filename": filename,
        "status": status,
        "stage": stage,
        "stage_label": stage_label or UPLOAD_STAGE_LABELS.get(stage, stage),
        "percent": max(0, min(100, int(percent))),
        "total": total,
        "processed": processed,
        "dev_only_skipped": dev_only_skipped,
        "failed_count": failed_count,
        "errors": errors or [],
        "updated_at": utc_now_iso(),
    }
    if extra:
        payload.update(extra)
    get_redis().setex(
        progress_key(task_id),
        UPLOAD_PROGRESS_TTL_SECONDS,
        json.dumps(payload, ensure_ascii=False),
    )
    return payload
