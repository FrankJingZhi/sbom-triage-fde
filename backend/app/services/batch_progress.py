"""Day 16：批量研判 Redis 进度读写（API 与 Worker 共用的唯一事实源）。

Key 契约（为 Day 17 前端进度条铺路）：
    sbom:batch:{task_id}:progress   TTL 3600 秒
    JSON 字段：task_id / batch_id / tenant_id / status / stage /
               total / processed / succeeded / skipped_dev_only /
               failed / updated_at

status: PENDING / RUNNING / COMPLETED（任务级失败由 Celery FAILURE 表达）
stage:  denoising / triaging / persisting / done

租户红线：进度 JSON 自带 tenant_id，查询接口据此校验归属，
非本租户（非全局审计角色）一律 404，防跨租户偷看任务进度。
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

import redis

PROGRESS_TTL_SECONDS = 3600
_TZ = ZoneInfo("Asia/Shanghai")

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
) -> dict[str, Any]:
    """写进度 JSON（SETEX TTL 3600）。

    only_if_absent=True 用于投递接口写 PENDING 占位：SET NX，
    避免与 Worker 已写入的 RUNNING 竞态覆盖。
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
        "updated_at": datetime.now(_TZ).isoformat(timespec="milliseconds"),
    }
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
