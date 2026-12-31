"""Day 16：Celery 应用实例（Redis 作为 broker 与 result backend）。

本地启动（仓库根目录，macOS zsh/bash）：
    # prefork（默认；worker_process_init 中已 dispose 父进程 DB 连接池）
    uv --project backend run celery -A app.celery_app:celery_app worker \
        --loglevel=INFO --concurrency=2 --pool=prefork
    # threads（macOS 上可规避 fork + Objective-C 运行时问题）
    uv --project backend run celery -A app.celery_app:celery_app worker \
        --loglevel=INFO --concurrency=4 --pool=threads

红线：
  - 入口统一 load_dotenv() 加载项目根目录 .env（显式 utf-8）；
  - prefork 模式严禁跨进程复用父进程 SQLAlchemy 连接：
    worker_process_init 信号中 engine.dispose()，且任务内按需独立建会话；
  - result_extended=True：result backend 额外保存任务 kwargs，
    供进度查询接口在 Redis 进度过期后仍能校验 tenant_id 归属。
"""

from __future__ import annotations

import os
from pathlib import Path

from celery import Celery
from celery.signals import worker_process_init, worker_shutdown
from dotenv import load_dotenv

# --- 环境引导：与 app.main 一致，兼容从仓库根目录或 backend 目录启动 ---------
_REPO_ROOT = Path(__file__).resolve().parents[2]
for _env_path in (_REPO_ROOT / ".env", _REPO_ROOT / "backend" / ".env"):
    if _env_path.is_file():
        load_dotenv(_env_path, encoding="utf-8", override=False)

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

celery_app = Celery(
    "sbom_triage",
    broker=REDIS_URL,
    backend=REDIS_URL,
    # 自动发现并注册 sbom_triage 任务模块
    include=["app.tasks.sbom_triage", "app.tasks.repo_scan"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="Asia/Shanghai",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    # 在 result backend 中保存 args/kwargs（进度接口过期兜底校验租户归属）
    result_extended=True,
    # 结果保留 1 小时，与进度 Key TTL 对齐
    result_expires=3600,
    # Redis broker 默认 visibility_timeout=1h：real 模式大批量（数百条 LLM 研判）
    # 可能超过 1h，超时会被误判丢失而重复投递。拉大到 24h 与上传进度 TTL 对齐；
    # Worker 被强杀（kill -9）后任务最长 24h 才会自动重投递，日常重启用 Ctrl+C
    # 温关停（立即归还队列）。
    broker_transport_options={"visibility_timeout": 86400},
)


@worker_process_init.connect
def _dispose_inherited_db_pool(**_kwargs) -> None:
    """prefork 子进程初始化：丢弃从父进程继承的 DB 连接池与 Redis 连接池。

    fork 后父进程的 socket 绝不能被子进程复用（协议串包/连接错乱）；
    dispose() 只丢弃池内连接对象，子进程首次执行任务时按需重新建连。
    threads 池不触发本信号，模块级惰性单例天然线程安全。
    """
    from app.db.session import engine
    from app.observability.langfuse_client import reset_langfuse
    from app.services.batch_progress import reset_redis_client

    engine.dispose()
    reset_redis_client()
    # Day 21：Langfuse 上报线程同样不可跨 fork 复用，子进程按需重建
    reset_langfuse()


@worker_shutdown.connect
def _flush_observability_on_worker_shutdown(**_kwargs) -> None:
    """Day 21：Worker 关停前做有界 flush，超时也保证退出（Fail-Open）。"""
    from app.observability import flush_observability

    flush_observability()
