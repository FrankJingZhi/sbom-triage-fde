"""可观测性对外门面（业务/引导层只依赖本模块的中性 API）。

红线：业务代码不得 import langfuse SDK 或本目录内部实现细节；
需要新增埋点时，在 triage_observer.py 增加领域观察者/语义方法。
"""

from __future__ import annotations

from typing import Any

from app.observability.langfuse_client import shutdown_observability


def flush_observability() -> None:
    """进程/Worker 关停时的有界冲刷（Fail-Open，超时也照常退出）。"""
    shutdown_observability()


def install_fastapi_shutdown(app: Any) -> None:
    """把有界 flush 挂到 FastAPI 关停事件（引导层一行调用，业务零感知）。

    用 Starlette 的 add_event_handler（非弃用 API），避免 on_event 的
    DeprecationWarning 污染测试输出。
    """
    try:
        app.add_event_handler("shutdown", flush_observability)
    except Exception:  # noqa: BLE001 —— Fail-Open：观测钩子注册失败不影响启动
        pass
