"""Day 9：可控故障注入开关（仅开发/测试启用，生产默认关闭）。

受环境变量 ENABLE_FAULT_INJECTION 控制（默认 "false"）：
  - X-Chaos-Mode: http_500        -> 建流前直接返回干净的 HTTP 500 JSON；
  - X-Chaos-Mode: mid_stream_error -> SSE 推完初始 meta 事件后在流中途抛异常，
    由生成器最外层兜底转为标准 error 帧后优雅收尾。

红线：绝不向前端泄露 Python traceback；开关关闭时请求头一律忽略。
"""

from __future__ import annotations

import os

from fastapi.responses import JSONResponse

CHAOS_HTTP_500 = "http_500"
CHAOS_MID_STREAM_ERROR = "mid_stream_error"

# 中途注入异常的错误码（error 帧 code 字段）
CHAOS_MID_STREAM_CODE = "CHAOS_MID_STREAM_ERROR"


def fault_injection_enabled() -> bool:
    """每次请求动态读取环境变量，便于测试 monkeypatch 与运行时开关。"""
    return os.getenv("ENABLE_FAULT_INJECTION", "false").strip().lower() in {
        "1", "true", "yes", "on",
    }


def resolve_chaos_mode(header_value: str | None) -> str | None:
    """解析 X-Chaos-Mode 请求头：开关关闭或取值非法时返回 None（不注入）。"""
    if not fault_injection_enabled():
        return None
    mode = (header_value or "").strip().lower()
    if mode in {CHAOS_HTTP_500, CHAOS_MID_STREAM_ERROR}:
        return mode
    return None


def chaos_http_500_response() -> JSONResponse:
    """建流前的干净 500 JSON 响应（严禁包含 traceback / 内部细节）。"""
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Simulated internal server error",
            "error_code": "CHAOS_HTTP_500",
        },
    )


def maybe_raise_mid_stream(chaos_mode: str | None) -> None:
    """SSE 初始事件推完后调用：命中 mid_stream_error 时抛异常模拟流中途故障。"""
    if chaos_mode == CHAOS_MID_STREAM_ERROR:
        raise RuntimeError("CHAOS_MID_STREAM_ERROR: simulated mid-stream failure")
