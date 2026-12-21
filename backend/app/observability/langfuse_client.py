"""Day 21：Langfuse v2 私有化可观测统一封装（Fail-Open 降级代理）。

红线：
  - 可观测绝不影响业务：LANGFUSE_ENABLED=false / Key 缺失 / SDK 缺失 /
    服务不可达 / 任何埋点异常，一律静默降级为 NoOp（NoOpTrace / NoOpSpan /
    NoOpGeneration），严禁向 SSE 接口或 Celery Worker 抛未捕获异常；
  - 统一 load_dotenv()（根目录 + backend/.env，override=False）兼容
    CLI / FastAPI / Celery / VS Code 调试各入口；
  - 所有写入 Langfuse 的 input/output/metadata/status_message 经统一出口
    结构化递归脱敏（复用 Day 13 RequestSanitizer，保留 dict/list 结构，
    仅对 str 叶子与 dict 键替换为 __TYPE_N__ 占位符），绝不上传明文内网资产；
  - 成本口径：优先真实 LLM usage；流式 / mock 无 usage 时确定性 token
    估算并标记 usage_estimated=True，按 .env 单价
    LLM_INPUT_COST_PER_1M / LLM_OUTPUT_COST_PER_1M 计算 USD 成本，
    以 v2 legacy usage={input,output,total,unit,inputCost,outputCost,totalCost}
    写入（实测 langfuse:2 服务端不识别 usage_details/cost_details 新字段）。

Day 21 复审加固（Codex × Kimi 三轮收敛，见 outputs/FINAL_PLAN.md）：
  - 脱敏主路径在**调用线程**：TraceSanitizer 由观察者创建（生命周期=一个
    Trace），**显式传参**给本模块所有出口，跨 asyncio.to_thread 传实例。
    绝不依赖 contextvar —— 实测 SDK mask 在后台消费线程
    （IngestionConsumer(threading.Thread)）执行，contextvar 不可见；
  - 全局 mask 仅作**无状态兜底**：实测 _apply_mask_in_place 只覆盖
    ("input","output")，**不覆盖 metadata** ⇒ 严禁任何代码直连 SDK
    绕过本模块出口，否则 metadata 明文泄漏；
  - Day 13 红线：Sanitizer 请求级私有，严禁进程级共享映射（跨租户串台）；
    同一 Trace 内跨 span 编号稳定由"同实例 + 锁"保证；
  - 延迟诚实口径：非流式调用不写 completion_start_time（Langfuse 会把它
    展示为 TTFT），只在 metadata 记录 response_latency_ms=整体响应时延。

SDK 版本锁定：langfuse>=2.57,<3.0（与 langfuse/langfuse:2 服务端协议对齐）。
"""

from __future__ import annotations

import logging
import math
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

logger = logging.getLogger(__name__)

# SDK 内部 logger 静音：Fail-Open 场景下服务不可达 / NoOp 序列化告警的
# ERROR 刷屏绝不打扰业务日志（观测自身问题只在本模块 debug 级别可见）。
logging.getLogger("langfuse").setLevel(logging.CRITICAL)

# --- 环境引导：与 app.main / celery_app 一致（不覆盖已导出环境变量） ---------
_REPO_ROOT = Path(__file__).resolve().parents[3]
for _env_path in (_REPO_ROOT / ".env", _REPO_ROOT / "backend" / ".env"):
    if _env_path.is_file():
        load_dotenv(_env_path, encoding="utf-8", override=False)

# 惰性单例：进程内共享（SDK 自带后台批量上报线程）；prefork Worker 子进程
# 经 reset_langfuse() 重建，绝不跨 fork 复用父进程上报线程/socket。
_client_lock = threading.Lock()
_client: Any | None = None
_client_resolved = False


def _env_flag(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _build_client() -> Any | None:
    """构造 Langfuse v2 客户端；任何失败（禁用/缺 Key/SDK 异常）返回 None。"""
    if not _env_flag("LANGFUSE_ENABLED", "true"):
        return None
    public_key = os.getenv("LANGFUSE_PUBLIC_KEY", "").strip()
    secret_key = os.getenv("LANGFUSE_SECRET_KEY", "").strip()
    host = os.getenv("LANGFUSE_HOST", "http://localhost:3001").strip()
    if not public_key or not secret_key:
        logger.info("[LANGFUSE] Key 缺失，可观测降级为 NoOp（Fail-Open）")
        return None
    try:
        from langfuse import Langfuse

        client = Langfuse(
            public_key=public_key,
            secret_key=secret_key,
            host=host,
            # 短超时 + 低重试：Langfuse 不可达时快速失败，绝不拖慢业务链路
            timeout=5,
            max_retries=1,
            flush_at=15,
            flush_interval=1.0,
            # 全局兜底脱敏（仅覆盖 input/output；metadata 由本模块出口保证）
            mask=_global_mask,
        )
        return client
    except Exception:  # noqa: BLE001 —— Fail-Open：SDK 导入/初始化失败一律降级
        logger.warning("[LANGFUSE] 客户端初始化失败，降级为 NoOp", exc_info=True)
        return None


def get_langfuse() -> Any | None:
    """进程级惰性单例；返回 None 表示当前环境不可观测（调用方用 NoOp）。"""
    global _client, _client_resolved
    if _client_resolved:
        return _client
    with _client_lock:
        if not _client_resolved:
            _client = _build_client()
            _client_resolved = True
    return _client


def reset_langfuse() -> None:
    """重置单例（Celery prefork 子进程初始化 / 测试切换环境后调用）。

    仅丢弃引用，不 join 父进程上报线程（fork 后子进程线程不存在）。
    """
    global _client, _client_resolved
    with _client_lock:
        _client = None
        _client_resolved = False


def _flush_timeout() -> float:
    """有界 flush 上限（秒）：Langfuse 不可达时绝不阻塞业务/Worker 退出。"""
    try:
        value = float(os.getenv("LANGFUSE_FLUSH_TIMEOUT_SECONDS", "").strip() or 5.0)
        return value if value > 0 else 5.0
    except (TypeError, ValueError):
        return 5.0


def flush_langfuse(timeout: float | None = None) -> None:
    """显式冲刷上报队列（Celery 任务结束 / 进程关停时调用）。

    FastAPI 长驻进程由 SDK 每秒批量上报，不做逐请求 flush；短生命周期
    Worker / 进程退出前不 flush 会丢事件。本函数 Fail-Open，服务不可达 /
    超时绝不抛出。

    Day 21 复审：flush **有界**——SDK flush() 自身无超时参数，这里放
    daemon 线程并 join(timeout)，超时即放弃等待（线程随进程退出），
    保证 Langfuse 长时间不可达时 Worker 与应用关停不被拖住。
    """
    try:
        client = get_langfuse()
        if client is None:
            return
        limit = _flush_timeout() if timeout is None else timeout
        if limit <= 0:
            client.flush()
            return
        worker = threading.Thread(
            target=client.flush, name="langfuse-flush", daemon=True
        )
        worker.start()
        worker.join(limit)
        if worker.is_alive():
            logger.debug("[LANGFUSE] flush 超过 %.1fs 上限，放弃等待（Fail-Open）", limit)
    except Exception:  # noqa: BLE001 —— Fail-Open
        logger.debug("[LANGFUSE] flush 失败（已忽略）", exc_info=True)


def shutdown_observability() -> None:
    """进程/Worker 关停钩子：有界 flush，超时也照常退出（Fail-Open）。"""
    flush_langfuse()


# --- 脱敏：Day 13 RequestSanitizer 的 Trace 作用域包装（请求级私有 + 锁） -----

# fail-closed 固定占位：脱敏自身失败时宁可丢观测，绝不回退原文
SANITIZE_FAILED_DROPPED = "__SANITIZE_FAILED_DROPPED__"


class TraceSanitizer:
    """一个 Trace 生命周期内的脱敏器（请求级私有映射 + 线程安全）。

    Day 13 红线：映射表/计数器实例私有，严禁进程级共享（跨租户串台）。
    同实例保证「同一 Trace 内跨 span / 跨 to_thread 的同一资产占位符编号稳定」；
    锁保证观察者收尾线程与 to_thread 研判线程并发访问安全。
    """

    __slots__ = ("_sanitizer", "_lock")

    def __init__(self) -> None:
        from app.core.sanitizer import RequestSanitizer

        self._sanitizer = RequestSanitizer()
        self._lock = threading.Lock()

    def mask(self, payload: Any) -> Any:
        """结构化递归脱敏：保留 dict/list 结构，仅脱敏 str 叶子与 dict 键。"""
        with self._lock:
            return self._walk(payload)

    def _walk(self, value: Any) -> Any:
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, str):
            return self._sanitizer.sanitize(value)
        if isinstance(value, dict):
            # dict 键同样可能含敏感资产（如以 IP 为键），一并脱敏
            return {self._sanitizer.sanitize(str(k)): self._walk(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._walk(v) for v in value]
        # 未知类型（datetime / pydantic / 自定义对象）：转字符串后脱敏，
        # 绝不原样交给 SDK 序列化（repr 可能携带明文）
        return self._sanitizer.sanitize(str(value))

    def close(self) -> None:
        """Trace 收尾释放映射（回收顺序：停写 -> finalize -> flush -> 清映射）。"""
        with self._lock:
            self._sanitizer = None  # type: ignore[assignment]


def sanitize_for_trace(payload: Any, sanitizer: TraceSanitizer | None = None) -> Any:
    """统一出口脱敏（主路径）。

    sanitizer 由观察者显式传入（Trace 作用域，编号稳定）；未传时退化为
    临时实例（仍然安全，仅编号从 1 重启）。任何异常 fail-closed 丢弃载荷。
    """
    try:
        scoped = sanitizer if sanitizer is not None else TraceSanitizer()
        return scoped.mask(payload)
    except Exception:  # noqa: BLE001 —— fail-closed：绝不回退原文
        logger.debug("[LANGFUSE] 脱敏失败，载荷已丢弃", exc_info=True)
        return SANITIZE_FAILED_DROPPED


def _global_mask(data: Any) -> Any:
    """SDK 全局 mask 兜底（无状态临时实例）。

    实测：mask 在 SDK 后台消费线程执行且只覆盖 input/output，取不到
    Trace 作用域实例 ⇒ 这里只能用临时实例兜"漏网之鱼"，编号可能重启。
    主路径仍是本模块出口脱敏（覆盖 metadata）。异常 fail-closed。
    """
    try:
        return TraceSanitizer().mask(data)
    except Exception:  # noqa: BLE001 —— fail-closed
        return SANITIZE_FAILED_DROPPED


# --- Token / 成本估算 ---------------------------------------------------------

_DEFAULT_INPUT_COST_PER_1M = 0.27
_DEFAULT_OUTPUT_COST_PER_1M = 1.10


def _estimate_tokens(text: str) -> int:
    """确定性 token 估算（无 tiktoken 依赖）：CJK 字符 ≈ 1 token，
    其余字符 ≈ 4 chars / token；空文本 0。同一输入恒定同一输出。
    """
    if not text:
        return 0
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    other = len(text) - cjk
    return cjk + math.ceil(other / 4)


def _text_of(payload: Any) -> str:
    if payload is None:
        return ""
    if isinstance(payload, str):
        return payload
    try:
        import json

        return json.dumps(payload, ensure_ascii=False, default=str)
    except Exception:  # noqa: BLE001
        return str(payload)


def _price(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, "").strip() or default)
        return value if value >= 0 else default
    except (TypeError, ValueError):
        return default


def estimate_usage_and_cost(
    input_tokens: int | None = None,
    output_tokens: int | None = None,
    *,
    input_text: Any = None,
    output_text: Any = None,
) -> dict[str, Any]:
    """统一 usage/cost 计算：优先真实 usage，缺失时确定性估算。

    返回 {"usage_details": {...}, "cost_details": {...}, "metadata": {...}}：
      - usage_details：v2 标准 {"input", "output", "total"}（unit=TOKENS）；
      - cost_details：{"input", "output", "total"}（USD，按 .env 单价）；
      - metadata：{"usage_estimated": bool, "usage_unit": "TOKENS", 单价快照}。
    """
    estimated = False
    if input_tokens is None:
        input_tokens = _estimate_tokens(_text_of(input_text))
        estimated = True
    if output_tokens is None:
        output_tokens = _estimate_tokens(_text_of(output_text))
        estimated = True
    input_tokens = max(int(input_tokens), 0)
    output_tokens = max(int(output_tokens), 0)
    in_price = _price("LLM_INPUT_COST_PER_1M", _DEFAULT_INPUT_COST_PER_1M)
    out_price = _price("LLM_OUTPUT_COST_PER_1M", _DEFAULT_OUTPUT_COST_PER_1M)
    input_cost = round(input_tokens * in_price / 1_000_000, 8)
    output_cost = round(output_tokens * out_price / 1_000_000, 8)
    return {
        "usage_details": {
            "input": input_tokens,
            "output": output_tokens,
            "total": input_tokens + output_tokens,
        },
        "cost_details": {
            "input": input_cost,
            "output": output_cost,
            "total": round(input_cost + output_cost, 8),
        },
        "metadata": {
            "usage_estimated": estimated,
            "usage_unit": "TOKENS",
            "input_cost_per_1m": in_price,
            "output_cost_per_1m": out_price,
        },
    }


def usage_payload(uc: dict[str, Any]) -> dict[str, Any]:
    """把 estimate_usage_and_cost 的结果转换为 v2 标准 usage 对象。

    实测：langfuse/langfuse:2（2.95.x）服务端不识别 SDK 2.60 的
    usage_details / cost_details 新字段（那是 v3/Cloud 协议），必须用
    v2 legacy usage={input, output, total, unit, inputCost, outputCost,
    totalCost} 才能在后台正确展示 Token 与非零成本明细。
    """
    usage = uc.get("usage_details") or {}
    cost = uc.get("cost_details") or {}
    return {
        "input": int(usage.get("input", 0)),
        "output": int(usage.get("output", 0)),
        "total": int(usage.get("total", 0)),
        "unit": "TOKENS",
        "inputCost": float(cost.get("input", 0.0)),
        "outputCost": float(cost.get("output", 0.0)),
        "totalCost": float(cost.get("total", 0.0)),
    }


def _usage_from_llm(usage: Any) -> tuple[int | None, int | None]:
    """从 OpenAI 兼容 usage 对象/dict 提取 prompt/completion tokens。"""
    if usage is None:
        return None, None
    try:
        get = usage.get if isinstance(usage, dict) else lambda k, d=None: getattr(usage, k, d)
        return (
            get("prompt_tokens") or get("input_tokens"),
            get("completion_tokens") or get("output_tokens"),
        )
    except Exception:  # noqa: BLE001
        return None, None


# --- NoOp 降级代理（Fail-Open：任何方法调用/属性访问都安全无操作） -------------

class _NoOpBase:
    """通用 NoOp：任意方法返回自身（链式安全），任意属性返回 NoOp。"""

    def __getattr__(self, name: str) -> Any:
        def _noop(*args: Any, **kwargs: Any) -> "_NoOpBase":
            return self
        return _noop

    def __bool__(self) -> bool:
        return True


class NoOpTrace(_NoOpBase):
    """Langfuse 不可用时的 Trace 替身：span/generation/update/end 全部无操作。"""

    id = None


class NoOpSpan(_NoOpBase):
    """Span 替身：update/end/span/generation 无操作。"""

    id = None


class NoOpGeneration(_NoOpBase):
    """Generation 替身：update/end 无操作。"""

    id = None


def start_trace(
    *,
    name: str,
    user_id: str | None = None,
    session_id: str | None = None,
    tags: list[str] | None = None,
    input: Any = None,
    metadata: dict[str, Any] | None = None,
    sanitizer: TraceSanitizer | None = None,
) -> Any:
    """创建顶层 Trace（Fail-Open：失败返回 NoOpTrace）。

    sanitizer 为观察者显式传入的 Trace 作用域脱敏器（编号稳定）；
    input/metadata 在调用线程完成脱敏后才交给 SDK。
    """
    try:
        client = get_langfuse()
        if client is None:
            return NoOpTrace()
        return client.trace(
            name=name,
            user_id=user_id,
            session_id=session_id,
            tags=list(tags or []),
            input=sanitize_for_trace(input, sanitizer) if input is not None else None,
            metadata=sanitize_for_trace(metadata, sanitizer) if metadata else None,
        )
    except Exception:  # noqa: BLE001 —— Fail-Open
        logger.debug("[LANGFUSE] start_trace 失败（NoOp 降级）", exc_info=True)
        return NoOpTrace()


def _safe_kwargs(kwargs: dict[str, Any], sanitizer: TraceSanitizer | None) -> dict[str, Any]:
    """观测 kwargs 统一脱敏 input/output/metadata/status_message（调用线程）。"""
    out = dict(kwargs)
    for key in ("input", "output", "metadata", "status_message"):
        if out.get(key) is not None:
            out[key] = sanitize_for_trace(out[key], sanitizer)
    return out


def start_span(
    parent: Any, *, name: str, sanitizer: TraceSanitizer | None = None, **kwargs: Any
) -> Any:
    """在 Trace/Span 下创建子 Span（Fail-Open：失败返回 NoOpSpan）。"""
    try:
        if parent is None or isinstance(parent, (NoOpTrace, NoOpSpan, NoOpGeneration)):
            return NoOpSpan()
        return parent.span(name=name, **_safe_kwargs(kwargs, sanitizer))
    except Exception:  # noqa: BLE001 —— Fail-Open
        logger.debug("[LANGFUSE] start_span 失败（NoOp 降级）", exc_info=True)
        return NoOpSpan()


def start_generation(
    parent: Any, *, name: str, sanitizer: TraceSanitizer | None = None, **kwargs: Any
) -> Any:
    """在 Trace/Span 下创建 LLM Generation（Fail-Open：失败返回 NoOpGeneration）。"""
    try:
        if parent is None or isinstance(parent, (NoOpTrace, NoOpSpan, NoOpGeneration)):
            return NoOpGeneration()
        return parent.generation(name=name, **_safe_kwargs(kwargs, sanitizer))
    except Exception:  # noqa: BLE001 —— Fail-Open
        logger.debug("[LANGFUSE] start_generation 失败（NoOp 降级）", exc_info=True)
        return NoOpGeneration()


def safe_update(
    obs: Any, *, sanitizer: TraceSanitizer | None = None, **kwargs: Any
) -> None:
    """安全更新 Trace/Span/Generation（Fail-Open）。"""
    try:
        if obs is not None:
            obs.update(**_safe_kwargs(kwargs, sanitizer))
    except Exception:  # noqa: BLE001 —— Fail-Open
        logger.debug("[LANGFUSE] update 失败（已忽略）", exc_info=True)


def safe_end(
    obs: Any, *, sanitizer: TraceSanitizer | None = None, **kwargs: Any
) -> None:
    """安全闭合 Span/Generation（Fail-Open；NoOp 天然无操作）。"""
    try:
        if obs is not None:
            obs.end(**_safe_kwargs(kwargs, sanitizer))
    except Exception:  # noqa: BLE001 —— Fail-Open
        logger.debug("[LANGFUSE] end 失败（已忽略）", exc_info=True)


def utcnow() -> datetime:
    """带时区 UTC 当前时间（Langfuse start_time/end_time 等字段用）。"""
    return datetime.now(timezone.utc)


# --- LLM Generation 观测收集器（供 structured_triage 无侵入挂载） -------------

class LLMTraceCollector:
    """收集一次结构化研判的 LLM 过程证据（每次 attempt 一个 Generation）。

    由调用方（SSE / Celery）创建并持有 Span 树；通过 run_guarded_triage ->
    run_structured_triage 的可选 trace_collector kwarg 无侵入透传。
    Instructor hooks（completion:kwargs / completion:response / parse:error）
    逐次回调本收集器：
      - attempt N 的 Generation 名为 llm_triage_attempt_N；
      - 非流式响应不写 completion_start_time，metadata.response_latency_ms
        记录从请求发起到整体响应到达的毫秒数；
      - usage 优先真实返回，缺失时确定性估算（usage_estimated=True）；
      - 每次版本校验失败生成 registry_version_check Span（含 retry_reason）。
    收集器所有回调 Fail-Open：观测失败绝不影响 Instructor 重试链路。
    """

    def __init__(
        self, parent: Any, *, model: str = "", sanitizer: TraceSanitizer | None = None
    ) -> None:
        self.parent = parent
        self.model = model
        # Trace 作用域脱敏器：由观察者显式传入（跨 to_thread 传实例，非 contextvar）
        self.sanitizer = sanitizer
        self.attempts: list[dict[str, Any]] = []
        self.version_checks: list[dict[str, Any]] = []
        self._current: dict[str, Any] | None = None
        self._finalized = False
        self._summary_cache: dict[str, Any] | None = None

    # -- Instructor hooks ----------------------------------------------------

    def on_completion_kwargs(self, **kwargs: Any) -> None:
        """每次外发 LLM 请求前：开一个 llm_triage_attempt_N Generation。"""
        try:
            attempt = len(self.attempts) + 1
            messages = kwargs.get("messages")
            gen = start_generation(
                self.parent,
                name=f"llm_triage_attempt_{attempt}",
                sanitizer=self.sanitizer,
                model=kwargs.get("model") or self.model,
                input=messages,
                start_time=utcnow(),
                model_parameters={
                    "temperature": kwargs.get("temperature"),
                    "max_retries": kwargs.get("max_retries"),
                },
            )
            entry = {
                "attempt": attempt,
                "generation": gen,
                "start": utcnow(),
                "input_text": _text_of(messages),
                "usage": None,
                "output": None,
                "error": None,
            }
            self.attempts.append(entry)
            self._current = entry
        except Exception:  # noqa: BLE001 —— Fail-Open
            logger.debug("[LANGFUSE] on_completion_kwargs 失败", exc_info=True)

    def on_completion_response(self, response: Any) -> None:
        """LLM 响应到达：记录整体响应时延、真实 usage 与输出。"""
        try:
            entry = self._current
            if entry is None:
                return
            now = utcnow()
            # instructor JSON mode 是非流式调用：这里只能测整体响应时延，
            # 不能写 completion_start_time 让 Langfuse 误显示为 TTFT。
            entry["response_latency_ms"] = round(
                (now - entry["start"]).total_seconds() * 1000, 3
            )
            entry["usage"] = getattr(response, "usage", None)
            content = None
            try:
                choices = getattr(response, "choices", None) or []
                if choices:
                    content = getattr(choices[0].message, "content", None)
            except Exception:  # noqa: BLE001
                content = None
            entry["output"] = content
        except Exception:  # noqa: BLE001 —— Fail-Open
            logger.debug("[LANGFUSE] on_completion_response 失败", exc_info=True)

    def on_parse_error(self, error: Exception, **hook_kwargs: Any) -> None:
        """结构化/版本校验失败：闭合当前 Generation + 记 registry_version_check。"""
        try:
            from app.services.structured_triage import _classify_failure_reason

            entry = self._current
            attempt = int(hook_kwargs.get("attempt_number") or len(self.attempts))
            reason = _classify_failure_reason(error)
            is_last = bool(hook_kwargs.get("is_last_attempt"))
            if entry is not None:
                entry["error"] = str(error)[:500]
                self._close_attempt(entry, level="WARNING", status_message=str(error)[:300])
                self._current = None
            check = {
                "attempt": attempt,
                "proposed_version": _extract_proposed_version(entry),
                "is_valid": False,
                "retry_reason": reason,
                "fallback_to_manual": is_last,
            }
            self.version_checks.append(check)
            span = start_span(
                self.parent, name="registry_version_check",
                sanitizer=self.sanitizer,
                start_time=utcnow(), metadata=check,
            )
            safe_end(span, output=check, sanitizer=self.sanitizer)
        except Exception:  # noqa: BLE001 —— Fail-Open
            logger.debug("[LANGFUSE] on_parse_error 失败", exc_info=True)

    # -- 收尾 ------------------------------------------------------------------

    def _close_attempt(
        self, entry: dict[str, Any], *, level: str = "DEFAULT",
        status_message: str | None = None,
    ) -> None:
        if entry.get("closed"):
            return
        entry["closed"] = True
        input_tokens, output_tokens = _usage_from_llm(entry.get("usage"))
        uc = estimate_usage_and_cost(
            input_tokens, output_tokens,
            input_text=entry.get("input_text"), output_text=entry.get("output"),
        )
        metadata = {
            **uc["metadata"],
            "attempt": entry["attempt"],
            "response_latency_ms": entry.get("response_latency_ms"),
        }
        entry["usage_cost"] = uc
        safe_end(
            entry["generation"],
            sanitizer=self.sanitizer,
            end_time=utcnow(),
            output=entry.get("output"),
            usage=usage_payload(uc),
            metadata=metadata,
            level=level,
            status_message=status_message,
        )

    def finalize(self, *, final_result: Any = None) -> dict[str, Any]:
        """闭合全部未结束 Generation，补记最终成功的版本校验，返回汇总。

        汇总：total_input_tokens / total_output_tokens / total_cost_usd /
        avg_response_latency_ms / retry_count / usage_estimated。
        """
        summary: dict[str, Any] = {
            "total_input_tokens": 0,
            "total_output_tokens": 0,
            "total_cost_usd": 0.0,
            "avg_response_latency_ms": None,
            "llm_attempts": len(self.attempts),
            "version_check_retries": max(len(self.attempts) - 1, 0),
            "usage_estimated": False,
        }
        # finalize_once：幂等，晚到调用不得重复闭合/覆写已定稿的观测
        if self._finalized:
            return self._summary_cache or summary
        self._finalized = True
        try:
            response_latencies: list[float] = []
            for entry in self.attempts:
                self._close_attempt(entry)
                uc = entry.get("usage_cost") or {}
                usage = uc.get("usage_details") or {}
                cost = uc.get("cost_details") or {}
                summary["total_input_tokens"] += usage.get("input", 0)
                summary["total_output_tokens"] += usage.get("output", 0)
                summary["total_cost_usd"] += cost.get("total", 0.0)
                if uc.get("metadata", {}).get("usage_estimated"):
                    summary["usage_estimated"] = True
                if entry.get("response_latency_ms") is not None:
                    response_latencies.append(entry["response_latency_ms"])
            if response_latencies:
                summary["avg_response_latency_ms"] = round(
                    sum(response_latencies) / len(response_latencies), 3
                )
            summary["total_cost_usd"] = round(summary["total_cost_usd"], 8)
            # 最终通过的版本校验（成功后无 parse:error，这里补记 is_valid=True）
            if final_result is not None and self.attempts:
                last = self.attempts[-1]
                if last.get("error") is None:
                    check = {
                        "attempt": last["attempt"],
                        "proposed_version": getattr(final_result, "recommended_version", None),
                        "is_valid": True,
                        "retry_reason": None,
                        "fallback_to_manual": False,
                    }
                    self.version_checks.append(check)
                    span = start_span(
                        self.parent, name="registry_version_check",
                        sanitizer=self.sanitizer,
                        start_time=utcnow(), metadata=check,
                    )
                    safe_end(span, output=check, sanitizer=self.sanitizer)
        except Exception:  # noqa: BLE001 —— Fail-Open
            logger.debug("[LANGFUSE] finalize 失败", exc_info=True)
        self._summary_cache = summary
        return summary


def _extract_proposed_version(entry: dict[str, Any] | None) -> str | None:
    """从失败 attempt 的 LLM 输出 JSON 提取推荐版本（供版本校验 Span）。"""
    try:
        if not entry or not entry.get("output"):
            return None
        import json

        data = json.loads(entry["output"])
        return data.get("recommended_version")
    except Exception:  # noqa: BLE001
        return None
