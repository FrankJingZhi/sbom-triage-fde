"""Day 6：Instructor 结构化研判服务（强校验输出 VulnTriageResult）。

架构约定（与既有 triage.py / embedding.py 保持一致）：
  - LLM 网关走 OpenAI 兼容接口，配置来自项目根目录 .env：
    LLM_API_KEY / LLM_BASE_URL / LLM_MODEL；
  - instructor.from_openai(..., mode=instructor.Mode.JSON)：部分国产/中转
    模型不支持 strict tool calling，JSON mode 兼容性最好；
  - 输出必须通过 app.schemas.triage.VulnTriageResult 全部硬校验
    （CVE 格式 / 溯源父块非空 / upgrade 必带版本），校验失败由
    Instructor 自动携带错误信息重试，最多 max_retries 次。

烟雾验证（仓库根目录）：
    backend/.venv/Scripts/python.exe backend/app/services/structured_triage.py   (Windows Git Bash)
    backend/.venv/bin/python backend/app/services/structured_triage.py           (Linux/macOS)
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from pathlib import Path

import instructor
from openai import OpenAI

# --- 路径引导：支持直接以脚本方式运行（python backend/app/services/...） -----
BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.sanitizer import (  # noqa: E402
    RequestSanitizer,
    log_sanitizer_outbound,
)
from app.schemas.triage import VulnTriageResult  # noqa: E402

logger = logging.getLogger(__name__)


def _classify_failure_reason(error: Exception) -> str:
    """把 pydantic/Instructor 校验错误归类为可读的失败原因标签。

    - no_safe_version_in_registry：离线库中该包无任何可用候选版本
      （典型 0-day：pkg_registry_index 无安全修复版本）；
    - invalid_version：推荐版本不存在于 pkg_registry_index（模型虚构版本号）；
    - schema_validation_failed：其余 Schema 硬校验失败（非法 CVE / 空溯源等）。
    """
    message = str(error)
    if "不存在于离线制品库" in message or "pkg_registry_index" in message:
        if "选择：[]" in message:
            return "no_safe_version_in_registry"
        return "invalid_version"
    return "schema_validation_failed"


_SYSTEM_PROMPT = (
    "你是企业开源合规与安全研判助手。只依据提供的漏洞信息与合规条款作答，"
    "不得编造条款或版本号。输出 JSON 对象，字段要求：\n"
    "- cve_id：漏洞编号，必须与输入一致，格式 CVE-YYYY-NNNN（大写）；\n"
    "- pkg_name：组件名；\n"
    "- action：只能是 upgrade / exempt_vex / manual_review 之一；\n"
    "- recommended_version：action=upgrade 时必须给出明确的目标版本号；\n"
    "- confidence：0 到 1 之间的置信度；\n"
    "- rationale：简体中文研判依据，至少 10 个字符，引用条款时说明 parent_id；\n"
    "- source_parent_ids：本次研判实际引用的合规父块 ID 列表（正整数，"
    "绝不能为空列表），取自输入的合规条款 parent_id。"
)


def _build_client() -> instructor.Instructor:
    """按 .env 中的 OpenAI 兼容网关配置构造 Instructor 客户端（JSON mode）。"""
    api_key = os.getenv("LLM_API_KEY", "")
    base_url = os.getenv("LLM_BASE_URL") or None
    if not api_key:
        raise RuntimeError("缺少 LLM_API_KEY 环境变量（请检查项目根目录 .env）")
    return instructor.from_openai(
        OpenAI(api_key=api_key, base_url=base_url, timeout=120.0, max_retries=0),
        mode=instructor.Mode.JSON,
    )


def run_structured_triage(
    vuln_context: str,
    compliance_context: str,
    max_retries: int = 3,
    validation_context: dict | None = None,
    retry_hook=None,
    sanitizer: RequestSanitizer | None = None,
    trace_collector=None,
) -> VulnTriageResult:
    """调用 LLM 网关做结构化研判，返回通过全部硬校验的 VulnTriageResult。

    校验失败（非法 CVE / 空溯源 / upgrade 缺版本等）时，Instructor 会把
    pydantic 错误回传给模型自动修正，最多重试 max_retries 次后抛出异常。

    Day 7 扩展：
      - validation_context：透传给 pydantic 的校验上下文（instructor 的
        create 参数名为 context=，validation_context= 会被静默忽略，
        这里显式映射，切勿改回）；供离线版本存在性硬校验回调使用。
      - retry_hook：每次校验失败触发一次的无参回调（用于统计重试次数）。

    Day 13 扩展：
      - sanitizer：请求级脱敏器（HTTP 链路由 run_guarded_triage 传入并
        已完成脱敏，此处 sanitize 为幂等兜底）；未传入时（离线脚本直调）
        创建独立实例，保证任何结构化调用外发前都经过脱敏；
      - 真正发起 API 请求前打印 [SANITIZER_OUTBOUND] 完整外发 messages；
      - LLM 输出（含 rationale 中回显的占位符）返回前统一本地还原。

    Day 21 扩展（无侵入可观测，默认关闭）：
      - trace_collector：LLM attempt 观察者（可选，observability 领域对象）。传入时把
        Instructor hooks（completion:kwargs / completion:response /
        parse:error）挂到收集器，逐次 attempt 上报 Generation / 整体响应时延 /
        usage / 版本校验 Span；不传时行为与 Day 6-20 完全一致，零额外开销。
        收集器所有回调 Fail-Open，观测失败绝不影响重试链路。
    """
    model = os.getenv("LLM_MODEL", "")
    if not model:
        raise RuntimeError("缺少 LLM_MODEL 环境变量（请检查项目根目录 .env）")
    client = _build_client()
    # Day 9：每次校验失败都打结构化日志（cve_id / attempt n/max_retries / 原因）。
    # cve_id 从漏洞上下文提取，不改调用签名（Day 7/8 的 runner 契约保持不变）。
    cve_match = re.search(r"CVE-\d{4}-\d{4,}", vuln_context)
    cve_id = cve_match.group(0) if cve_match else None
    failure_counter = {"count": 0}

    def _on_parse_error(error: Exception, **hook_kwargs) -> None:
        failure_counter["count"] += 1
        if retry_hook is not None:
            retry_hook()
        # tenacity attempt_number 从 1 起（初次=1，重试=2..max_retries+1），
        # 日志口径封顶为 max_retries，清晰呈现 attempt 1/3、2/3、3/3。
        attempt_number = int(
            hook_kwargs.get("attempt_number") or failure_counter["count"]
        )
        is_last = bool(hook_kwargs.get("is_last_attempt"))
        logger.warning(
            json.dumps(
                {
                    "event": (
                        "TRIAGE_VALIDATION_FAILED"
                        if is_last
                        else "TRIAGE_VALIDATION_RETRY"
                    ),
                    "cve_id": cve_id,
                    "attempt": f"{min(attempt_number, max_retries)}/{max_retries}",
                    "reason": _classify_failure_reason(error),
                    "max_retries": max_retries,
                    "is_last_attempt": is_last,
                    "error": str(error)[:300],
                },
                ensure_ascii=False,
            )
        )

    client.hooks.on("parse:error", _on_parse_error)
    # Day 21：可选 Langfuse 观测收集器（无侵入挂载，Fail-Open）
    if trace_collector is not None:
        try:
            client.hooks.on("completion:kwargs", trace_collector.on_completion_kwargs)
            client.hooks.on("completion:response", trace_collector.on_completion_response)
            client.hooks.on("parse:error", trace_collector.on_parse_error)
        except Exception:  # noqa: BLE001 —— 观测挂载失败绝不影响研判
            logger.debug("[LANGFUSE] hooks 挂载失败（已忽略）", exc_info=True)
    user_prompt = (
        f"【漏洞信息】\n{vuln_context}\n\n"
        f"【合规条款（含 parent_id）】\n{compliance_context}\n\n"
        "请输出结构化研判 JSON。source_parent_ids 只能取上文出现过的 parent_id。"
    )
    # Day 13：外发前统一脱敏（幂等：上游已脱敏时占位符不会被二次匹配）
    sanitizer = sanitizer if sanitizer is not None else RequestSanitizer()
    messages = [
        {"role": "system", "content": sanitizer.sanitize(_SYSTEM_PROMPT)},
        {"role": "user", "content": sanitizer.sanitize(user_prompt)},
    ]
    log_sanitizer_outbound(
        messages, sanitizer, channel="triage.structured", model=model
    )
    result = client.chat.completions.create(
        model=model,
        response_model=VulnTriageResult,
        max_retries=max_retries,
        context=validation_context,
        temperature=0.2,
        messages=messages,
    )
    # Day 13：LLM 输出本地还原（rationale 等文本字段可能回显占位符）
    for field_name in ("rationale", "pkg_name", "recommended_version"):
        value = getattr(result, field_name, None)
        if isinstance(value, str):
            setattr(result, field_name, sanitizer.desanitize(value))
    return result


if __name__ == "__main__":
    # 显式 UTF-8 输出，避免 Windows 控制台 GBK 编码报错
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass

    # CLI 入口统一加载项目根目录 .env（不覆盖已导出的环境变量）
    from dotenv import load_dotenv

    load_dotenv(BACKEND_DIR.parent / ".env", encoding="utf-8", override=False)

    # 公开模拟数据：lodash 命令注入漏洞（CVE-2021-23337），无任何敏感信息
    _demo_vuln = (
        "CVE-2021-23337：npm 组件 lodash 4.17.20 存在命令注入漏洞"
        "（template 函数），官方修复版本 4.17.21，严重级别 HIGH，"
        "依赖范围 runtime_direct。"
    )
    _demo_compliance = (
        "parent_id=1《开源组件安全处置规范》第 3.2 节：HIGH 及以上级别漏洞"
        "须在 7 个自然日内升级至官方修复版本；存在官方修复版本时优先升级，"
        "不建议豁免。"
    )
    result = run_structured_triage(_demo_vuln, _demo_compliance)
    print(result.model_dump_json(indent=2))
