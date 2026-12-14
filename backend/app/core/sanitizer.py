"""Day 13：内网敏感资产前置脱敏 + 滑动窗口流式本地还原。

红线：
  - RequestSanitizer 为请求级独立实例：映射表 / 计数器全部实例私有，
    严禁任何全局共享映射字典（并发多租户绝不串台）；
  - 4 类敏感信息按优先级 AKSK > GIT > HOST > IP 依次正则替换为确定性
    占位符（__TYPE_N__，同类型按首次出现顺序从 1 编号）；同一请求内
    相同敏感值恒定映射到同一占位符，保证 LLM 推理上下文一致；
  - desanitize() 用同一映射做无损逆变换；get_audit_records() 仅返回
    副本，供服务端日志与 Day 15 前端审计弹窗使用；
  - StreamDesanitizer 以滑动窗口扣留「可能是占位符前缀」的尾巴，
    feed() 只返回 100% 确定不含残缺占位符的安全文本，flush() 收尾
    保证不丢尾字；保留窗口不超过最长占位符长度。

测试数据一律使用模拟假资产（AKIA…EXAMPLE / 10.x / *.corp 等），
绝不涉及真实内网资产。
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

# 占位符统一格式：__TYPE_N__（如 __AKSK_1__ / __GIT_1__ / __HOST_1__ / __IP_1__）
PLACEHOLDER_RE = re.compile(r"__[A-Z]+_\d+__")
# 占位符的任意严格前缀（如 "__"、"__IP"、"__IP_1_"），用于流式尾巴检测
_PLACEHOLDER_PREFIX_RE = re.compile(r"_(?:_(?:[A-Z]+(?:_\d*_?)?)?)?")

# --- 优先级 1：AKSK / Token / 密钥 ------------------------------------------
_AKSK_RE = re.compile(
    r"AKIA[0-9A-Z]{16}"
    r"|LTAI[a-zA-Z0-9]{12,24}"
    r"|sk-[a-zA-Z0-9_-]{16,}"
    r"|ghp_[a-zA-Z0-9]{20,}"
    r"|glpat-[a-zA-Z0-9_-]{20,}"
)

# --- 优先级 2：Git 仓库路径 / 内网仓库 URL -----------------------------------
# host 允许公网（github.com 的仓库 URL 同样属于内部代码资产线索）；
# 端口 / 路径部分整体纳入同一占位符，保证 desanitize 无损。
_GIT_RE = re.compile(
    r"git@[\w.-]+:[\w./-]+?\.git"
    r"|ssh://git@[\w.-]+(?::\d+)?/[\w./-]+"
    r"|https?://[\w.-]+(?::\d+)?/[\w./-]+?\.git"
)

# --- 优先级 3：私服域名 / 内网域名（含可选端口） ------------------------------
# 仅匹配内网后缀（internal/corp/local/lan）或常见私服前缀
# （nexus./harbor./gitlab./pypi.corp./npm.corp.），绝不触碰
# github.com / nvd.nist.gov / pypi.org 等公开域名。
_HOST_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
_HOST_RE = re.compile(
    r"\b(?:"
    + _HOST_LABEL
    + r"(?:\."
    + _HOST_LABEL
    + r")*\.(?:internal|corp|local|lan)"
    + r"|(?:nexus|harbor|gitlab)\."
    + _HOST_LABEL
    + r"(?:\."
    + _HOST_LABEL
    + r")*"
    + r")(?::\d{1,5})?\b"
)

# --- 优先级 4：内网 IP（RFC1918 + 127.0.0.1，含可选端口） ---------------------
# 前后负向断言防止从更长数字串 / 公网 IP / 版本号中间截取片段。
_IP_RE = re.compile(
    r"(?<![\d.])("
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|127\.0\.0\.1"
    r")(:\d{1,5})?(?![\d.])"
)

# 按优先级从高到低的 (类型, 正则) 序列
_SENSITIVE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AKSK", _AKSK_RE),
    ("GIT", _GIT_RE),
    ("HOST", _HOST_RE),
    ("IP", _IP_RE),
)


class RequestSanitizer:
    """请求级独立脱敏器：一次研判请求一个实例，绝不共享映射状态。"""

    def __init__(self) -> None:
        # 全部为实例私有状态（并发/多租户隔离红线）
        self._original_to_placeholder: dict[str, str] = {}
        self._placeholder_to_original: dict[str, str] = {}
        self._counters: dict[str, int] = {}
        self._audit_records: list[dict[str, str]] = []
        # desanitize 用：占位符按长度降序的确定性替换正则
        self._restore_re: re.Pattern[str] | None = None

    def _placeholder_for(self, kind: str, original: str) -> str:
        """相同敏感值复用同一占位符；新值按类型内首次出现顺序编号。"""
        existing = self._original_to_placeholder.get(original)
        if existing is not None:
            return existing
        self._counters[kind] = self._counters.get(kind, 0) + 1
        placeholder = f"__{kind}_{self._counters[kind]}__"
        self._original_to_placeholder[original] = placeholder
        self._placeholder_to_original[placeholder] = original
        self._audit_records.append(
            {"type": kind, "placeholder": placeholder, "original": original}
        )
        self._restore_re = None  # 映射有新增，重建还原正则
        return placeholder

    def sanitize(self, text: str) -> str:
        """按 AKSK > GIT > HOST > IP 优先级替换全部敏感值为确定性占位符。

        高优先级先替换：已被占位符覆盖的区间不会被低优先级二次匹配
        （占位符本身不含任何敏感模式），Git URL 内的 host/IP 也不会被拆碎。
        """
        if not text:
            return text
        for kind, pattern in _SENSITIVE_PATTERNS:
            text = pattern.sub(lambda m, k=kind: self._placeholder_for(k, m.group(0)), text)
        return text

    def desanitize(self, text: str) -> str:
        """用本请求映射把占位符无损还原为原始敏感值（仅服务端/前端本地使用）。"""
        if not text or not self._placeholder_to_original:
            return text
        if self._restore_re is None:
            keys = sorted(self._placeholder_to_original, key=len, reverse=True)
            self._restore_re = re.compile("|".join(re.escape(k) for k in keys))
        return self._restore_re.sub(lambda m: self._placeholder_to_original[m.group(0)], text)

    def get_mapping(self) -> dict[str, str]:
        """返回 placeholder -> original 映射副本（供 StreamDesanitizer 使用）。"""
        return dict(self._placeholder_to_original)

    def get_audit_records(self) -> list[dict[str, str]]:
        """审计记录副本：[{"type", "placeholder", "original"}]，按命中顺序。"""
        return [dict(record) for record in self._audit_records]


class StreamDesanitizer:
    """滑动窗口流式还原器：feed() 只吐安全文本，flush() 收尾不丢尾字。

    每次 feed：
      1. buffer += chunk，先替换 buffer 中所有已完整出现的占位符；
      2. 检测剩余 buffer 尾部是否存在任意占位符前缀（以 "_" 开头的
         潜在未闭合片段），保留窗口不超过最长占位符长度 - 1；
      3. 可能被截断的尾巴扣留到下一次 feed，仅返回确定安全的文本。
    """

    def __init__(self, mapping: dict[str, str]) -> None:
        self._mapping = dict(mapping)
        self._buffer = ""
        keys = sorted(self._mapping, key=len, reverse=True)
        self._replace_re = (
            re.compile("|".join(re.escape(k) for k in keys)) if keys else None
        )
        # 最长占位符长度：尾巴保留窗口的硬上限
        self._max_placeholder_len = max((len(k) for k in keys), default=0)

    def _replace_complete(self, text: str) -> str:
        if self._replace_re is None:
            return text
        return self._replace_re.sub(lambda m: self._mapping[m.group(0)], text)

    def _held_suffix_len(self, text: str) -> int:
        """返回尾部需要扣留的「潜在占位符前缀」长度（0 表示无尾巴）。"""
        if self._max_placeholder_len == 0:
            return 0
        # 窗口上限：最长占位符长度 - 1（完整占位符已在上一步被替换）
        window = text[-(self._max_placeholder_len - 1):] if self._max_placeholder_len > 1 else ""
        # 从窗口最左侧的下划线开始检测：只要该起点是某占位符的严格前缀，
        # 就整段扣留（后续字符可能补齐成完整占位符）。
        start = window.find("_")
        while start != -1:
            candidate = window[start:]
            match = _PLACEHOLDER_PREFIX_RE.match(candidate)
            if match is not None and match.end() == len(candidate):
                return len(candidate)
            start = window.find("_", start + 1)
        return 0

    def feed(self, chunk: str) -> str:
        """接收一个 token 增量，返回 100% 确定不含残缺占位符的安全文本。"""
        if not chunk:
            return ""
        self._buffer += chunk
        replaced = self._replace_complete(self._buffer)
        held = self._held_suffix_len(replaced)
        if held:
            safe, self._buffer = replaced[:-held], replaced[-held:]
        else:
            safe, self._buffer = replaced, ""
        return safe

    def flush(self) -> str:
        """流结束：对剩余 buffer 做最终替换并清空返回，确保不丢尾字。"""
        remaining = self._replace_complete(self._buffer)
        self._buffer = ""
        return remaining


def log_sanitizer_outbound(
    messages: list[dict[str, Any]],
    sanitizer: RequestSanitizer,
    *,
    channel: str,
    model: str = "",
) -> None:
    """真正发起 LLM API 请求前的结构化外发审计日志。

    完整记录脱敏后外发的 messages 与命中脱敏条数（按类型分组），
    供肉眼核查外发请求体零明文命中；绝不打印 placeholder -> original 映射。
    """
    records = sanitizer.get_audit_records()
    counts: dict[str, int] = {}
    for record in records:
        counts[record["type"]] = counts.get(record["type"], 0) + 1
    logger.info(
        "[SANITIZER_OUTBOUND] %s",
        json.dumps(
            {
                "channel": channel,
                "model": model,
                "redaction_count": len(records),
                "redaction_counts_by_type": counts,
                "messages": messages,
            },
            ensure_ascii=False,
        ),
    )
