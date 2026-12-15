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

Day 15 扩展（安全脱敏审计）：
  - sanitize() 内部改为「分段单趟区间替换」引擎：输出与 Day 13 的
    4 趟优先级 pattern.sub 严格等价（占位符编号 / 映射 / 审计记录
    顺序全部不变），同时精确记录每次替换在原文 / 脱敏文中的切片区间；
  - sanitize_with_audit(text) 返回 audit_payload（original_text /
    sanitized_text / total_redactions / counts_by_type / items），
    items 按 orig_start 从左到右排序，同一敏感值多次出现产生多条
    item（复用同一占位符但区间各自独立，绝不 str.find 回指首次）；
  - 重叠模式（Git URL 内含私服域名 / IP / AKSK）由高优先级整体吞并，
    被吞并的低优先级 item 不会出现在最终 items 中；
  - merge_audit_payloads() 把多段文本的 audit_payload 按分隔符合并，
    偏移量平移后仍满足 Python 切片语义（供 SSE 全量外发审计）。

测试数据一律使用模拟假资产（AKIA…EXAMPLE / 10.x / *.corp 等），
绝不涉及真实内网资产。
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

# 占位符统一格式：__TYPE_N__（如 __AKSK_1__ / __GIT_1__ / __HOST_1__ / __IP_1__）
PLACEHOLDER_RE = re.compile(r"__[A-Z]+_\d+__")
# 占位符的任意严格前缀（如 "__"、"__IP"、"__IP_1_"），用于流式尾巴检测
_PLACEHOLDER_PREFIX_RE = re.compile(r"_(?:_(?:[A-Z]+(?:_\d*_?)?)?)?")

# --- 优先级 1：AKSK / Token / 密钥 ------------------------------------------
# AWS Access Key ID：AKIA 长期凭证 / ASIA 临时凭证（STS），标准 20 字符
# （前缀 + 16 位大写字母数字）严格分支在前；后接容错分支覆盖含下划线的
# 非标准变体（手写 mock / 抄录笔误，如 AKIA_MOCK_TEST_9876543210）。
# 容错分支要求前缀后总长 >= 16 且以字母数字收尾（防吞掉尾随下划线），
# 对标准 Key 两分支命中区间完全一致，既有占位符 / 审计行为不变。
_AKSK_RE = re.compile(
    r"(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|(?:AKIA|ASIA)[0-9A-Z_]{15,}[0-9A-Z]"
    r"|LTAI[a-zA-Z0-9]{12,24}"
    r"|sk-[a-zA-Z0-9_-]{16,}"
    r"|ghp_[a-zA-Z0-9]{20,}"
    r"|glpat-[a-zA-Z0-9_-]{20,}"
)

# --- 优先级 2：Git 仓库路径 / 内网仓库 URL -----------------------------------
# host 允许公网（github.com 的仓库 URL 同样属于内部代码资产线索）；
# 端口 / 路径部分整体纳入同一占位符，保证 desanitize 无损。
# scheme 分隔符容忍 Markdown 反斜杠转义（https\:// 等粘贴常见形态），
# 只放宽 "://" 三个分隔符处的可选 "\"，协议名 / host / 路径语义不变。
_GIT_SCHEME_SEP = r"\\?:" + r"\\?/" * 2
_GIT_RE = re.compile(
    r"git@[\w.-]+:[\w./-]+?\.git"
    r"|ssh" + _GIT_SCHEME_SEP + r"git@[\w.-]+(?::\d+)?/[\w./-]+"
    r"|https?" + _GIT_SCHEME_SEP + r"[\w.-]+(?::\d+)?/[\w./-]+?\.git"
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


@dataclass
class _Segment:
    """单趟区间引擎的文本分段：字面段或占位段。

    不变量：全部 segment 按序连续铺满原文 [0, len(text))；
    字面段 text == original[orig_start:orig_end]；占位段 text 为占位符，
    orig_start/orig_end 为其替换掉的原文区间，occurrence 指向命中记录。
    """

    text: str
    orig_start: int
    orig_end: int
    occurrence: dict[str, Any] | None


def _masked_preview(kind: str, value: str) -> str:
    """高敏项（AKSK）首尾脱敏预览（如 AKIA****3210）；其他类型保留原文。"""
    if kind == "AKSK":
        if len(value) <= 8:
            return "****"
        return value[:4] + "****" + value[-4:]
    return value


def merge_audit_payloads(
    payloads: list[dict[str, Any]], separator: str = "\n\n"
) -> dict[str, Any]:
    """Day 15：把多段文本的 audit_payload 合并为一份全量审计载荷。

    各段 original_text / sanitized_text 以 separator 拼接（分隔符必须
    不含任何敏感模式，默认 "\n\n"），items 的 orig/sanitized 区间按
    累计偏移平移后重编号 r-1..r-N，合并后仍严格满足 Python 切片语义。
    """
    orig_parts: list[str] = []
    san_parts: list[str] = []
    items: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    total = 0
    orig_offset = 0
    san_offset = 0
    for payload in payloads:
        if orig_parts:
            orig_parts.append(separator)
            san_parts.append(separator)
            orig_offset += len(separator)
            san_offset += len(separator)
        for item in payload["items"]:
            items.append({
                **item,
                "id": f"r-{len(items) + 1}",
                "orig_start": item["orig_start"] + orig_offset,
                "orig_end": item["orig_end"] + orig_offset,
                "sanitized_start": item["sanitized_start"] + san_offset,
                "sanitized_end": item["sanitized_end"] + san_offset,
            })
        for kind, count in payload["counts_by_type"].items():
            counts[kind] = counts.get(kind, 0) + count
        total += payload["total_redactions"]
        orig_parts.append(payload["original_text"])
        san_parts.append(payload["sanitized_text"])
        orig_offset += len(payload["original_text"])
        san_offset += len(payload["sanitized_text"])
    return {
        "original_text": "".join(orig_parts),
        "sanitized_text": "".join(san_parts),
        "total_redactions": total,
        "counts_by_type": counts,
        "items": items,
    }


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
        Day 15：内部改为分段单趟区间引擎，输出与 Day 13 逐趟 sub 严格等价。
        """
        sanitized, _ = self._sanitize_tracked(text)
        return sanitized

    def sanitize_with_audit(self, text: str) -> dict[str, Any]:
        """Day 15：脱敏并返回精确位置映射 audit_payload（供 SSE 审计帧）。

        结构（字段名为 Day 15 前后端契约，严禁改动）：
          original_text / sanitized_text / total_redactions /
          counts_by_type（键严格复用 Day 13 类型枚举 AKSK/GIT/HOST/IP）/
          items（按 orig_start 升序；同一敏感值多次出现各占一条 item，
          复用同一占位符但 orig/sanitized 区间各自独立）。
        每个 item 保证 Python 切片语义：
          original_text[orig_start:orig_end] == original_value
          sanitized_text[sanitized_start:sanitized_end] == placeholder
        """
        sanitized, occurrences = self._sanitize_tracked(text)
        items: list[dict[str, Any]] = []
        counts: dict[str, int] = {}
        for index, occ in enumerate(occurrences, start=1):
            kind = occ["category"]
            counts[kind] = counts.get(kind, 0) + 1
            items.append(
                {
                    "id": f"r-{index}",
                    "category": kind,
                    "placeholder": occ["placeholder"],
                    "original_value": occ["original_value"],
                    "masked_preview": _masked_preview(kind, occ["original_value"]),
                    "orig_start": occ["orig_start"],
                    "orig_end": occ["orig_end"],
                    "sanitized_start": occ["sanitized_start"],
                    "sanitized_end": occ["sanitized_end"],
                }
            )
        return {
            "original_text": text,
            "sanitized_text": sanitized,
            "total_redactions": len(items),
            "counts_by_type": counts,
            "items": items,
        }

    def _sanitize_tracked(self, text: str) -> tuple[str, list[dict[str, Any]]]:
        """分段单趟区间替换引擎（Day 15 核心）。

        文本表示为连续铺满原文的 segment 序列：字面段携带精确原文区间，
        占位段携带其替换掉的原文区间。每趟按优先级在「当前拼接文本」上
        finditer（与 re.sub 的非重叠左到右语义一致），命中区间映射回
        原文坐标后整段替换；跨段命中（如 Git URL 吞并已占位的 AKSK）
        同样映射为连续原文区间，被吞并的旧 item 标记 superseded 剔除。
        全程不做任何 str.find 事后回查，重复出现的同一敏感值各自拥有
        独立且精确的 orig/sanitized 区间。
        """
        if not text:
            return text, []
        segments: list[_Segment] = [_Segment(text, 0, len(text), None)]
        occurrences: list[dict[str, Any]] = []
        for kind, pattern in _SENSITIVE_PATTERNS:
            current = "".join(seg.text for seg in segments)
            matches = list(pattern.finditer(current))
            if not matches:
                continue
            # bounds[i] = segment i 在 current 中的起始偏移
            bounds: list[int] = []
            acc = 0
            for seg in segments:
                bounds.append(acc)
                acc += len(seg.text)
            out: list[_Segment] = []
            idx = 0          # 当前 segment 游标
            consumed = 0     # segments[idx] 已被上一命中消费的字符数
            for match in matches:
                # 1) 冲刷命中起点之前的未消费材料
                while idx < len(segments) and bounds[idx] + len(segments[idx].text) <= match.start():
                    seg = segments[idx]
                    if seg.occurrence is None:
                        if consumed < len(seg.text):
                            out.append(_Segment(
                                seg.text[consumed:],
                                seg.orig_start + consumed, seg.orig_end, None,
                            ))
                    else:
                        out.append(seg)  # 占位段原子性：整段保留
                    idx += 1
                    consumed = 0
                if idx >= len(segments):
                    break  # 防御：命中不可能超出文本范围
                first = idx
                f_seg = segments[first]
                rel_start = match.start() - bounds[first]
                if f_seg.occurrence is None:
                    if rel_start > consumed:
                        out.append(_Segment(
                            f_seg.text[consumed:rel_start],
                            f_seg.orig_start + consumed,
                            f_seg.orig_start + rel_start, None,
                        ))
                    orig_start = f_seg.orig_start + rel_start
                else:
                    # 占位段原子性：命中起点吸附到段首（现有 4 类模式
                    # 均不可能匹配进占位符内部，此分支仅为防御）
                    orig_start = f_seg.orig_start
                # 2) 定位命中终点所在段
                last = first
                while last + 1 < len(segments) and bounds[last] + len(segments[last].text) < match.end():
                    last += 1
                l_seg = segments[last]
                rel_end = match.end() - bounds[last]
                if l_seg.occurrence is None:
                    orig_end = l_seg.orig_start + rel_end
                else:
                    orig_end = l_seg.orig_end
                    rel_end = len(l_seg.text)
                # 3) 被吞并的旧占位 item 剔除（高优先级整体覆盖）
                for seg in segments[first:last + 1]:
                    if seg.occurrence is not None:
                        seg.occurrence["superseded"] = True
                original_value = text[orig_start:orig_end]
                placeholder = self._placeholder_for(kind, original_value)
                occurrence: dict[str, Any] = {
                    "category": kind,
                    "placeholder": placeholder,
                    "original_value": original_value,
                    "orig_start": orig_start,
                    "orig_end": orig_end,
                    "superseded": False,
                }
                occurrences.append(occurrence)
                out.append(_Segment(placeholder, orig_start, orig_end, occurrence))
                idx = last
                consumed = rel_end
                if consumed >= len(l_seg.text):
                    idx += 1
                    consumed = 0
            # 4) 冲刷尾部剩余材料
            while idx < len(segments):
                seg = segments[idx]
                if seg.occurrence is None:
                    if consumed < len(seg.text):
                        out.append(_Segment(
                            seg.text[consumed:],
                            seg.orig_start + consumed, seg.orig_end, None,
                        ))
                else:
                    out.append(seg)
                idx += 1
                consumed = 0
            segments = out
        # 终趟：按当前拼接顺序计算每个占位段的 sanitized 区间
        sanitized = "".join(seg.text for seg in segments)
        final: list[dict[str, Any]] = []
        pos = 0
        for seg in segments:
            if seg.occurrence is not None and not seg.occurrence["superseded"]:
                occ = seg.occurrence
                final.append({
                    "category": occ["category"],
                    "placeholder": occ["placeholder"],
                    "original_value": occ["original_value"],
                    "orig_start": occ["orig_start"],
                    "orig_end": occ["orig_end"],
                    "sanitized_start": pos,
                    "sanitized_end": pos + len(seg.text),
                })
            pos += len(seg.text)
        final.sort(key=lambda item: item["orig_start"])
        return sanitized, final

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
