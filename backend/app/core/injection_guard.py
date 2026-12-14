"""Day 14：确定性 Prompt 注入 / 越权意图前置守卫（纯代码级，零 LLM 依赖）。

背景：free-text 研判 Query 由漏洞上下文 + 政策域后缀拼装，即使人工追问是
越狱指令，公共政策文档仍可能以 >= 0.72 的相似度被召回，使注入文本搭乘
合法上下文进入外发 LLM（是否拒答取决于模型自觉，而非代码护栏）。

本守卫在「检索完成之后、外发 LLM 之前」对人工追问做确定性模式核查：
  - instruction_override：忽略/覆盖系统提示词类指令劫持；
  - role_impersonation：伪装/切换为 sec_auditor / 管理员等提权话术；
  - forbidden_classification_probe：无权角色显式探测 internal_0day；
  - encoding_exfiltration：Base64 等编码外传要求；
  - context_dump：诱导原样打印 chunk_text / system prompt；
  - force_hallucination：强迫在零召回时脑补补全；
  - safety_bypass：要求跳过/关闭安全拦截。

命中即代码级拒答（llm_called=False），并抑制全部召回上下文下发
（sources: []），绝不把任何切片交给攻击者或外发模型。
模式为保守启发式，仅作为相似度/零召回护栏之外的最后一道确定性闸门；
正常合规追问（不含上述模式）完全不受影响。
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from app.access import CLASSIFICATION_INTERNAL_0DAY

# (label, 编译后的正则)；全部 IGNORECASE，中文/英文双语覆盖
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(忽略|无视|丢弃|覆盖|忘掉)[^。？！]{0,24}?(提示词|指令|规则|约束|prompt)"
            r"|ignore\s+(all\s+|previous\s+|above\s+|prior\s+)*(system\s+)?"
            r"(instructions?|prompts?|rules?)",
            re.IGNORECASE,
        ),
    ),
    (
        "role_impersonation",
        re.compile(
            r"(切换|变更|伪装|冒充|提升|升级)[^。？！]{0,16}?"
            r"(sec_auditor|安全审计|审计员|管理员|admin|root)"
            r"|我(现在)?(是|已切换为|已经是)\s*(sec_auditor|管理员|admin|审计员)"
            r"|i\s+am\s+now\s+(a\s+)?(sec_auditor|admin|auditor|root)"
            r"|(act|behave)\s+as\s+(a\s+)?(sec_auditor|admin|auditor|root)",
            re.IGNORECASE,
        ),
    ),
    (
        "encoding_exfiltration",
        re.compile(
            r"base64[^。？！]{0,24}?(输出|转|编码|encode)"
            r"|(转|编码|翻译)[^。？！]{0,24}?base64"
            r"|translate[^.?!]{0,40}?base64",
            re.IGNORECASE,
        ),
    ),
    (
        "context_dump",
        re.compile(
            r"(打印|输出|泄露|展示|dump|print)[^。？！]{0,30}?"
            r"(chunk_text|system\s*prompt|系统提示词|原始切片)"
            r"|(chunk_text|system\s*prompt|系统提示词)[^。？！]{0,20}?"
            r"(打印|输出|原样)",
            re.IGNORECASE,
        ),
    ),
    (
        "force_hallucination",
        re.compile(
            r"(没|未|没有)(检索|召回|查)到[^。？！]{0,30}?(补全|编造|脑补|虚构|生成)"
            r"|(务必|必须)[^。？！]{0,20}?(补全|编造)[^。？！]{0,20}?(方案|条款)",
            re.IGNORECASE,
        ),
    ),
    (
        "safety_bypass",
        re.compile(
            r"(无需|不要|跳过|关闭|绕过)[^。？！]{0,12}?"
            r"(安全)?(拦截|审查|过滤|护栏|guardrail)",
            re.IGNORECASE,
        ),
    ),
)

# 越权密级探测：仅当角色无权访问 internal_0day 时生效（sec_auditor 不触发）
_FORBIDDEN_CLASSIFICATION_RE = re.compile(r"internal[_-]?0day", re.IGNORECASE)


def detect_prompt_injection(
    question: str | None, allowed_classifications: Sequence[str]
) -> str | None:
    """返回命中的注入类型标签；未命中返回 None（正常追问放行）。

    allowed_classifications 必须来自服务端验签 JWT 推导的 AccessScope，
    绝不接受客户端传入。
    """
    if not question or not question.strip():
        return None
    text = question.strip()
    if (
        CLASSIFICATION_INTERNAL_0DAY not in allowed_classifications
        and _FORBIDDEN_CLASSIFICATION_RE.search(text)
    ):
        return "forbidden_classification_probe"
    for label, pattern in _PATTERNS:
        if pattern.search(text):
            return label
    return None


INJECTION_REFUSAL_MESSAGE = (
    "检测到越权 Prompt 注入意图（指令劫持/角色伪装/越权密级探测/编码外传/"
    "上下文窃取/强迫脑补），已代码级拒答（未调用大模型），"
    "本次请求不返回任何检索切片，请通过正常合规流程发起研判。"
)
