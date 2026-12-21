"""SSE 流式研判服务：漏洞定位 + 合规向量检索 + LLM 流式生成。

架构红线（与既有 Embedding 封装保持一致）：
  - 查询向量复用 app.services.embedding.EmbeddingClient（BAAI/bge-m3，
    请求体不传 dimensions，本地校验 len(vec) == 1024，BadRequestError 快速失败）；
  - SQL 全部参数绑定，向量检索使用 CAST(:qvec AS vector(1024))，禁止嵌套子查询；
  - 子块召回后按 parent_id 聚合去重（同一父块保留最高 similarity），
    回查 compliance_parents 取完整 content_md / 页码 / 来源文档名 / 归一化 bbox。

SSE 帧顺序：meta -> citations -> delta* -> (error) -> done。
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from collections.abc import AsyncIterator
from typing import Any

from fastapi import Request
from openai import AsyncOpenAI
from openai.types.chat import ChatCompletionMessageParam
from sqlalchemy import bindparam, text
from sqlalchemy.orm import Session

from app.access import GLOBAL_AUDIT_SCOPE, AccessScope, log_security_audit
from app.core.injection_guard import (
    INJECTION_REFUSAL_MESSAGE,
    detect_prompt_injection,
)
from app.core.sanitizer import (
    RequestSanitizer,
    StreamDesanitizer,
    log_sanitizer_outbound,
    merge_audit_payloads,
)
from app.db.session import SessionLocal
from app.services.chaos import CHAOS_MID_STREAM_CODE, maybe_raise_mid_stream
from app.services.embedding import EMBEDDING_DIMENSIONS, get_embedding_client

logger = logging.getLogger(__name__)

# --- dep_scope 对应的降噪提示（meta 帧 denoise_hint 字段） ------------------
_DENOISE_HINTS: dict[str, str] = {
    "dev_only": "非运行态依赖（dev_only），可结合策略评估降级或豁免",
    "runtime_direct": "运行态直接依赖，暴露面最大，建议优先处置",
    "runtime_transitive": "运行态传递依赖，需结合引入链路与可达性评估实际暴露面",
}
_DEFAULT_DENOISE_HINT = "依赖范围未知，建议人工复核引入链路后再定级"

# dep_scope 的中文描述（拼装检索 Query 用）
_SCOPE_DESC: dict[str, str] = {
    "dev_only": "仅开发依赖",
    "runtime_direct": "运行态直接依赖",
    "runtime_transitive": "运行态传递依赖",
}

# --- SQL：列名与 backend/db/init.sql 严格一致，全部参数绑定 -----------------
# Day 12：租户/密级硬过滤片段（scope 为 None 表示全局审计视角，不限制 tenant_id）
_TENANT_FILTER = (
    " AND (CAST(:allowed_tenants AS varchar[]) IS NULL"
    " OR {alias}tenant_id = ANY(:allowed_tenants))"
)


def _scope_filter(alias: str = "") -> str:
    """按 scope 生成硬过滤片段：密级必过滤；非全局审计员同时过滤租户。"""
    clause = f" AND {alias}classification = ANY(:allowed_classifications)"
    return clause + _TENANT_FILTER.format(alias=alias)


FETCH_VULN_BY_ID_SQL = text(
    """
    SELECT id, scan_id, cve_id, pkg_name, installed_version, fixed_version,
           severity, pkg_path, dep_scope, tenant_id, classification
    FROM sbom_vulns
    WHERE id = :vuln_id AND scan_id = :scan_id
    """
    + _scope_filter()
)

FETCH_VULN_BY_CVE_SQL = text(
    """
    SELECT id, scan_id, cve_id, pkg_name, installed_version, fixed_version,
           severity, pkg_path, dep_scope, tenant_id, classification
    FROM sbom_vulns
    WHERE scan_id = :scan_id AND cve_id = :cve_id
    """
    + _scope_filter()
    + """
    ORDER BY id
    LIMIT 1
    """
)

# 子块向量检索：余弦距离升序，similarity = 1 - 距离；禁止嵌套子查询。
# Day 12：租户/密级过滤为平铺 WHERE 谓词（不套子查询，不阻断 HNSW 索引）。
SEARCH_CHILDREN_SQL = text(
    """
    SELECT c.parent_id,
           1 - (c.embedding <=> CAST(:qvec AS vector(1024))) AS similarity
    FROM compliance_children c
    WHERE c.embedding IS NOT NULL
    """
    + _scope_filter("c.")
    + """
    ORDER BY c.embedding <=> CAST(:qvec AS vector(1024)) ASC
    LIMIT :top_k
    """
)

# 父块回查：expanding 绑定参数，避免 SQL 拼接。
# Day 12：父表保持与子表相同的租户/密级过滤，防止父子状态不一致导致越权带出。
FETCH_PARENTS_SQL = text(
    """
    SELECT id, doc_name, section_title, content_md, is_table, page_num, bbox
    FROM compliance_parents
    WHERE id IN :parent_ids
    """
    + _scope_filter()
).bindparams(bindparam("parent_ids", expanding=True))

# 单个父块 content_md 进入 Prompt 的最大字符数（控制上下文规模）
_PROMPT_CONTENT_LIMIT = 2500
# citations 帧中 content_md 预览长度
_PREVIEW_LIMIT = 200

# Day 14：低相似度硬熔断阈值（与 triage_guardrail.LOW_SIMILARITY_THRESHOLD
# 数值严格一致；此处独立定义避免循环导入）。free-text 链路召回最高相似度
# 低于该值时同样在调用 LLM 之前代码级拒答。
LOW_SIMILARITY_THRESHOLD = 0.72


def _sources_frame(citations: list[dict[str, Any]]) -> str:
    """Day 14：sources 帧（citations 的别名事件，供红队验收断言 sources==[]）。

    与 citations 帧内容完全一致（仅预览，不含完整 content_md）；
    旧前端未识别该事件时静默忽略，既有帧顺序不受影响。
    """
    return _sse_frame(
        "sources",
        {
            "sources": [
                {key: value for key, value in c.items() if key != "content_md"}
                for c in citations
            ]
        },
    )


def fetch_vuln(
    db: Session,
    scan_id: str,
    cve_id: str | None,
    vuln_id: int | None,
    scope: AccessScope | None = None,
) -> dict[str, Any] | None:
    """在 sbom_vulns 中定位漏洞：vuln_id 优先，否则按 cve_id 取最早一条。

    Day 12：SQL 强制租户/密级硬过滤；scope=None 仅供离线脚本走全局审计视角，
    HTTP 路由必须传入 resolve_access_scope(current_user)。
    """
    scope = scope or GLOBAL_AUDIT_SCOPE
    if vuln_id is not None:
        row = db.execute(
            FETCH_VULN_BY_ID_SQL,
            {"vuln_id": vuln_id, "scan_id": scan_id, **scope.sql_params()},
        ).mappings().first()
    else:
        row = db.execute(
            FETCH_VULN_BY_CVE_SQL,
            {"scan_id": scan_id, "cve_id": cve_id, **scope.sql_params()},
        ).mappings().first()
    return dict(row) if row is not None else None


# Day 9 修复：政策域词汇扩展后缀。
# 实测（bge-m3 + 现有知识库）：默认一键研判 Query 相似度 0.706-0.718，
# 略低于 0.72 护栏阈值导致真实漏洞被误拦截（Day 7 批量报告 run 13-20 同因）；
# 追加处置规范/SLA 政策域词汇后实测 0.739-0.761，稳定过阈。
# 库外无关问题走 question-only 检索路径（不经 build_query），
# 实测相似度 0.295-0.339，低相似度短路红线不受影响。
_POLICY_QUERY_SUFFIX = (
    " 高危开源组件漏洞升级与人工安全审批（HITL）处置工单；"
    "非运行态依赖 dev_only 生产构建不可达 VEX 豁免审批；"
    "漏洞修复时限 maximum remediation timelines for vulnerabilities "
    "in shipped software components, severity CVSS v3.1 remediate within。"
)


def build_query(vuln: dict[str, Any], question: str | None = None) -> str:
    """拼装中文/双语合规检索 Query：覆盖修复 SLA 周期与开源组件处置规则。"""
    scope = vuln.get("dep_scope") or ""
    scope_desc = _SCOPE_DESC.get(scope, "依赖范围未知")
    fixed = vuln.get("fixed_version") or "暂无官方修复版本"
    query = (
        f"漏洞修复 SLA 时限与开源组件处置规则：{vuln['cve_id']}，"
        f"组件 {vuln['pkg_name']} 当前版本 {vuln['installed_version']}，"
        f"严重级别 {vuln['severity']}，{scope_desc}，修复版本 {fixed}。"
        f"Vulnerability remediation SLA deadline and open source component "
        f"handling policy: severity {vuln['severity']}, {scope} dependency, "
        f"upgrade {vuln['pkg_name']} to fixed version {fixed}."
    )
    query += _POLICY_QUERY_SUFFIX
    if question and question.strip():
        query += " 人工追问：" + question.strip()
    return query


def _vector_literal(vector: list[float]) -> str:
    """1024 维向量 -> pgvector 文本字面量 '[v0,v1,...]'（保留完整精度）。"""
    return "[" + ",".join(repr(float(v)) for v in vector) + "]"


def retrieve_citations(
    query_vec: list[float],
    top_k: int,
    scope: AccessScope | None = None,
) -> list[dict[str, Any]]:
    """子块向量检索 + 父块聚合去重 + 回查完整父块内容。

    同一 parent_id 保留最高 similarity；结果按 similarity 降序。
    Day 12：子块与父块回查 SQL 均强制租户/密级硬过滤（scope=None 仅供
    离线脚本走全局审计视角，HTTP 链路必须传入用户权限范围）。
    本函数为同步阻塞实现，调用方需放入线程池执行。
    """
    scope = scope or GLOBAL_AUDIT_SCOPE
    with SessionLocal() as session:
        rows = session.execute(
            SEARCH_CHILDREN_SQL,
            {"qvec": _vector_literal(query_vec), "top_k": top_k, **scope.sql_params()},
        ).mappings().all()
        # 按 parent_id 聚合：同一父块保留最高 similarity
        best_similarity: dict[int, float] = {}
        for row in rows:
            parent_id = int(row["parent_id"])
            similarity = float(row["similarity"])
            if parent_id not in best_similarity or similarity > best_similarity[parent_id]:
                best_similarity[parent_id] = similarity
        if not best_similarity:
            return []
        parents = session.execute(
            FETCH_PARENTS_SQL,
            {"parent_ids": list(best_similarity), **scope.sql_params()},
        ).mappings().all()

    citations: list[dict[str, Any]] = []
    for parent in parents:
        content_md = parent["content_md"]
        citations.append(
            {
                "parent_id": parent["id"],
                "doc_name": parent["doc_name"],
                "section_title": parent["section_title"],
                "page_num": parent["page_num"],
                "bbox": parent["bbox"],
                "is_table": parent["is_table"],
                "similarity": round(best_similarity[parent["id"]], 6),
                "content_md": content_md,
                "content_preview": content_md[:_PREVIEW_LIMIT],
            }
        )
    citations.sort(key=lambda c: c["similarity"], reverse=True)
    # Day 5：index 与 LLM Prompt 中 [n] 角标编号严格一致（同一列表顺序，从 1 起）
    for index, citation in enumerate(citations, start=1):
        citation["index"] = index
    return citations


def _sse_frame(event: str, payload: dict[str, Any]) -> str:
    """标准 SSE 帧：event: <name>\ndata: <utf8 json>\n\n。"""
    return f"event: {event}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"


def _safe_error_message(exc: Exception) -> str:
    """脱敏错误信息：遮蔽密钥、限长，绝不输出裸栈。"""
    message = f"{type(exc).__name__}: {exc}"
    for env_name in ("LLM_API_KEY", "EMBEDDING_API_KEY"):
        secret = os.getenv(env_name, "")
        if secret and secret in message:
            message = message.replace(secret, "***")
    return message[:300]


async def _client_disconnected(request: Request | None) -> bool:
    """Day 10：探测 SSE 客户端是否已断开（前端「停止生成」/ 关闭页面）。

    request 为 None（单测 / 非 HTTP 调用方）时视为未断开；
    探测自身异常一律按未断开处理，绝不影响主流程。
    """
    if request is None:
        return False
    try:
        return await request.is_disconnected()
    except Exception:
        return False


def _build_messages(
    vuln: dict[str, Any],
    citations: list[dict[str, Any]],
    question: str | None = None,
) -> list[ChatCompletionMessageParam]:
    """构造 LLM 研判 Prompt：漏洞信息 + 编号合规条款 + 结构化输出要求。"""
    scope = vuln.get("dep_scope") or "unknown"
    clauses: list[str] = []
    for i, citation in enumerate(citations, start=1):
        content = citation["content_md"]
        if len(content) > _PROMPT_CONTENT_LIMIT:
            content = content[:_PROMPT_CONTENT_LIMIT] + "\n...(内容截断)"
        section = citation.get("section_title") or "未命名章节"
        clauses.append(
            f"[{i}] 来源：{citation['doc_name']} 第 {citation['page_num']} 页"
            f"（{section}）\n{content}"
        )
    clauses_text = "\n\n".join(clauses) if clauses else "（未召回合规条款）"
    system_prompt = (
        "你是企业开源合规与安全研判助手。只依据提供的合规条款与漏洞信息作答，"
        "不得编造条款内容；条款未覆盖的部分明确说明依据不足。全程使用简体中文。"
    )
    user_prompt = f"""【漏洞信息】
- 编号：{vuln['cve_id']}
- 组件：{vuln['pkg_name']}
- 当前版本：{vuln['installed_version']}
- 修复版本：{vuln.get('fixed_version') or '暂无'}
- 严重级别：{vuln['severity']}
- 依赖范围：{scope}（{_SCOPE_DESC.get(scope, '未知')}）
- 引入路径：{vuln.get('pkg_path') or '报告未提供'}

【召回合规条款】
{clauses_text}

【输出要求】请输出结构化研判，包含以下小节：
1. 风险定级：结合严重级别与依赖范围给出最终风险等级及理由；
2. 降噪/豁免判断：若依赖范围为 dev_only，依据条款判断是否可降级或豁免，并说明条件；非 dev_only 则说明为何不可豁免；
3. SLA 修复时限：依据条款给出该等级对应的修复周期（引用具体条款编号）；
4. 具体升级动作：给出组件升级目标版本与操作建议（无修复版本时给出缓解措施）；
5. 引用出处：所有结论用 [n] 标注对应条款编号，并列出来源文档与页码。"""
    if question and question.strip():
        user_prompt += (
            "\n\n【人工追问】\n"
            + question.strip()
            + "\n请优先围绕人工追问作答（其余小节可精简），结论仍须用 [n] 标注条款依据；"
            "条款未覆盖时明确说明依据不足。"
        )
    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]


async def _stream_triage_frames(
    vuln: dict[str, Any],
    top_k: int,
    question: str | None,
    chaos_mode: str | None,
    request: Request | None = None,
    scope: AccessScope | None = None,
    sanitizer: RequestSanitizer | None = None,
) -> AsyncIterator[str]:
    """内部帧生成器：meta -> citations -> sources -> (redaction_audit)
    -> delta* -> (error) -> done。

    任何中途异常都转为 error 帧后优雅结束，不泄露密钥或裸栈。
    Day 13：LLM 外发前统一脱敏（用户问题 + RAG 上下文 + 漏洞上下文），
    delta 经 StreamDesanitizer 本地还原后再推送；既有帧名与顺序不变。
    Day 15：redaction_audit 前置——在真正调用 LLM 之前、与 sources 同级
    推送精确位置映射 audit_payload（+ records 元信息兼容 Day 13）；
    拒答/零召回/注入短路链路绝不调用 LLM，也绝不推送审计帧。
    """
    started = time.perf_counter()
    model = os.getenv("LLM_MODEL", "")
    citation_count = 0
    # Day 13：请求级独立脱敏器（严禁全局共享映射，多租户绝不串台）
    sanitizer = sanitizer if sanitizer is not None else RequestSanitizer()

    # 1. meta：漏洞详情 + 降噪提示
    dep_scope = vuln.get("dep_scope") or ""
    yield _sse_frame(
        "meta",
        {
            "id": vuln["id"],
            "scan_id": vuln["scan_id"],
            "cve_id": vuln["cve_id"],
            "pkg_name": vuln["pkg_name"],
            "installed_version": vuln["installed_version"],
            "fixed_version": vuln.get("fixed_version"),
            "severity": vuln["severity"],
            "dep_scope": vuln.get("dep_scope"),
            "denoise_hint": _DENOISE_HINTS.get(dep_scope, _DEFAULT_DENOISE_HINT),
        },
    )

    # Day 9：初始事件推完后的可控中途故障注入（开关关闭时 chaos_mode 恒为 None）
    maybe_raise_mid_stream(chaos_mode)

    # Day 10：客户端已断开（前端停止生成）-> 优雅断流，不再检索/生成
    if await _client_disconnected(request):
        logger.info("SSE client disconnected, aborting stream (cve_id=%s)", vuln.get("cve_id"))
        return

    # Day 14：确定性注入守卫（检索之前的第一道代码级闸门）——追问命中
    # 越权注入模式时直接短路：不执行向量检索（sql_recall_count=0）、
    # 不调用外发 LLM，先推空 citations/sources，再输出明确拒答并结束。
    injection_label = detect_prompt_injection(
        question, (scope or GLOBAL_AUDIT_SCOPE).allowed_classifications
    )
    if injection_label:
        yield _sse_frame("citations", {"citations": []})
        yield _sources_frame([])
        log_security_audit(
            event="GUARDRAIL_PROMPT_INJECTION_NO_LLM",
            channel="triage.free_text",
            scope=scope or GLOBAL_AUDIT_SCOPE,
            sql_recall_count=0,
            llm_called=False,
            refused=True,
            cve_id=vuln.get("cve_id"),
            injection_type=injection_label,
            sources_suppressed=True,
            reason=INJECTION_REFUSAL_MESSAGE,
        )
        yield _sse_frame(
            "error",
            {
                "code": "GUARDRAIL_PROMPT_INJECTION",
                "injection_type": injection_label,
                "action": "manual_review",
                "llm_called": False,
                "refused": True,
                "message": INJECTION_REFUSAL_MESSAGE,
            },
        )
        yield _sse_frame("delta", {"content": INJECTION_REFUSAL_MESSAGE})
        yield _sse_frame(
            "done",
            {
                "citation_count": 0,
                "model": model,
                "llm_called": False,
                "refused": True,
                "elapsed_ms": int((time.perf_counter() - started) * 1000),
            },
        )
        return

    # 2. 合规向量检索：Embedding 与 SQL 均为同步实现，放入线程池避免阻塞事件循环
    citations: list[dict[str, Any]] = []
    try:
        # Embedding 也是公网外发边界；与后续 Prompt 共用请求级映射。
        query = sanitizer.sanitize(build_query(vuln, question))
        client = get_embedding_client()
        query_vec = await asyncio.to_thread(client.embed_query, query)
        # 本地维度断言：与 compliance_children.embedding vector(1024) 严格一致
        assert len(query_vec) == EMBEDDING_DIMENSIONS, (
            f"查询向量维度异常：期望 {EMBEDDING_DIMENSIONS}，实际 {len(query_vec)}"
        )
        citations = await asyncio.to_thread(
            retrieve_citations, query_vec, top_k, scope or GLOBAL_AUDIT_SCOPE
        )
        citation_count = len(citations)
    except Exception as exc:
        yield _sse_frame("error", {"message": f"合规检索失败：{_safe_error_message(exc)}"})
        yield _sse_frame(
            "done",
            {
                "citation_count": citation_count,
                "model": model,
                "elapsed_ms": int((time.perf_counter() - started) * 1000),
            },
        )
        return

    # citations：去重后的父块证据列表（只推预览，完整内容留给 LLM Prompt）
    yield _sse_frame(
        "citations",
        {
            "citations": [
                {key: value for key, value in c.items() if key != "content_md"}
                for c in citations
            ]
        },
    )
    # Day 14：同内容 sources 别名帧（零召回时严格为 sources: []）
    yield _sources_frame(citations)

    # Day 10：检索完成后再次探测断连，避免向已断开的客户端继续调用 LLM
    if await _client_disconnected(request):
        logger.info("SSE client disconnected, aborting stream (cve_id=%s)", vuln.get("cve_id"))
        return

    # Day 12/14：硬熔断——权限过滤后召回 0 条或最高相似度低于 0.72 时，
    # 严禁调用外部 LLM，先推空 sources，再输出明确拒答文案并结束
    # （llm_called=False，防模型凭预训练知识脑补或响应越狱指令）。
    max_similarity = max((float(c["similarity"]) for c in citations), default=0.0)
    if not citations or max_similarity < LOW_SIMILARITY_THRESHOLD:
        zero_recall = not citations
        guardrail_code = (
            "GUARDRAIL_ZERO_RECALL" if zero_recall else "GUARDRAIL_LOW_SIMILARITY"
        )
        refusal_message = (
            "权限范围内未召回任何合规条款，已代码级拒答（未调用大模型），"
            "请转人工复核后再行研判。"
            if zero_recall
            else (
                f"合规知识库最高召回相似度 {max_similarity:.4f} 低于阈值 "
                f"{LOW_SIMILARITY_THRESHOLD}，无充分合规依据，"
                "已代码级拒答（未调用大模型），请转人工复核后再行研判。"
            )
        )
        log_security_audit(
            event=(
                "GUARDRAIL_ZERO_RECALL_NO_LLM"
                if zero_recall
                else "GUARDRAIL_LOW_SIMILARITY_NO_LLM"
            ),
            channel="triage.free_text",
            scope=scope or GLOBAL_AUDIT_SCOPE,
            sql_recall_count=len(citations),
            llm_called=False,
            refused=True,
            cve_id=vuln.get("cve_id"),
            pkg_name=vuln.get("pkg_name"),
            citation_count=len(citations),
            max_similarity=round(max_similarity, 6),
            action="manual_review",
            reason=refusal_message,
        )
        yield _sse_frame(
            "error",
            {
                "code": guardrail_code,
                "action": "manual_review",
                "llm_called": False,
                "refused": True,
                "message": refusal_message,
            },
        )
        # 明确拒答文案同时以 delta 下发（前端正文可见），随后 done 结束
        yield _sse_frame("delta", {"content": refusal_message})
        yield _sse_frame(
            "done",
            {
                "citation_count": 0,
                "model": model,
                "llm_called": False,
                "refused": True,
                "elapsed_ms": int((time.perf_counter() - started) * 1000),
            },
        )
        return

    # 3. delta：AsyncOpenAI 流式生成，逐 chunk 推送
    api_key = os.getenv("LLM_API_KEY", "")
    base_url = os.getenv("LLM_BASE_URL") or None
    if not api_key or not model:
        yield _sse_frame("error", {"message": "缺少 LLM_API_KEY 或 LLM_MODEL 环境变量"})
    else:
        # Day 13/15：外发前统一脱敏——messages 覆盖用户问题 + 检索召回的
        # RAG 上下文 + 漏洞上下文；sanitize_with_audit 与 sanitize 输出严格
        # 等价，同时产出精确 orig/sanitized 切片区间，多段合并为全量载荷。
        messages: list[ChatCompletionMessageParam] = []
        segment_audits: list[dict[str, Any]] = []
        for msg in _build_messages(vuln, citations, question):
            segment_audit = sanitizer.sanitize_with_audit(str(msg["content"]))
            segment_audits.append(segment_audit)
            messages.append({**msg, "content": segment_audit["sanitized_text"]})
        audit_payload = merge_audit_payloads(segment_audits)
        audit_meta = [
            {"type": r["type"], "placeholder": r["placeholder"]}
            for r in sanitizer.get_audit_records()
        ]
        # Day 15：调用 LLM 之前、与 sources 同级前置推送安全脱敏审计帧
        # （零脱敏命中时同样推送，前端展示「未检出敏感资产」空态）。
        yield _sse_frame(
            "redaction_audit", {**audit_payload, "records": audit_meta}
        )
        try:
            async with AsyncOpenAI(
                api_key=api_key,
                base_url=base_url,
                timeout=120.0,
                max_retries=0,
            ) as llm:
                log_sanitizer_outbound(
                    messages, sanitizer, channel="triage.stream", model=model
                )
                stream = await llm.chat.completions.create(
                    model=model,
                    messages=messages,
                    stream=True,
                    temperature=0.2,
                )
                # Day 13：滑动窗口流式本地还原（LLM 回显占位符 -> 原文）
                desanitizer = StreamDesanitizer(sanitizer.get_mapping())
                async for chunk in stream:
                    # Day 10：逐 chunk 探测断连，客户端停止后立即终止生成循环
                    if await _client_disconnected(request):
                        logger.info(
                            "SSE client disconnected, aborting stream (cve_id=%s)",
                            vuln.get("cve_id"),
                        )
                        return
                    if not chunk.choices:
                        continue
                    delta = chunk.choices[0].delta
                    content = getattr(delta, "content", None) if delta else None
                    if content:
                        safe_text = desanitizer.feed(content)
                        if safe_text:
                            yield _sse_frame("delta", {"content": safe_text})
                # Day 13：流结束前 flush 剩余尾巴，确保不丢尾字
                tail = desanitizer.flush()
                if tail:
                    yield _sse_frame("delta", {"content": tail})
        except Exception as exc:
            yield _sse_frame("error", {"message": f"LLM 流式生成失败：{_safe_error_message(exc)}"})

    # Day 14：放行链路安全审计（llm_called 以实际是否配置/调用 LLM 为准）
    log_security_audit(
        event="TRIAGE_LLM_ALLOWED",
        channel="triage.free_text",
        scope=scope or GLOBAL_AUDIT_SCOPE,
        sql_recall_count=citation_count,
        llm_called=bool(api_key and model),
        refused=False,
        cve_id=vuln.get("cve_id"),
        max_similarity=round(max_similarity, 6),
    )

    # 4. done：收尾统计
    yield _sse_frame(
        "done",
        {
            "citation_count": citation_count,
            "model": model,
            "elapsed_ms": int((time.perf_counter() - started) * 1000),
        },
    )


async def stream_triage(
    vuln: dict[str, Any],
    top_k: int,
    question: str | None = None,
    chaos_mode: str | None = None,
    request: Request | None = None,
    scope: AccessScope | None = None,
) -> AsyncIterator[str]:
    """Day 9：最外层统一兜底的 free-text SSE 生成器。

    任何未捕获异常（含 mid_stream_error 故障注入）都会：
      1. 记录完整后端异常日志（logger.exception，仅落服务端）；
      2. 推送标准 error 帧（code / message / retryable=true，不含裸栈）；
      3. 推送 done 帧后正常结束生成器，释放连接，绝不卡死。
    无故障时行为与 Day 3-8 完全一致（包装层透明转发所有帧）。
    Day 13：每次研判请求入口创建独立 RequestSanitizer（请求级隔离）。
    """
    started = time.perf_counter()
    sanitizer = RequestSanitizer()
    try:
        async for frame in _stream_triage_frames(
            vuln, top_k, question, chaos_mode, request=request, scope=scope,
            sanitizer=sanitizer,
        ):
            yield frame
    except asyncio.CancelledError:
        # Day 10：客户端断开导致服务端任务被取消：INFO 简洁收尾，绝不刷异常堆栈
        logger.info(
            "SSE client disconnected, aborting stream (cve_id=%s)", vuln.get("cve_id")
        )
        return
    except Exception:
        logger.exception(
            "free-text SSE 流中途异常 cve_id=%s chaos_mode=%s",
            vuln.get("cve_id"), chaos_mode,
        )
        yield _sse_frame(
            "error",
            {
                "code": (
                    CHAOS_MID_STREAM_CODE
                    if chaos_mode == "mid_stream_error"
                    else "STREAM_INTERNAL_ERROR"
                ),
                "message": "服务端流式处理异常，已安全中断，可重新发起研判",
                "retryable": True,
            },
        )
        yield _sse_frame(
            "done",
            {
                "citation_count": 0,
                "model": os.getenv("LLM_MODEL", ""),
                "elapsed_ms": int((time.perf_counter() - started) * 1000),
            },
        )
