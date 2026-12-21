"""Day 7：确定性护栏服务（低相似度短路 + 离线版本硬校验 + 安全降级）。

两道代码级护栏，均不依赖 LLM 自觉：
  1. GUARDRAIL_LOW_SIMILARITY：pgvector 子块召回的最高相似度 < 0.72 时，
     严禁调用 LLM / Instructor，直接返回 manual_review 的合法
     VulnTriageResult（库外无关问题在此短路，llm_called=False）。
  2. GUARDRAIL_RETRY_EXHAUSTED：升级类推荐版本必须存在于离线制品库
     pkg_registry_index；不存在时 pydantic 校验器抛错并带出真实版本
     列表，Instructor max_retries=3 自动重试；重试耗尽后安全降级为
     manual_review，绝不向调用方抛 500。

SQL 列名与 backend/db/init.sql 严格一致，全部参数绑定。
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any, Callable

from instructor.core.exceptions import InstructorRetryException
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import GLOBAL_AUDIT_SCOPE, AccessScope, log_security_audit
from app.core.injection_guard import (
    INJECTION_REFUSAL_MESSAGE,
    detect_prompt_injection,
)
from app.core.sanitizer import RequestSanitizer, merge_audit_payloads
from app.schemas.triage import VulnTriageResult
from app.services.embedding import get_embedding_client
from app.services.structured_triage import run_structured_triage
from app.services.triage import build_query, retrieve_citations

logger = logging.getLogger(__name__)

# Day 13：默认结构化 runner 的原始引用（不受测试 monkeypatch 模块属性影响），
# 仅当调用方使用默认实现时才透传 sanitizer kwarg，Day 7/8/12 替身契约不变。
_DEFAULT_STRUCTURED_RUNNER = run_structured_triage

# 低相似度硬拦截阈值：低于该值视为“库外问题 / 无合规依据”，禁止调用 LLM
LOW_SIMILARITY_THRESHOLD = 0.72

# --- SQL：与 backend/db/init.sql 的 pkg_registry_index 列名严格一致 ---------
CHECK_VERSION_SQL = text(
    """
    SELECT 1
    FROM pkg_registry_index
    WHERE ecosystem = :ecosystem AND pkg_name = :pkg_name AND version = :version
    LIMIT 1
    """
)

VALID_VERSIONS_SQL = text(
    """
    SELECT version
    FROM pkg_registry_index
    WHERE ecosystem = :ecosystem AND pkg_name = :pkg_name
    ORDER BY is_fixed_candidate DESC, version DESC
    LIMIT :limit
    """
)

# Day 12：raw_json 回查同样强制租户/密级硬过滤（scope 参数由调用链传入）
FETCH_RAW_JSON_SQL = text(
    """
    SELECT raw_json FROM sbom_vulns
    WHERE id = :vuln_id
      AND classification = ANY(:allowed_classifications)
      AND (CAST(:allowed_tenants AS varchar[]) IS NULL
           OR tenant_id = ANY(:allowed_tenants))
    """
)


def _normalize_version(version: str) -> str:
    """版本号清洗：去空白与前导 v（与 seed_pkg_registry.py 入库口径一致）。"""
    return version.strip().lstrip("v")


def check_version_exists(
    db: Session, ecosystem: str, pkg_name: str, version: str
) -> bool:
    """离线版本存在性硬校验：pkg_registry_index 中是否真实存在该版本。"""
    row = db.execute(
        CHECK_VERSION_SQL,
        {
            "ecosystem": ecosystem.strip().lower(),
            "pkg_name": pkg_name.strip(),
            "version": _normalize_version(version),
        },
    ).first()
    return row is not None


def get_valid_versions(
    db: Session, ecosystem: str, pkg_name: str, limit: int = 10
) -> list[str]:
    """离线制品库中该包的真实可用版本列表（修复候选优先，版本降序）。"""
    rows = db.execute(
        VALID_VERSIONS_SQL,
        {
            "ecosystem": ecosystem.strip().lower(),
            "pkg_name": pkg_name.strip(),
            "limit": limit,
        },
    ).all()
    return [str(row[0]) for row in rows]


def _ecosystem_from_raw(raw_json: Any) -> str:
    """从 Trivy raw_json 的 PURL（pkg:npm/...）解析生态，失败时归为 npm。"""
    if isinstance(raw_json, str):
        try:
            raw_json = json.loads(raw_json)
        except (ValueError, TypeError):
            return "npm"
    if isinstance(raw_json, dict):
        purl = (raw_json.get("PkgIdentifier") or {}).get("PURL") or ""
        if isinstance(purl, str) and purl.startswith("pkg:"):
            ecosystem = purl[4:].split("/", 1)[0].strip().lower()
            if ecosystem:
                return ecosystem
    return "npm"


def ecosystem_for_vuln(
    db: Session, vuln: dict[str, Any], scope: AccessScope | None = None
) -> str:
    """按 sbom_vulns.raw_json 的 PURL 判定漏洞所属生态（npm / pypi / ...）。

    Day 12：SQL 带租户/密级硬过滤；scope=None 仅供离线脚本走全局审计视角。
    """
    scope = scope or GLOBAL_AUDIT_SCOPE
    row = db.execute(
        FETCH_RAW_JSON_SQL, {"vuln_id": vuln["id"], **scope.sql_params()}
    ).first()
    return _ecosystem_from_raw(row[0] if row is not None else None)


@dataclass
class GuardedTriageOutcome:
    """护栏研判结果 + 可审计的过程证据（供批量验收脚本统计）。"""

    result: VulnTriageResult
    llm_called: bool
    max_similarity: float
    guardrail: str | None = None  # None | "low_similarity" | "retry_exhausted"
    retry_count: int = 0
    # Day 9：确定性安全降级标识（low_similarity / retry_exhausted 均为 True）
    degraded: bool = False
    citations: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    # Day 13：请求级脱敏审计记录（placeholder/type，不含原文；供 SSE 审计帧）
    redaction_audit: list[dict[str, str]] = field(default_factory=list)
    # Day 15：精确位置映射审计载荷（original/sanitized 切片区间 + 分类统计），
    # 仅在真实外发 LLM 的链路填充；拒答/短路链路恒为 None（绝不推审计帧）。
    redaction_audit_payload: dict[str, Any] | None = None
    # Day 21：Langfuse LLM 观测汇总（token/费用/响应时延/重试；未启用为 None）
    trace_summary: dict[str, Any] | None = None


def _manual_review_fallback(
    vuln: dict[str, Any],
    citations: list[dict[str, Any]],
    reason: str,
) -> VulnTriageResult:
    """构造保证通过 pydantic 校验的 manual_review 降级结果。

    guardrail_fallback 上下文仅对确定性护栏开放：允许零召回时
    source_parent_ids 为空；LLM 输出绝不享受此例外。
    """
    payload = {
        "cve_id": vuln["cve_id"],
        "pkg_name": vuln["pkg_name"],
        "action": "manual_review",
        "recommended_version": None,
        "confidence": 0.0,
        "rationale": reason,
        "source_parent_ids": [int(c["parent_id"]) for c in citations],
    }
    return VulnTriageResult.model_validate(payload, context={"guardrail_fallback": True})


def _build_vuln_context(vuln: dict[str, Any], ecosystem: str) -> str:
    return (
        f"编号：{vuln['cve_id']}\n"
        f"组件：{vuln['pkg_name']}（生态 {ecosystem}）\n"
        f"当前版本：{vuln['installed_version']}\n"
        f"官方修复版本：{vuln.get('fixed_version') or '暂无'}\n"
        f"严重级别：{vuln['severity']}\n"
        f"依赖范围：{vuln.get('dep_scope') or 'unknown'}\n"
        f"引入路径：{vuln.get('pkg_path') or '报告未提供'}"
    )


def _build_compliance_context(citations: list[dict[str, Any]]) -> str:
    blocks: list[str] = []
    for citation in citations:
        content = citation.get("content_md") or citation.get("content_preview") or ""
        if len(content) > 2500:
            content = content[:2500] + "\n...(内容截断)"
        blocks.append(
            f"parent_id={citation['parent_id']} 来源：{citation.get('doc_name', '')}"
            f" 第 {citation.get('page_num', '?')} 页"
            f"（{citation.get('section_title') or '未命名章节'}，"
            f"相似度 {citation['similarity']}）\n{content}"
        )
    return "\n\n".join(blocks)


def run_guarded_triage(
    db: Session,
    vuln: dict[str, Any],
    question: str | None = None,
    top_k: int = 5,
    *,
    llm_runner: Callable[..., VulnTriageResult] | None = None,
    embedding_client: Any | None = None,
    retriever: Callable[..., list[dict[str, Any]]] | None = None,
    scope: AccessScope | None = None,
    sanitizer: RequestSanitizer | None = None,
    observer: Any | None = None,
) -> GuardedTriageOutcome:
    """带两道确定性护栏的结构化研判入口。

    - 需要引用合规条款的研判：正常走相似度检索 + Instructor 结构化输出，
      升级版本经 pkg_registry_index 离线硬校验；
    - 纯外部无关问题（如菜谱/球赛）：仅提供 question 时以 question 为
      检索 Query，最高相似度必然 < 0.72，触发代码级短路，llm_called=False。

    Day 12：scope 为用户权限范围（HTTP 链路必传）；检索/回查 SQL 全部
    带租户/密级硬过滤，过滤后零召回同样触发低相似度短路（llm_called=False）。
    scope=None 仅供离线脚本走全局审计视角。

    Day 13：sanitizer 为请求级脱敏器（HTTP 链路必传，未传时创建独立实例）；
    调用 LLM 前对漏洞上下文 + 合规上下文（含人工追问）统一 sanitize()，
    审计记录随 outcome.redaction_audit 带出（仅 type/placeholder，无原文）。

    Day 21：observer 为可选领域观测句柄（GuardedRunObserver，无侵入）。
    传入时上报 record_retrieval 语义事件并挂载 LLM attempt 观察者
    （Generation/响应时延/版本校验细节全部内聚在 observability 目录），
    汇总随 outcome.trace_summary 带出；不传（默认）零额外开销，
    Day 7-20 行为与测试替身契约完全不变。所有观测 Fail-Open。
    """
    scope = scope or GLOBAL_AUDIT_SCOPE
    sanitizer = sanitizer if sanitizer is not None else RequestSanitizer()
    # 1. 检索 Query：有追问时围绕追问检索（库外无关问题在此暴露低相似度）
    if question and question.strip():
        query = question.strip()
    else:
        query = build_query(vuln)
    # Day 14：确定性注入守卫（检索之前的第一道代码级闸门）：
    # 追问命中越权注入模式时直接短路，连向量检索都不执行
    # （sql_recall_count=0），严禁外发 LLM，citations=[] 代码级拒答。
    # 放在检索前可保证 free-text 与结构化两条链路行为完全一致。
    injection_label = detect_prompt_injection(question, scope.allowed_classifications)
    if injection_label:
        log_security_audit(
            event="GUARDRAIL_PROMPT_INJECTION_NO_LLM",
            channel="triage.guardrail",
            scope=scope,
            sql_recall_count=0,
            llm_called=False,
            refused=True,
            cve_id=vuln.get("cve_id"),
            injection_type=injection_label,
            sources_suppressed=True,
        )
        return GuardedTriageOutcome(
            result=_manual_review_fallback(vuln, [], INJECTION_REFUSAL_MESSAGE),
            llm_called=False,
            max_similarity=0.0,
            guardrail="prompt_injection",
            citations=[],
            degraded=True,
        )

    # Embedding 同样发往公网 SaaS：必须与后续 LLM 外发共用本请求的
    # Sanitizer，先脱敏再检索，保证同一资产复用同一占位符编号。
    query = sanitizer.sanitize(query)
    client = embedding_client or get_embedding_client()
    query_vec = client.embed_query(query)
    citations = (retriever or retrieve_citations)(query_vec, top_k, scope)
    max_similarity = max((float(c["similarity"]) for c in citations), default=0.0)
    # Day 21：检索完成语义事件（Span/耗时/阈值 metadata 内聚在观察者）
    if observer is not None:
        observer.record_retrieval(
            query=query, top_k=top_k, threshold=LOW_SIMILARITY_THRESHOLD,
            citations=citations, max_similarity=max_similarity,
        )

    # 2. 护栏一：低相似度代码级短路，严禁调用 LLM / Instructor
    if max_similarity < LOW_SIMILARITY_THRESHOLD:
        # Day 14：结构化安全审计（role/tenant_id/sql_recall_count/llm_called/refused）
        log_security_audit(
            event="GUARDRAIL_LOW_SIMILARITY",
            channel="triage.guardrail",
            scope=scope,
            sql_recall_count=len(citations),
            llm_called=False,
            refused=True,
            cve_id=vuln.get("cve_id"),
            pkg_name=vuln.get("pkg_name"),
            question=question,
            max_similarity=round(max_similarity, 6),
            threshold=LOW_SIMILARITY_THRESHOLD,
        )
        reason = (
            f"合规知识库最高召回相似度 {max_similarity:.4f} 低于阈值 "
            f"{LOW_SIMILARITY_THRESHOLD}，判定为库外无关问题或无合规依据，"
            "已代码级短路拦截（未调用大模型），请人工复核后再行研判。"
        )
        return GuardedTriageOutcome(
            result=_manual_review_fallback(vuln, citations, reason),
            llm_called=False,
            max_similarity=max_similarity,
            guardrail="low_similarity",
            citations=citations,
            degraded=True,
        )

    # 3. 护栏二：离线版本硬校验上下文 + Instructor max_retries=3
    ecosystem = ecosystem_for_vuln(db, vuln, scope)
    validation_context = {
        "ecosystem": ecosystem,
        "check_version_exists": lambda eco, pkg, ver: check_version_exists(db, eco, pkg, ver),
        "get_valid_versions": lambda eco, pkg: get_valid_versions(db, eco, pkg),
    }
    retry_counter = {"count": 0}

    def _on_retry() -> None:
        retry_counter["count"] += 1

    runner = llm_runner or run_structured_triage
    # Day 13：LLM 外发前统一脱敏——漏洞上下文 + RAG 上下文 + 用户追问
    # （护栏链路追问仅进检索 Query 不进 Prompt，此处仍先 sanitize 一遍，
    # 保证追问中的敏感值也进入本请求映射，LLM 回显时可被本地还原）。
    if question and question.strip():
        sanitizer.sanitize(question.strip())
    # Day 15：sanitize_with_audit 与 sanitize 输出严格等价，同时产出
    # 精确 orig/sanitized 切片区间；两段外发上下文合并为全量审计载荷
    # （固定指令样板不含敏感模式，不计入审计文本）。
    vuln_audit = sanitizer.sanitize_with_audit(_build_vuln_context(vuln, ecosystem))
    compliance_audit = sanitizer.sanitize_with_audit(_build_compliance_context(citations))
    vuln_context = vuln_audit["sanitized_text"]
    compliance_context = compliance_audit["sanitized_text"]
    audit_payload = merge_audit_payloads([vuln_audit, compliance_audit])
    # 仅带 type/placeholder 的审计元信息（records 键兼容 Day 13 契约）
    audit_meta = [
        {"type": r["type"], "placeholder": r["placeholder"]}
        for r in sanitizer.get_audit_records()
    ]
    runner_kwargs: dict[str, Any] = {
        "max_retries": 3,
        "validation_context": validation_context,
        "retry_hook": _on_retry,
    }
    # 默认 runner 支持请求级 sanitizer 透传；测试替身/自定义 runner
    # 保持 Day 7 契约（仅 5 个参数），不强行注入新 kwarg。
    collector = None
    if runner is _DEFAULT_STRUCTURED_RUNNER:
        runner_kwargs["sanitizer"] = sanitizer
        # Day 21：LLM attempt 观察者（仅默认 runner 支持该 kwarg，Fail-Open）
        if observer is not None:
            collector = observer.llm_attempts()
            if collector is not None:
                runner_kwargs["trace_collector"] = collector
    try:
        result = runner(vuln_context, compliance_context, **runner_kwargs)
        trace_summary = collector.finalize(final_result=result) if collector else None
        return GuardedTriageOutcome(
            result=result,
            llm_called=True,
            max_similarity=max_similarity,
            guardrail=None,
            retry_count=retry_counter["count"],
            citations=citations,
            redaction_audit=audit_meta,
            redaction_audit_payload=audit_payload,
            trace_summary=trace_summary,
        )
    except (InstructorRetryException, ValidationError) as exc:
        # 重试耗尽：记录结构化日志并安全降级，绝不向调用方抛 500
        error_message = f"{type(exc).__name__}: {exc}"[:500]
        # parse:error 每次校验失败都会触发；最后一次失败后不再重试，
        # 故真实重试次数 = 校验失败次数 - 1（初次 + 3 次重试 = 4 次失败）
        retry_count = max(retry_counter["count"] - 1, 0)
        logger.warning(
            json.dumps(
                {
                    "event": "GUARDRAIL_RETRY_EXHAUSTED",
                    "cve_id": vuln.get("cve_id"),
                    "pkg_name": vuln.get("pkg_name"),
                    "retry_count": retry_count,
                    "max_retries": 3,
                    "degraded": True,
                    "action": "manual_review",
                    "message": (
                        "离线版本库无可用安全修复版本，经 3 次校验重试"
                        "（max_retries=3）后已安全降级为人工研判 manual_review"
                    ),
                    "llm_called": True,
                    "error": error_message,
                },
                ensure_ascii=False,
            )
        )
        reason = (
            "离线版本库 pkg_registry_index 无通过校验的安全修复版本"
            "（0-day 漏洞无可用安全版本或模型持续虚构版本号），"
            "经 3 次校验重试（max_retries=3）后已安全降级为人工研判，"
            "请人工从真实可用版本中选择修复版本或另行处置。"
        )
        trace_summary = collector.finalize(final_result=None) if collector else None
        return GuardedTriageOutcome(
            result=_manual_review_fallback(vuln, citations, reason),
            llm_called=True,
            max_similarity=max_similarity,
            guardrail="retry_exhausted",
            retry_count=retry_count,
            citations=citations,
            error=error_message,
            degraded=True,
            redaction_audit=audit_meta,
            redaction_audit_payload=audit_payload,
            trace_summary=trace_summary,
        )

