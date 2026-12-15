"""Day 16：批量 SBOM 异步研判 Celery 任务。

红线：
  - tenant_id / role 由投递接口从验签 JWT 显式传入，Worker 内用
    resolve_access_scope(CurrentUser(...)) 重建权限范围（唯一可信推导路径，
    绝不使用 GLOBAL_AUDIT_SCOPE，绝不信任客户端字段）；
  - real 模式复用 Day 6/7 链路：fetch_vuln（租户/密级硬过滤定位）->
    run_guarded_triage（低相似度短路 + pkg_registry_index 离线版本硬校验
    + Day 13 脱敏）-> Day 8 HITL 仅写 hitl_approvals(pending)，绝不写
    vuln_tickets；dev_only 依赖走规则去噪跳过 LLM（与 sbom_vulns.dep_scope 对齐）；
  - mock 模式不消耗 LLM Token：按 item_delay_ms 模拟耗时，保留 dev_only
    去噪与单条异常隔离分支；
  - 单条异常隔离：每条漏洞独立 try/except + 独立 DB 会话，失败记入
    errors 并标记 manual_review/failed，绝不导致整批崩溃；
  - 每处理完 1 条实时更新 Redis 进度（sbom:batch:{task_id}:progress，TTL 3600）。

表/字段唯一事实源：backend/db/init.sql（本模块不新增任何列/表；
研判结果本体经 Celery result backend + Redis 交付，落库仅 HITL pending）。
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any

from celery.utils.log import get_task_logger
from app.access import AccessScope, resolve_access_scope
from app.auth import CurrentUser
from app.celery_app import celery_app
from app.db.session import SessionLocal
from app.schemas.triage import VulnTriageResult
from app.services.batch_progress import write_progress
from app.services.hitl import create_pending_approval, should_require_hitl
from app.services.triage import fetch_vuln
from app.services.triage_guardrail import run_guarded_triage

logger = get_task_logger(__name__)

# CVE 硬校验：与 app.schemas.triage._CVE_PATTERN 完全一致（大写 CVE + 4 位年份 + ≥4 位序号）
_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

# dev_only 规则去噪的确定性豁免依据（与 sbom_parser / triage 的 dep_scope 口径一致）
_DEV_ONLY_RATIONALE = (
    "dev_only 仅开发依赖：生产构建不包含该组件，运行态不可达，"
    "按去噪规则跳过 LLM 研判；如需正式 VEX 豁免请走 HITL 人工审批。"
)

# 进入 proposal_json.vuln_meta 的字段（与 sbom_vulns 列及 Day 8 SSE 链路对齐）
_VULN_META_KEYS = (
    "id", "scan_id", "cve_id", "pkg_name", "installed_version",
    "fixed_version", "severity", "dep_scope", "pkg_path",
)

MAX_BATCH_ITEMS = 500
MAX_ITEM_DELAY_MS = 10_000


def _now_progress_writer(task_id: str, batch_id: str, tenant_id: str):
    """构造进度写入闭包：计数状态由任务主循环持有，每条更新一次。"""

    def _write(
        *, status: str, stage: str, total: int, processed: int,
        succeeded: int, skipped: int, failed: int,
    ) -> None:
        try:
            write_progress(
                task_id,
                batch_id=batch_id,
                tenant_id=tenant_id,
                status=status,
                stage=stage,
                total=total,
                processed=processed,
                succeeded=succeeded,
                skipped_dev_only=skipped,
                failed=failed,
            )
        except Exception:
            # Redis 抖动不允许炸掉整批任务：记日志后继续研判
            logger.exception("[BATCH] 进度写入 Redis 失败 task_id=%s", task_id)

    return _write


def _rebuild_scope(tenant_id: str, role: str) -> AccessScope:
    """由显式透传的 tenant_id/role 重建权限范围（与 HTTP 链路同一推导函数）。

    allowed_classifications 仅是模型必填占位：resolve_access_scope 按
    role/tenant_id 裁决，绝不读取该 Claim（Day 12 纯函数红线）。
    """
    user = CurrentUser(
        username=f"celery:{role}",
        tenant_id=tenant_id,
        role=role,
        allowed_classifications=[],
    )
    return resolve_access_scope(user)


def _required_field(item: dict[str, Any], key: str) -> str:
    """必填字段校验：缺失/空白直接抛错，由单条隔离分支捕获。"""
    value = item.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"缺失必填字段 {key}")
    return value.strip()


def _validate_item(item: Any) -> dict[str, Any]:
    """单条入参硬校验：非法结构/必填缺失/畸形 CVE 一律抛 ValueError。"""
    if not isinstance(item, dict):
        raise ValueError("漏洞条目必须为 JSON 对象")
    if item.get("simulate_error"):
        # 破坏测试专用开关：显式触发模拟异常，验证单条隔离
        raise RuntimeError("simulate_error=true：刻意注入的模拟异常（破坏测试）")
    cve_id = _required_field(item, "cve_id")
    if not _CVE_PATTERN.match(cve_id):
        raise ValueError(f"非法 CVE 编号格式：{cve_id!r}，须匹配 ^CVE-\\d{{4}}-\\d{{4,}}$")
    _required_field(item, "pkg_name")
    _required_field(item, "installed_version")
    _required_field(item, "severity")
    return item


def _dev_only_skip_record(item: dict[str, Any], index: int, mode: str) -> dict[str, Any]:
    """dev_only 规则去噪：确定性跳过 LLM，产出合法的 manual_review 结构。

    action 沿用 VulnTriageResult 枚举 manual_review（去噪建议豁免，
    正式豁免仍须 HITL 审批，绝不自动写 exempt_vex 工单）。
    """
    return {
        "index": index,
        "cve_id": item["cve_id"],
        "pkg_name": item["pkg_name"],
        "dep_scope": "dev_only",
        "status": "skipped_dev_only",
        "mode": mode,
        "llm_called": False,
        "triage_result": {
            "cve_id": item["cve_id"],
            "pkg_name": item["pkg_name"],
            "action": "manual_review",
            "recommended_version": None,
            "confidence": 1.0,
            "rationale": _DEV_ONLY_RATIONALE,
            "source_parent_ids": [],
        },
    }


def _failure_record(item: Any, index: int, exc: Exception) -> dict[str, Any]:
    """单条失败记录：进 errors 列表，标记 manual_review/failed，不带 traceback。"""
    message = f"{type(exc).__name__}: {exc}"[:500]
    cve_id = item.get("cve_id") if isinstance(item, dict) else None
    pkg_name = item.get("pkg_name") if isinstance(item, dict) else None
    return {
        "index": index,
        "cve_id": cve_id,
        "pkg_name": pkg_name,
        "status": "failed",
        "action": "manual_review",
        "error": message,
    }


def _real_triage_one(
    item: dict[str, Any], index: int, scope: AccessScope, task_id: str
) -> dict[str, Any]:
    """real 模式单条：独立会话定位漏洞 -> Day 6/7 护栏研判 -> HITL 落库。

    每条独立 Session（用完即关），绝不跨条/跨进程复用连接。
    """
    scan_id = _required_field(item, "scan_id")
    vuln_id = item.get("vuln_id")
    if vuln_id is not None:
        vuln_id = int(vuln_id)
    with SessionLocal() as session:
        # fetch_vuln SQL 强制租户/密级硬过滤：越权/不存在一律定位失败
        vuln = fetch_vuln(session, scan_id, item["cve_id"], vuln_id, scope)
        if vuln is None:
            raise LookupError(
                f"sbom_vulns 中未找到当前租户可见记录：scan_id={scan_id}, "
                f"cve_id={item['cve_id']}, vuln_id={vuln_id}"
            )
        # 以库内真实 dep_scope 为准去噪（客户端传入值不可信）
        if (vuln.get("dep_scope") or "") == "dev_only":
            record = _dev_only_skip_record(
                {**item, "cve_id": vuln["cve_id"], "pkg_name": vuln["pkg_name"]},
                index,
                mode="real",
            )
            record["vuln_id"] = vuln["id"]
            return record
        question = item.get("question")
        outcome = run_guarded_triage(
            session,
            vuln,
            question=question if isinstance(question, str) else None,
            top_k=int(item.get("top_k") or 5),
            scope=scope,
        )
        result: VulnTriageResult = outcome.result
        record = {
            "index": index,
            "vuln_id": vuln["id"],
            "cve_id": vuln["cve_id"],
            "pkg_name": vuln["pkg_name"],
            "dep_scope": vuln.get("dep_scope"),
            "status": "succeeded",
            "mode": "real",
            "llm_called": outcome.llm_called,
            "guardrail": outcome.guardrail,
            "degraded": outcome.degraded,
            "retry_count": outcome.retry_count,
            "max_similarity": round(outcome.max_similarity, 6),
            "triage_result": result.model_dump(),
            "hitl_required": False,
            "approval_id": None,
        }
        # Day 8 确定性 HITL：命中仅写 hitl_approvals(pending)，绝不写 vuln_tickets
        trigger_reason = should_require_hitl(result, vuln)
        if trigger_reason is not None:
            proposal = {
                "triage_result": result.model_dump(),
                "vuln_meta": {key: vuln.get(key) for key in _VULN_META_KEYS},
                "citations": [
                    {k: v for k, v in c.items() if k != "content_md"}
                    for c in outcome.citations
                ],
                "guardrail": outcome.guardrail,
                "max_similarity": round(outcome.max_similarity, 6),
                "llm_called": outcome.llm_called,
                "retry_count": outcome.retry_count,
                "degraded": outcome.degraded,
                "source": "celery_batch",
                "batch_task_id": task_id,
            }
            approval_id = create_pending_approval(
                session,
                triage_result=result,
                vuln_meta=vuln,
                trigger_reason=trigger_reason,
                proposal=proposal,
            )
            session.commit()
            record["hitl_required"] = True
            record["approval_id"] = approval_id
            record["trigger_reason"] = trigger_reason
        return record


def _mock_triage_one(
    item: dict[str, Any], index: int, item_delay_ms: int
) -> dict[str, Any]:
    """mock 模式单条：不消耗 LLM Token，按 item_delay_ms 模拟研判耗时。"""
    if item_delay_ms > 0:
        time.sleep(item_delay_ms / 1000.0)
    # 复用 Day 6 pydantic 硬校验，保证 mock 输出与真实契约同构
    result = VulnTriageResult.model_validate(
        {
            "cve_id": item["cve_id"],
            "pkg_name": item["pkg_name"],
            "action": "manual_review",
            "recommended_version": None,
            "confidence": 0.5,
            "rationale": (
                "mock 压测模式：未调用 LLM，按模拟时延产出占位研判结论，"
                "仅供并发/进度/异常隔离验证，不作为处置依据。"
            ),
            "source_parent_ids": [1],
        }
    )
    return {
        "index": index,
        "cve_id": item["cve_id"],
        "pkg_name": item["pkg_name"],
        "dep_scope": item.get("dep_scope"),
        "status": "succeeded",
        "mode": "mock",
        "llm_called": False,
        "guardrail": None,
        "degraded": False,
        "triage_result": result.model_dump(),
        "hitl_required": False,
        "approval_id": None,
    }


@celery_app.task(name="app.tasks.sbom_triage.triage_sbom_batch_task", bind=True)
def triage_sbom_batch_task(
    self,
    batch_id: str,
    vuln_items: list[dict],
    tenant_id: str,
    role: str,
    mode: str = "real",
    item_delay_ms: int = 0,
) -> dict[str, Any]:
    """批量 SBOM 研判任务：单条异常隔离 + 实时 Redis 进度。

    tenant_id/role 必须显式传入（投递接口从验签 JWT 提取），Worker 内
    重建 AccessScope 后所有 SQL 复用 Day 12 租户/密级硬过滤，严禁跨租户读写。
    """
    task_id = self.request.id or "eager"
    if mode not in ("real", "mock"):
        raise ValueError(f"非法 mode={mode!r}，仅支持 real / mock")
    if not isinstance(vuln_items, list) or not vuln_items:
        raise ValueError("vuln_items 必须为非空列表")
    if len(vuln_items) > MAX_BATCH_ITEMS:
        raise ValueError(f"单批最多 {MAX_BATCH_ITEMS} 条，收到 {len(vuln_items)}")
    item_delay_ms = max(0, min(int(item_delay_ms), MAX_ITEM_DELAY_MS))
    scope = _rebuild_scope(tenant_id, role)

    total = len(vuln_items)
    processed = succeeded = skipped = failed = 0
    results: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    _progress = _now_progress_writer(task_id, batch_id, tenant_id)

    # RUNNING / denoising：进入去噪与研判主循环
    _progress(
        status="RUNNING", stage="denoising", total=total, processed=0,
        succeeded=0, skipped=0, failed=0,
    )
    logger.info(
        "[BATCH] start task_id=%s batch_id=%s tenant_id=%s role=%s mode=%s total=%d",
        task_id, batch_id, tenant_id, role, mode, total,
    )

    for index, raw_item in enumerate(vuln_items):
        record: dict[str, Any] | None = None
        stage = "triaging"
        try:
            item = _validate_item(raw_item)
            if mode == "real":
                # real 模式一律以库内真实 dep_scope 为准（_real_triage_one
                # 内做 dev_only 规则去噪），客户端传入的 dep_scope 不可信
                record = _real_triage_one(item, index, scope, task_id)
                stage = (
                    "denoising"
                    if record["status"] == "skipped_dev_only"
                    else "triaging"
                )
            elif (item.get("dep_scope") or "") == "dev_only":
                # mock 模式规则去噪：dev_only 跳过模拟研判耗时
                stage = "denoising"
                record = _dev_only_skip_record(item, index, mode="mock")
            else:
                record = _mock_triage_one(item, index, item_delay_ms)
        except Exception as exc:  # noqa: BLE001 —— 单条异常隔离红线：绝不整批崩溃
            logger.warning(
                "[BATCH] item failed task_id=%s index=%d error=%s",
                task_id, index, exc,
            )
            record = _failure_record(raw_item, index, exc)

        if record["status"] == "skipped_dev_only":
            skipped += 1
        elif record["status"] == "failed":
            failed += 1
            errors.append(record)
        else:
            succeeded += 1
            if record.get("hitl_required"):
                stage = "persisting"  # 本条含 hitl_approvals(pending) 落库动作
        results.append(record)
        processed += 1
        # 每处理完 1 条实时更新进度（含失败/跳过条目）
        _progress(
            status="RUNNING", stage=stage, total=total, processed=processed,
            succeeded=succeeded, skipped=skipped, failed=failed,
        )

    summary = {
        "task_id": task_id,
        "batch_id": batch_id,
        "tenant_id": tenant_id,
        "role": role,
        "mode": mode,
        "status": "COMPLETED",
        "total": total,
        "processed": processed,
        "succeeded": succeeded,
        "skipped_dev_only": skipped,
        "failed": failed,
        "results": results,
        "errors": errors,
    }
    # COMPLETED / done：最终进度（结果本体经 result backend 交付）
    _progress(
        status="COMPLETED", stage="done", total=total, processed=processed,
        succeeded=succeeded, skipped=skipped, failed=failed,
    )
    logger.info(
        "[BATCH] done task_id=%s succeeded=%d skipped_dev_only=%d failed=%d",
        task_id, succeeded, skipped, failed,
    )
    return summary
