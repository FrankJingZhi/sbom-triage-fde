"""Day 16：批量 SBOM 异步研判 Celery 任务。

红线：
  - tenant_id / role 由投递接口从验签 JWT 显式传入，Worker 内用
    resolve_access_scope(CurrentUser(...)) 重建权限范围（唯一可信推导路径，
    绝不使用 GLOBAL_AUDIT_SCOPE，绝不信任客户端字段）；
  - real 模式复用 Day 6/7 链路：fetch_vuln（租户/密级硬过滤定位）->
    run_guarded_triage（低相似度短路 + pkg_registry_index 离线版本硬校验
    + Day 13 脱敏）-> 统一双轨分流器 triage_dispatcher：人工门禁仅写
    hitl_approvals(pending)（绝不写 vuln_tickets），自动绿灯幂等写
    vuln_tickets(auto_approved)；dev_only 依赖走规则去噪跳过 LLM
    （与 sbom_vulns.dep_scope 对齐，不进任何审批/工单表）；
  - mock 模式不消耗 LLM Token：按 item_delay_ms 模拟耗时，保留 dev_only
    去噪与单条异常隔离分支；
  - 单条异常隔离：每条漏洞独立 try/except + 独立 DB 会话，失败记入
    errors 并标记 manual_review/failed，绝不导致整批崩溃；
  - 每处理完 1 条实时更新 Redis 进度（sbom:batch:{task_id}:progress）：
    Day 16 /batch TTL 3600；Day 17/19 /upload TTL 86400。每次写入均带
    tenant_id 与 UTC ISO-8601 updated_at 心跳（供 GET /tasks 超时判定）。

表/字段唯一事实源：backend/db/init.sql（本模块不新增任何列/表；
研判结果本体经 Celery result backend + Redis 交付，落库经统一分流器：
HITL pending 或 auto_approved 工单；Redis 进度额外统计
auto_ticketed_count / pending_approval_count）。
"""

from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path
from typing import Any

from celery.exceptions import WorkerShutdown, WorkerTerminate
from celery.utils.log import get_task_logger
from app.access import AccessScope, resolve_access_scope
from app.auth import CurrentUser
from app.celery_app import celery_app
from app.db.session import SessionLocal
from app.schemas.triage import VulnTriageResult
from app.services.batch_progress import (
    read_progress,
    write_progress,
    write_upload_progress,
)
from app.services.hitl import create_pending_approval, should_require_hitl
from app.services.triage_dispatcher import dispatch_triage_outcome
from app.services.triage import fetch_vuln
from app.services.sbom_parser import parse_trivy_report
from app.services.triage_guardrail import run_guarded_triage
from app.observability.triage_observer import BatchItemObserver, BatchTriageObserver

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
    "tenant_id", "classification",
)

MAX_BATCH_ITEMS = 500
MAX_ITEM_DELAY_MS = 10_000


def _now_progress_writer(task_id: str, batch_id: str, tenant_id: str):
    """构造进度写入闭包：计数状态由任务主循环持有，每条更新一次。"""

    def _write(
        *, status: str, stage: str, total: int, processed: int,
        succeeded: int, skipped: int, failed: int,
        auto_ticketed: int = 0, pending_approval: int = 0,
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
                auto_ticketed_count=auto_ticketed,
                pending_approval_count=pending_approval,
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
    item: dict[str, Any], index: int, scope: AccessScope, task_id: str,
    item_obs: BatchItemObserver | None = None,
) -> dict[str, Any]:
    """real 模式单条：独立会话定位漏洞 -> Day 6/7 护栏研判 -> HITL 落库。

    每条独立 Session（用完即关），绝不跨条/跨进程复用连接。
    Day 21：item_obs 为可选单条观测句柄（无侵入，默认 None 零开销）。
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
            observer=item_obs.guarded_observer() if item_obs is not None else None,
        )
        if item_obs is not None:
            item_obs.record_triage_outcome(outcome)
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
        # 统一双轨分流（与单条 SSE 同一入口）：人工门禁仅写
        # hitl_approvals(pending)（绝不写 vuln_tickets）；自动绿灯幂等写
        # vuln_tickets(auto_approved, open)。每条研判完成即分流落库。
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
        dispatch = dispatch_triage_outcome(
            session,
            triage_result=result,
            vuln_meta=vuln,
            similarity_score=round(outcome.max_similarity, 6),
            proposal=proposal,
            scope=scope,
        )
        session.commit()
        record["outcome"] = dispatch["outcome"]
        if dispatch["outcome"] == "pending_approval":
            record["hitl_required"] = True
            record["approval_id"] = dispatch["approval_id"]
            record["trigger_reason"] = dispatch["trigger_reason"]
        else:
            record["ticket_id"] = dispatch["ticket_id"]
            record["approval_source"] = dispatch["approval_source"]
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
    auto_ticketed = pending_approval = 0
    results: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    _progress = _now_progress_writer(task_id, batch_id, tenant_id)

    # Day 21 重构：领域观察者收口全部观测细节（Trace/Span/成本汇总/flush），
    # 业务层只保留 item_scope 上下文与单行语义事件。
    with BatchTriageObserver(
        task_id=task_id, tenant_id=tenant_id, role=role, mode=mode,
        total=total, batch_id=batch_id,
    ) as obs:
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
            with obs.item_scope(raw_item, index) as item_obs:
                try:
                    item = _validate_item(raw_item)
                    if mode == "real":
                        # real 模式一律以库内真实 dep_scope 为准（_real_triage_one
                        # 内做 dev_only 规则去噪），客户端传入的 dep_scope 不可信
                        record = _real_triage_one(item, index, scope, task_id, item_obs)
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
                        item_obs.record_mock_llm(record)
                except Exception as exc:  # noqa: BLE001 —— 单条异常隔离红线：绝不整批崩溃
                    logger.warning(
                        "[BATCH] item failed task_id=%s index=%d error=%s",
                        task_id, index, exc,
                    )
                    record = _failure_record(raw_item, index, exc)
                item_obs.close(record)

            if record["status"] == "skipped_dev_only":
                skipped += 1
            elif record["status"] == "failed":
                failed += 1
                errors.append(record)
            else:
                succeeded += 1
                if record.get("outcome") == "pending_approval":
                    pending_approval += 1
                    stage = "persisting"  # 本条含 hitl_approvals(pending) 落库动作
                elif record.get("outcome") == "auto_ticketed":
                    auto_ticketed += 1
                    stage = "persisting"  # 本条含 vuln_tickets(auto_approved) 落库动作
            results.append(record)
            processed += 1
            # 每处理完 1 条实时更新进度（含失败/跳过条目 + 双轨分流计数）
            _progress(
                status="RUNNING", stage=stage, total=total, processed=processed,
                succeeded=succeeded, skipped=skipped, failed=failed,
                auto_ticketed=auto_ticketed, pending_approval=pending_approval,
            )

        # 去噪全景语义事件（本任务无独立解析阶段，按最终计数补记）
        obs.record_denoise(
            total_vulns=total, ignored_dev_count=skipped, triaged_count=total - skipped,
        )
        obs.set_counters(
            auto_ticketed=auto_ticketed, pending_approval=pending_approval,
            failed=failed,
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
        "auto_ticketed_count": auto_ticketed,
        "pending_approval_count": pending_approval,
        "results": results,
        "errors": errors,
    }
    # COMPLETED / done：最终进度（结果本体经 result backend 交付）
    _progress(
        status="COMPLETED", stage="done", total=total, processed=processed,
        succeeded=succeeded, skipped=skipped, failed=failed,
        auto_ticketed=auto_ticketed, pending_approval=pending_approval,
    )
    logger.info(
        "[BATCH] done task_id=%s succeeded=%d skipped_dev_only=%d failed=%d",
        task_id, succeeded, skipped, failed,
    )
    return summary


# --- Day 17：批量 SBOM 上传任务（file_path 驱动，4 阶段实时进度） --------------
#
# 投递契约（POST /api/triage/upload）：Celery 参数仅 task_id / file_path /
# tenant_id 三个小字段，严禁携带大 JSON 原文；role / triage_mode /
# item_delay_ms 等小型调度配置由投递接口写入初始 Redis 进度 JSON
# （extra 字段），Worker 启动时读取一次——身份事实源仍是验签 JWT。
#
# 阶段契约（sbom:batch:{task_id}:progress，TTL 86400，每次写入刷新）：
#   parsing   percent 5 -> 15   解析 SBOM 依赖树与漏洞清单（utf-8 显式读取）
#   denoising percent 15 -> 35  Day 3 确定性三分类去噪 + sbom_vulns 入库
#   triaging  percent 35 -> 95  逐条 AI 研判（单条 try/except 异常隔离）
#   completed percent 100       最终汇总；任何阶段失败 -> status=FAILED/stage=failed
# 任务结束（无论成败）finally 清理临时上传文件。

# 与 backend/db/init.sql 的 sbom_vulns DDL 严格一致（不新增任何列/表）
_UPLOAD_INSERT_SQL = None  # 惰性构造（避免模块导入期依赖 sqlalchemy text 之外的副作用）
_UPLOAD_DELETE_SCAN_SQL = None


def _upload_sql():
    global _UPLOAD_INSERT_SQL, _UPLOAD_DELETE_SCAN_SQL
    if _UPLOAD_INSERT_SQL is None:
        from sqlalchemy import text

        _UPLOAD_DELETE_SCAN_SQL = text(
            "DELETE FROM sbom_vulns WHERE scan_id = :scan_id"
        )
        _UPLOAD_INSERT_SQL = text(
            """
            INSERT INTO sbom_vulns
                (scan_id, cve_id, pkg_name, installed_version, fixed_version,
                 severity, pkg_path, dep_scope, raw_json, tenant_id, classification)
            VALUES
                (:scan_id, :cve_id, :pkg_name, :installed_version, :fixed_version,
                 :severity, :pkg_path, :dep_scope, CAST(:raw_json AS jsonb),
                 :tenant_id, 'public')
            RETURNING id
            """
        )
    return _UPLOAD_DELETE_SCAN_SQL, _UPLOAD_INSERT_SQL


@celery_app.task(name="app.tasks.sbom_triage.triage_sbom_upload_task", bind=True)
def triage_sbom_upload_task(
    self,
    task_id: str,
    file_path: str,
    tenant_id: str,
) -> dict[str, Any]:
    """Day 17 批量上传研判：parsing -> denoising -> triaging -> completed。

    单条异常隔离红线与 Day 16 一致：每条独立 try/except + 独立 DB 会话，
    失败计入 failed_count / errors，绝不中断整批。
    """
    celery_id = self.request.id or task_id
    if celery_id != task_id:
        # 进度键以投递接口生成的 task_id 为准（apply_async(task_id=...) 保证一致）
        logger.warning("[UPLOAD] celery_id=%s != task_id=%s", celery_id, task_id)

    initial = read_progress(task_id) or {}
    filename = str(initial.get("filename") or Path(file_path).name)
    role = str(initial.get("role") or "dev_team_a")  # 缺失时按最小权限兜底
    mode = str(initial.get("triage_mode") or "real")
    if mode not in ("real", "mock"):
        mode = "real"
    item_delay_ms = max(0, min(int(initial.get("item_delay_ms") or 0), MAX_ITEM_DELAY_MS))
    scope = _rebuild_scope(tenant_id, role)

    state = {
        "total": 0, "processed": 0, "dev_only_skipped": 0,
        "failed_count": 0, "errors": [], "percent": 0, "stage": "queued",
        "auto_ticketed_count": 0, "pending_approval_count": 0,
    }

    def _progress(status: str, stage: str, percent: int, **overrides) -> None:
        state["percent"] = percent
        state["stage"] = stage
        try:
            write_upload_progress(
                task_id,
                tenant_id=tenant_id,
                filename=filename,
                status=status,
                stage=stage,
                percent=percent,
                total=state["total"],
                processed=state["processed"],
                dev_only_skipped=state["dev_only_skipped"],
                failed_count=state["failed_count"],
                errors=state["errors"],
                extra={
                    "auto_ticketed_count": state["auto_ticketed_count"],
                    "pending_approval_count": state["pending_approval_count"],
                },
                **overrides,
            )
        except Exception:
            logger.exception("[UPLOAD] 进度写入 Redis 失败 task_id=%s", task_id)

    results: list[dict[str, Any]] = []
    scan_id = f"upload-{task_id}"
    # Day 21 重构：领域观察者收口全部观测细节；异常终态/汇总/flush 由
    # __exit__ 内聚处理（Worker 关停 -> INTERRUPTED，其余异常 -> FAILED）。
    with BatchTriageObserver(
        task_id=task_id, tenant_id=tenant_id, role=role, mode=mode,
        filename=filename,
    ) as obs:
        try:
            # --- 阶段 1：parsing（5 -> 15）------------------------------------
            _progress("RUNNING", "parsing", 5)
            logger.info(
                "[UPLOAD] start task_id=%s tenant_id=%s role=%s mode=%s file=%s",
                task_id, tenant_id, role, mode, file_path,
            )
            # parse_trivy_report 内部显式 encoding="utf-8" 读取 + 三分类去噪 + 去重
            parsed = parse_trivy_report(file_path)
            records = parsed.records
            if len(records) > MAX_BATCH_ITEMS:
                raise ValueError(
                    f"单批最多 {MAX_BATCH_ITEMS} 条漏洞，解析得到 {len(records)} 条"
                )
            state["total"] = len(records)
            _progress("RUNNING", "parsing", 15)

            # --- 阶段 2：denoising（15 -> 35）：确定性打标 + 真实字段入库 --------
            _progress("RUNNING", "denoising", 15)
            delete_sql, insert_sql = _upload_sql()
            triage_items: list[dict[str, Any]] = []
            # 单事务幂等入库：同 scan_id 先清理后插入（task_acks_late 重投递安全）
            with SessionLocal() as session, session.begin():
                session.execute(delete_sql, {"scan_id": scan_id})
                for record in records:
                    row_id = session.execute(
                        insert_sql,
                        {
                            "scan_id": scan_id,
                            "cve_id": record.cve_id,
                            "pkg_name": record.pkg_name,
                            "installed_version": record.installed_version,
                            "fixed_version": record.fixed_version,
                            "severity": record.severity,
                            "pkg_path": record.pkg_path,
                            "dep_scope": record.dep_scope,
                            "raw_json": json.dumps(record.raw_json, ensure_ascii=False),
                            "tenant_id": tenant_id,
                        },
                    ).scalar_one()
                    if record.dep_scope == "dev_only":
                        state["dev_only_skipped"] += 1
                    else:
                        triage_items.append(
                            {
                                "scan_id": scan_id,
                                "vuln_id": row_id,
                                "cve_id": record.cve_id,
                                "pkg_name": record.pkg_name,
                                "installed_version": record.installed_version,
                                "fixed_version": record.fixed_version,
                                "severity": record.severity,
                                "dep_scope": record.dep_scope,
                            }
                        )
            _progress("RUNNING", "denoising", 35)
            # 解析 + 去噪阶段完成语义事件（压缩率/耗时内聚在观察者）
            obs.record_denoise(
                total_vulns=state["total"],
                ignored_dev_count=state["dev_only_skipped"],
                triaged_count=len(triage_items),
            )

            # --- 阶段 3：triaging（35 -> 95）：逐条研判 + 单条异常隔离 -----------
            _progress("RUNNING", "triaging", 35)
            triage_total = len(triage_items)
            for index, item in enumerate(triage_items):
                with obs.item_scope(item, index) as item_obs:
                    try:
                        # 与 Day 16 一致：单条入参硬校验（畸形 CVE 等进隔离分支）
                        item = _validate_item(item)
                        if mode == "real":
                            record_out = _real_triage_one(item, index, scope, task_id, item_obs)
                        else:
                            record_out = _mock_triage_one(item, index, item_delay_ms)
                            item_obs.record_mock_llm(record_out)
                    except (WorkerTerminate, WorkerShutdown):
                        # Ctrl+C 温关停：不是单条业务失败，向任务级分支冒泡，
                        # 保留临时文件 + 不 ack，由 broker 重投递后从头幂等重跑
                        # （item_scope 上下文自动以 WARNING 闭合本条 Span）
                        raise
                    except Exception as exc:  # noqa: BLE001 —— 单条隔离红线
                        logger.warning(
                            "[UPLOAD] item failed task_id=%s index=%d error=%s",
                            task_id, index, exc,
                        )
                        record_out = _failure_record(item, index, exc)
                    item_obs.close(record_out)
                if record_out["status"] == "failed":
                    state["failed_count"] += 1
                    state["errors"].append(record_out)
                elif record_out.get("outcome") == "auto_ticketed":
                    state["auto_ticketed_count"] += 1
                elif record_out.get("outcome") == "pending_approval":
                    state["pending_approval_count"] += 1
                results.append(record_out)
                state["processed"] += 1
                percent = 35 + int(60 * state["processed"] / max(triage_total, 1))
                _progress("RUNNING", "triaging", min(percent, 95))

            # --- 阶段 4：completed（100）---------------------------------------
            _progress("COMPLETED", "completed", 100)
            summary = {
                "task_id": task_id,
                "scan_id": scan_id,
                "tenant_id": tenant_id,
                "filename": filename,
                "mode": mode,
                "status": "COMPLETED",
                "total": state["total"],
                "processed": state["processed"],
                "dev_only_skipped": state["dev_only_skipped"],
                "failed_count": state["failed_count"],
                "auto_ticketed_count": state["auto_ticketed_count"],
                "pending_approval_count": state["pending_approval_count"],
                "errors": state["errors"],
                "results": results,
            }
            logger.info(
                "[UPLOAD] done task_id=%s total=%d processed=%d dev_only_skipped=%d failed=%d",
                task_id, state["total"], state["processed"],
                state["dev_only_skipped"], state["failed_count"],
            )
            try:
                Path(file_path).unlink(missing_ok=True)
            except OSError:
                logger.warning("[UPLOAD] 临时文件清理失败 path=%s", file_path)
            return summary
        except (WorkerTerminate, WorkerShutdown, KeyboardInterrupt, SystemExit):
            # Worker 关停（Ctrl+C / 重启）不是业务失败：不写 FAILED、不删临时文件、
            # 不 ack（task_acks_late），broker 会把任务重投递给新 Worker 从头重跑。
            logger.warning(
                "[UPLOAD] worker shutting down, task interrupted task_id=%s stage=%s "
                "processed=%d —— 临时文件已保留，重启 Worker 后将自动重跑",
                task_id, state["stage"], state["processed"],
            )
            _progress(
                "QUEUED", "queued", 0,
                stage_label="Worker 中断，任务已重新排队，等待 Worker 调度",
            )
            raise
        except Exception as exc:  # noqa: BLE001 —— 任务级失败：FAILED + 错误原因
            message = f"{type(exc).__name__}: {exc}"[:500]
            logger.exception("[UPLOAD] task failed task_id=%s", task_id)
            state["errors"].append({"stage": "task", "error": message})
            # 保留失败前进度百分比，避免前端进度条回跳 0
            _progress("FAILED", "failed", state["percent"], stage_label="批量研判失败")
            # 业务终态（成功/失败）才清理临时上传文件
            try:
                Path(file_path).unlink(missing_ok=True)
            except OSError:
                logger.warning("[UPLOAD] 临时文件清理失败 path=%s", file_path)
            raise
        finally:
            # 单行语义同步：业务计数器 -> 观察者（Trace 顶层汇总事实源）
            obs.set_counters(
                total=state["total"], ignored_dev=state["dev_only_skipped"],
                auto_ticketed=state["auto_ticketed_count"],
                pending_approval=state["pending_approval_count"],
                failed=state["failed_count"],
            )
