"""SBOM 漏洞列表路由：GET /api/vulns（可选 dep_scope 过滤）。

字段与 backend/db/init.sql 的 sbom_vulns DDL 严格一致；
依赖传染路径 dependency_chain 的构造规则：
  1. raw_json 中若存在 dependency_chain / DependencyChain 数组则直接采用；
  2. 否则若 pkg_path 含 node_modules 链路，按路径段还原包节点；
  3. 否则构造展示节点 ["root", pkg_name]；runtime_transitive 且无完整
     链条时在中间插入 "…" 节点，明示存在未知传递层级（不冒充完整链路）。
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import reject_forged_scope_params, resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.db.session import SessionLocal, get_db
from app.services.data_import import ingest_sbom_scan, sync_pkg_registry
from app.services.sbom_parser import parse_trivy_report

logger = logging.getLogger(__name__)

# Day 12：漏洞查询一律拒绝客户端伪造 tenant_id / classification（403）
router = APIRouter(
    prefix="/api/vulns",
    tags=["vulns"],
    dependencies=[Depends(reject_forged_scope_params)],
)

_DEP_SCOPES = ("runtime_direct", "runtime_transitive", "dev_only")

# 列名与 init.sql 严格一致，全部参数绑定。
# Day 12：列表与统计 SQL 均强制租户/密级硬过滤（统计口径 = 当前用户可见范围，
# 绝不让 scope_counts 泄露越权数据的存在性）。
_SCOPE_FILTER = """
      AND classification = ANY(:allowed_classifications)
      AND (CAST(:allowed_tenants AS varchar[]) IS NULL
           OR tenant_id = ANY(:allowed_tenants))
"""

# 闭环升级：LEFT JOIN 最新一条 hitl_approvals / vuln_tickets（按 vuln_id 回链，
# 历史数据经 proposal_json.vuln_meta.id / scan_id 兜底关联），为每条漏洞附加
# workflow_status 与审批/工单计算字段。DISTINCT ON 保证每漏洞只取最新一条。
_LATEST_APPROVAL_JOIN = """
    LEFT JOIN LATERAL (
        SELECT a.id, a.status
        FROM hitl_approvals a
        WHERE a.vuln_id = v.id
           OR (a.vuln_id IS NULL
               AND a.proposal_json -> 'vuln_meta' ->> 'id' ~ '^[0-9]+$'
               AND (a.proposal_json -> 'vuln_meta' ->> 'id')::int = v.id)
           OR (a.vuln_id IS NULL
               AND a.proposal_json -> 'vuln_meta' ->> 'id' IS NULL
               AND a.proposal_json -> 'vuln_meta' ->> 'scan_id' = v.scan_id
               AND a.cve_id = v.cve_id AND a.package_name = v.pkg_name)
        ORDER BY a.created_at DESC, a.id
        LIMIT 1
    ) la ON TRUE
"""

_LATEST_TICKET_JOIN = """
    LEFT JOIN LATERAL (
        SELECT t.id, t.final_action, t.final_fixed_version, t.approval_source,
               COALESCE(t.final_rationale, t.vex_justification, t.review_comment) AS note
        FROM vuln_tickets t
        WHERE t.vuln_id = v.id
           OR (t.vuln_id IS NULL AND t.approval_id IS NOT NULL
               AND EXISTS (
                   SELECT 1 FROM hitl_approvals a2
                   WHERE a2.id = t.approval_id
                     AND a2.proposal_json -> 'vuln_meta' ->> 'id' ~ '^[0-9]+$'
                     AND (a2.proposal_json -> 'vuln_meta' ->> 'id')::int = v.id
               ))
           OR (t.vuln_id IS NULL AND t.approval_id IS NULL
               AND t.tenant_id = v.tenant_id
               AND t.cve_id = v.cve_id AND t.package_name = v.pkg_name)
        ORDER BY t.created_at DESC, t.id DESC
        LIMIT 1
    ) lt ON TRUE
"""

LIST_VULNS_SQL = text(
    """
    SELECT v.id, v.scan_id, v.cve_id, v.pkg_name, v.installed_version,
           v.fixed_version, v.severity, v.pkg_path, v.dep_scope, v.raw_json,
           la.id AS approval_id, la.status AS approval_status,
           lt.id AS ticket_id, lt.final_action AS ticket_action,
           lt.approval_source, lt.final_fixed_version AS final_target_version,
           lt.note AS final_note,
           CASE
               WHEN lt.id IS NOT NULL THEN 'ticketed'
               WHEN la.status = 'pending' THEN 'pending_approval'
               WHEN v.dep_scope = 'dev_only' THEN 'ignored_dev'
               ELSE 'untriaged'
           END AS workflow_status
    FROM sbom_vulns v
    """
    + _LATEST_APPROVAL_JOIN
    + _LATEST_TICKET_JOIN
    + """
    WHERE (CAST(:dep_scope AS text) IS NULL OR v.dep_scope = :dep_scope)
    """
    + _SCOPE_FILTER.replace("classification =", "v.classification =")
        .replace("tenant_id =", "v.tenant_id =")
    + """
    ORDER BY v.id
    """
)

# workflow_filter：todo = untriaged + pending_approval；done = ticketed + ignored_dev
_WORKFLOW_FILTERS = {
    "todo": ("untriaged", "pending_approval"),
    "done": ("ticketed", "ignored_dev"),
}

COUNT_BY_SCOPE_SQL = text(
    """
    SELECT dep_scope, COUNT(*) AS cnt
    FROM sbom_vulns
    WHERE TRUE
    """
    + _SCOPE_FILTER
    + """
    GROUP BY dep_scope
    """
)


def _chain_from_pkg_path(pkg_path: str) -> list[str] | None:
    """从 node_modules 风格路径还原包节点链（含 @scope 两段名）。"""
    if "node_modules" not in pkg_path:
        return None
    parts = [p for p in pkg_path.replace("\\", "/").split("/") if p]
    nodes: list[str] = []
    i = 0
    while i < len(parts):
        if parts[i] == "node_modules" and i + 1 < len(parts):
            name = parts[i + 1]
            if name.startswith("@") and i + 2 < len(parts):
                name = f"{name}/{parts[i + 2]}"
                i += 1
            nodes.append(name)
            i += 2
        else:
            i += 1
    return nodes or None


def build_dependency_chain(
    pkg_name: str, pkg_path: str | None, dep_scope: str | None, raw_json: Any
) -> list[str]:
    """构造依赖传染路径展示数组：root 起点，pkg_name 终点。"""
    if isinstance(raw_json, dict):
        for key in ("dependency_chain", "DependencyChain"):
            chain = raw_json.get(key)
            if isinstance(chain, list) and chain and all(
                isinstance(node, str) and node for node in chain
            ):
                return list(chain)
    if isinstance(pkg_path, str) and pkg_path:
        nodes = _chain_from_pkg_path(pkg_path)
        if nodes:
            chain = ["root", *nodes]
            if chain[-1] != pkg_name:
                chain.append(pkg_name)
            return chain
    if dep_scope == "runtime_transitive":
        return ["root", "…", pkg_name]
    return ["root", pkg_name]


@router.get("")
def list_vulns(
    request: Request,
    dep_scope: str | None = Query(default=None, description="依赖范围过滤"),
    workflow_filter: str = Query(
        default="all", description="all/todo/done（todo=待研判+待审批，done=已建单+dev去噪）"
    ),
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """漏洞列表 + dep_scope 去噪统计（Day 12：均限当前用户可见范围）。

    dep_scope Tab 统计不受 dep_scope 筛选影响，但严格受租户/密级硬过滤约束，
    绝不统计/暴露越权数据。

    闭环升级：每条漏洞附加 workflow_status（ticketed > pending_approval >
    ignored_dev > untriaged）与 approval_id / ticket_id / ticket_action /
    approval_source / final_target_version / final_note；workflow_filter
    支持 all/todo/done 三档筛选。
    """
    log_auth_context(current_user, path=request.url.path)
    if dep_scope is not None and dep_scope not in _DEP_SCOPES:
        raise HTTPException(
            status_code=422,
            detail=f"dep_scope 仅支持 {'/'.join(_DEP_SCOPES)}",
        )
    if workflow_filter not in ("all", "todo", "done"):
        raise HTTPException(
            status_code=422, detail="workflow_filter 仅支持 all/todo/done"
        )
    access = resolve_access_scope(current_user).sql_params()
    rows = db.execute(
        LIST_VULNS_SQL, {"dep_scope": dep_scope, **access}
    ).mappings().all()
    if workflow_filter != "all":
        allowed = _WORKFLOW_FILTERS[workflow_filter]
        rows = [row for row in rows if row["workflow_status"] in allowed]
    scope_counts = {scope: 0 for scope in _DEP_SCOPES}
    for row in db.execute(COUNT_BY_SCOPE_SQL, access).mappings().all():
        scope = row["dep_scope"]
        if scope in scope_counts:
            scope_counts[scope] = int(row["cnt"])

    items = [
        {
            "id": row["id"],
            "scan_id": row["scan_id"],
            "cve_id": row["cve_id"],
            "pkg_name": row["pkg_name"],
            "installed_version": row["installed_version"],
            "fixed_version": row["fixed_version"],
            "severity": row["severity"],
            "pkg_path": row["pkg_path"],
            "dep_scope": row["dep_scope"],
            "dependency_chain": build_dependency_chain(
                row["pkg_name"], row["pkg_path"], row["dep_scope"], row["raw_json"]
            ),
            # 闭环升级：工作流计算字段（无则 null）
            "workflow_status": row["workflow_status"],
            "approval_id": row["approval_id"],
            "ticket_id": row["ticket_id"],
            "ticket_action": row["ticket_action"],
            "approval_source": row["approval_source"],
            "final_target_version": row["final_target_version"],
            "final_note": row["final_note"],
        }
        for row in rows
    ]
    return {"items": items, "total": len(items), "scope_counts": scope_counts}


# --- 数据导入中心：POST /api/vulns/ingest（Trivy JSON 仅入库去噪，不耗 LLM） ---

_MAX_SBOM_UPLOAD_BYTES = 50 * 1024 * 1024  # 50MB 硬上限
_UPLOAD_CHUNK_BYTES = 1024 * 1024


def _sanitize_scan_token(raw: str) -> str:
    """scan_id 清洗：仅保留字母/数字/._-，其余替换为 '-'（防路径注入）。"""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip("-.")


def _parse_and_ingest(
    tmp_path: str,
    scan_id: str,
    *,
    tenant_id: str,
    classification: str,
    sync_registry: bool,
) -> dict[str, Any]:
    """重 IO 同步执行体（run_in_threadpool）：解析 -> 幂等入库 -> 可选 registry 同步。"""
    parsed = parse_trivy_report(tmp_path)
    ingest_sbom_scan(
        scan_id, parsed, tenant_id=tenant_id, classification=classification
    )
    registry_synced = 0
    if sync_registry:
        with SessionLocal() as session, session.begin():
            registry_synced = sync_pkg_registry(session)
    stats = parsed.stats
    return {
        "scan_id": scan_id,
        "tenant_id": tenant_id,
        "classification": classification,
        "raw_count": stats.raw_count,
        "deduped_count": stats.deduped_count,
        "dep_scope_counts": dict(stats.dep_scope_counts),
        "registry_synced_count": registry_synced,
    }


@router.post("/ingest")
async def ingest_sbom_report(
    request: Request,
    file: UploadFile = File(..., description="Trivy SBOM JSON 报告（.json，<=50MB）"),
    scan_id: str | None = Form(default=None, description="可选扫描批次标识"),
    sync_registry: bool = Form(default=True, description="入库后同步 pkg_registry_index"),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """上传 Trivy JSON：确定性三分类去噪入库 + 可选离线版本库增量同步。

    tenant_id / classification 由服务端按验签 JWT 裁决（router 级
    reject_forged_scope_params 已拒绝 query/JSON body 伪造，multipart 字段
    也不在本接口签名中，绝不读取）：sec_auditor -> shared/public；
    普通研发 -> current_user.tenant_id / internal_dev。
    """
    log_auth_context(current_user, path=request.url.path)
    scope = resolve_access_scope(current_user)
    if scope.is_global_auditor:
        tenant_id, classification = "shared", "public"
    else:
        tenant_id, classification = current_user.tenant_id, "internal_dev"

    doc_name = Path(file.filename or "").name
    if not doc_name or Path(doc_name).suffix.lower() != ".json":
        raise HTTPException(status_code=422, detail="仅支持 .json 扩展名的 Trivy 报告")

    # scan_id：显式传入则清洗校验；缺省按文件名 stem + UTC 时间戳生成
    if scan_id is not None and scan_id.strip():
        resolved_scan_id = _sanitize_scan_token(scan_id.strip())
        if not resolved_scan_id:
            raise HTTPException(
                status_code=422,
                detail="scan_id 清洗后为空：仅允许字母/数字/._- 字符",
            )
    else:
        stem = _sanitize_scan_token(Path(doc_name).stem) or "sbom-report"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        resolved_scan_id = f"{stem}-{stamp}"
    resolved_scan_id = resolved_scan_id[:128]

    # 流式落盘临时文件（tempfile，不落仓库）：非空 + 50MB 硬上限
    with tempfile.TemporaryDirectory(prefix="sbom-ingest-") as tmp_dir:
        tmp_path = Path(tmp_dir) / "report.json"
        written = 0
        with tmp_path.open("wb") as out:
            while True:
                chunk = await file.read(_UPLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                written += len(chunk)
                if written > _MAX_SBOM_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413, detail="文件超过 50MB 上限，已拒绝"
                    )
                out.write(chunk)
        if written == 0:
            raise HTTPException(status_code=422, detail="上传文件为空")
        try:
            return await run_in_threadpool(
                _parse_and_ingest,
                str(tmp_path),
                resolved_scan_id,
                tenant_id=tenant_id,
                classification=classification,
                sync_registry=sync_registry,
            )
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=422, detail=f"非法 JSON：{exc.msg}（line {exc.lineno}）"
            ) from exc
        except UnicodeDecodeError:
            raise HTTPException(
                status_code=422, detail="报告文件必须为 UTF-8 编码"
            ) from None
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
