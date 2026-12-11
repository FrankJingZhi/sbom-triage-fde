"""SBOM 漏洞列表路由：GET /api/vulns（可选 dep_scope 过滤）。

字段与 backend/db/init.sql 的 sbom_vulns DDL 严格一致；
依赖传染路径 dependency_chain 的构造规则：
  1. raw_json 中若存在 dependency_chain / DependencyChain 数组则直接采用；
  2. 否则若 pkg_path 含 node_modules 链路，按路径段还原包节点；
  3. 否则构造展示节点 ["root", pkg_name]；runtime_transitive 且无完整
     链条时在中间插入 "…" 节点，明示存在未知传递层级（不冒充完整链路）。
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import reject_forged_scope_params, resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.db.session import get_db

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

LIST_VULNS_SQL = text(
    """
    SELECT id, scan_id, cve_id, pkg_name, installed_version, fixed_version,
           severity, pkg_path, dep_scope, raw_json
    FROM sbom_vulns
    WHERE (CAST(:dep_scope AS text) IS NULL OR dep_scope = :dep_scope)
    """
    + _SCOPE_FILTER
    + """
    ORDER BY id
    """
)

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
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """漏洞列表 + dep_scope 去噪统计（Day 12：均限当前用户可见范围）。

    dep_scope Tab 统计不受 dep_scope 筛选影响，但严格受租户/密级硬过滤约束，
    绝不统计/暴露越权数据。
    """
    log_auth_context(current_user, path=request.url.path)
    if dep_scope is not None and dep_scope not in _DEP_SCOPES:
        raise HTTPException(
            status_code=422,
            detail=f"dep_scope 仅支持 {'/'.join(_DEP_SCOPES)}",
        )
    access = resolve_access_scope(current_user).sql_params()
    rows = db.execute(
        LIST_VULNS_SQL, {"dep_scope": dep_scope, **access}
    ).mappings().all()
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
        }
        for row in rows
    ]
    return {"items": items, "total": len(items), "scope_counts": scope_counts}
