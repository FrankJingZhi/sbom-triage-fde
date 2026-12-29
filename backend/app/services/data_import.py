"""数据导入中心 service 层（复用优先，严禁复制脚本大段代码）。

三大能力：
  1. ingest_sbom_scan：Trivy 解析结果单事务幂等写入 sbom_vulns，
     DELETE 严格限定 (scan_id, tenant_id)，绝不误删其他租户同名 scan_id；
  2. sync_pkg_registry：复用 backend/scripts/seed_pkg_registry.py 的
     collect_rows_from_sbom / _PUBLIC_VERSIONS / INSERT_VERSION_SQL / ENSURE DDL，
     ON CONFLICT DO NOTHING 幂等，返回本次新增行数；
  3. bootstrap_demo：四分项独立 try/except 的演示基线一键导入
     （sbom_baseline / day18_tickets 纯本地；compliance_policies /
     internal_0day 依赖 Embedding，失败仅令本分项 error）。

数据目录统一 resolve_data_dir()：运行时读 COMPLIANCE_DATA_DIR
（默认 <repo_root>/data，与 documents.py / docker-compose ./data:/app/data:ro 口径一致）。
"""

from __future__ import annotations

import importlib.util
import json
import logging
import os
import time
from pathlib import Path
from types import ModuleType
from typing import Any, Callable

from sqlalchemy import text

from app.db.session import SessionLocal
from app.services import compliance_ingest
from app.services.parser import (
    ChildChunk,
    ParentBlock,
    ParsedDocument,
    parse_compliance_pdf,
)
from app.services.sbom_parser import SbomParseResult, parse_trivy_report

logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[3]
_BACKEND_DIR = _REPO_ROOT / "backend"

# 一键导入四分项（默认前三勾选，internal_0day 可选默认不勾）
MODULE_DEFAULTS: dict[str, bool] = {
    "sbom_baseline": True,
    "day18_tickets": True,
    "compliance_policies": True,
    "internal_0day": False,
}

BASELINE_SCAN_ID = "juice-shop-baseline-v1"


def resolve_data_dir() -> Path:
    """运行时读 COMPLIANCE_DATA_DIR（默认 <repo_root>/data），兼容 Docker 挂载。"""
    return Path(os.getenv("COMPLIANCE_DATA_DIR", str(_REPO_ROOT / "data"))).resolve()


# --- 脚本复用：按文件路径加载 backend/scripts 下的种子脚本 -------------------
# 脚本自带 sys.path 引导与 .env 加载（main 有 guard，import 无副作用），
# importlib 按绝对路径加载保证 uv / pytest / Docker 任意 cwd 下可用。
_SCRIPT_MODULES: dict[str, ModuleType] = {}


def _script_module(name: str) -> ModuleType:
    if name not in _SCRIPT_MODULES:
        path = _BACKEND_DIR / "scripts" / f"{name}.py"
        spec = importlib.util.spec_from_file_location(f"_data_import_{name}", path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"无法加载种子脚本：{path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _SCRIPT_MODULES[name] = module
    return _SCRIPT_MODULES[name]


# --- SQL：字段名与 backend/db/init.sql 的 sbom_vulns DDL 严格一致 -----------
# 幂等清理：严格限定 (scan_id, tenant_id)，严禁误删其他租户同名 scan_id
DELETE_SCAN_SQL = text(
    "DELETE FROM sbom_vulns WHERE scan_id = :scan_id AND tenant_id = :tenant_id"
)

INSERT_VULN_SQL = text(
    """
    INSERT INTO sbom_vulns
        (scan_id, cve_id, pkg_name, installed_version, fixed_version,
         severity, pkg_path, dep_scope, raw_json, tenant_id, classification)
    VALUES
        (:scan_id, :cve_id, :pkg_name, :installed_version, :fixed_version,
         :severity, :pkg_path, :dep_scope, CAST(:raw_json AS jsonb),
         :tenant_id, :classification)
    """
)

COUNT_SCAN_SQL = text(
    "SELECT COUNT(*) FROM sbom_vulns WHERE scan_id = :scan_id AND tenant_id = :tenant_id"
)

COUNT_REGISTRY_SQL = text("SELECT COUNT(*) FROM pkg_registry_index")

POLICY_EXISTS_SQL = text(
    "SELECT id FROM compliance_parents "
    "WHERE doc_name = :doc_name AND tenant_id = 'shared' LIMIT 1"
)


def ingest_sbom_scan(
    scan_id: str,
    parsed: SbomParseResult,
    *,
    tenant_id: str,
    classification: str,
) -> int:
    """单事务幂等入库：先清理该 (scan_id, tenant_id) 旧记录，再批量插入。

    Returns:
        事务内复核的该 (scan_id, tenant_id) 行数（应等于去重后记录数）。
    """
    if not parsed.records:
        raise RuntimeError(f"scan_id={scan_id}: 解析记录为空，拒绝入库")
    params = [
        {
            "scan_id": scan_id,
            "cve_id": r.cve_id,
            "pkg_name": r.pkg_name,
            "installed_version": r.installed_version,
            "fixed_version": r.fixed_version,
            "severity": r.severity,
            "pkg_path": r.pkg_path,
            "dep_scope": r.dep_scope,
            "raw_json": json.dumps(r.raw_json, ensure_ascii=False),
            "tenant_id": tenant_id,
            "classification": classification,
        }
        for r in parsed.records
    ]
    with SessionLocal() as session, session.begin():
        deleted = session.execute(
            DELETE_SCAN_SQL, {"scan_id": scan_id, "tenant_id": tenant_id}
        ).rowcount
        session.execute(INSERT_VULN_SQL, params)
        row_count = session.execute(
            COUNT_SCAN_SQL, {"scan_id": scan_id, "tenant_id": tenant_id}
        ).scalar_one()
        if row_count != len(parsed.records):
            raise RuntimeError(
                f"scan_id={scan_id} tenant_id={tenant_id}: 事务内行数复核失败，"
                f"期望 {len(parsed.records)}，实际 {row_count}，回滚"
            )
    logger.info(
        "[DATA-IMPORT] scan_id=%s tenant_id=%s classification=%s 清理=%d 插入=%d",
        scan_id, tenant_id, classification, deleted, row_count,
    )
    return int(row_count)


def sync_pkg_registry(session) -> int:
    """在调用方会话/事务内幂等同步 pkg_registry_index，返回本次新增行数。

    复用 seed_pkg_registry.py 的 ENSURE DDL / collect_rows_from_sbom /
    _PUBLIC_VERSIONS / INSERT_VERSION_SQL（ON CONFLICT DO NOTHING）。
    """
    seed = _script_module("seed_pkg_registry")
    session.execute(seed.ENSURE_TABLE_SQL)
    session.execute(seed.ENSURE_INDEX_SQL)
    before = int(session.execute(COUNT_REGISTRY_SQL).scalar_one())
    rows = seed.collect_rows_from_sbom(session)
    for ecosystem, pkg_name, version, is_fixed in seed._PUBLIC_VERSIONS:
        rows.append(
            {
                "ecosystem": ecosystem,
                "pkg_name": pkg_name,
                "version": version,
                "is_fixed_candidate": is_fixed,
            }
        )
    if rows:
        session.execute(seed.INSERT_VERSION_SQL, rows)
    after = int(session.execute(COUNT_REGISTRY_SQL).scalar_one())
    return after - before


# --- bootstrap_demo：四分项独立执行 -----------------------------------------


def _bootstrap_sbom_baseline() -> tuple[dict[str, int], str]:
    data_dir = resolve_data_dir()
    report_path = data_dir / "sbom" / "trivy_public_report.json"
    parsed = parse_trivy_report(report_path)
    rows = ingest_sbom_scan(
        BASELINE_SCAN_ID, parsed, tenant_id="shared", classification="public"
    )
    with SessionLocal() as session, session.begin():
        registry_new = sync_pkg_registry(session)
    stats = parsed.stats
    counts = {
        "raw_count": stats.raw_count,
        "deduped_count": stats.deduped_count,
        "sbom_rows": rows,
        "registry_synced_count": registry_new,
    }
    scope_desc = " / ".join(f"{k}={v}" for k, v in stats.dep_scope_counts.items())
    detail = (
        f"{report_path.name} 入库 scan_id={BASELINE_SCAN_ID}（shared/public），"
        f"去噪后 {rows} 条（{scope_desc}），pkg_registry_index 新增 {registry_new} 行"
    )
    return counts, detail


def _bootstrap_day18_tickets() -> tuple[dict[str, int], str]:
    seed = _script_module("seed_day18_tickets")
    created_vulns = created_tickets = 0
    with SessionLocal() as db, db.begin():
        for spec in seed.SPECS:
            vuln_id, v_new = seed.ensure_vuln(db, spec)
            created_vulns += int(v_new)
            if spec["fixed"]:
                db.execute(
                    seed.INSERT_REGISTRY_SQL,
                    {"pkg_name": spec["pkg"], "version": spec["fixed"]},
                )
            _, t_new = seed.ensure_ticket(db, spec, vuln_id)
            created_tickets += int(t_new)
    counts = {
        "specs_total": len(seed.SPECS),
        "vulns_created": created_vulns,
        "tickets_created": created_tickets,
    }
    detail = (
        f"day18-demo 幂等重放 {len(seed.SPECS)} 条规格："
        f"新增漏洞 {created_vulns} 条、工单 {created_tickets} 条（重跑应为 0）"
    )
    return counts, detail


def _bootstrap_compliance_policies() -> tuple[dict[str, int], str]:
    data_dir = resolve_data_dir()
    pdf_files = sorted((data_dir / "compliance").glob("*.pdf"))
    cross_page = data_dir / "license_matrix_cross_page.pdf"
    if cross_page.is_file():
        pdf_files.append(cross_page)
    if not pdf_files:
        raise FileNotFoundError(f"{data_dir} 下未找到任何合规 PDF")

    total_parents = total_children = 0
    for pdf_path in pdf_files:
        parsed = parse_compliance_pdf(str(pdf_path))
        if not parsed.parents or not parsed.children:
            raise RuntimeError(f"{pdf_path.name}: PDF 解析结果为空")
        n_parents, n_children = compliance_ingest.embed_and_ingest(
            parsed, tenant_id="shared", classification="public"
        )
        total_parents += n_parents
        total_children += n_children

    # 漏洞处置规范：复用 seed_vuln_policy.py 的 PARENT_MD/CHUNKS，已存在跳过
    policy = _script_module("seed_vuln_policy")
    with SessionLocal() as session:
        existing = session.execute(
            POLICY_EXISTS_SQL, {"doc_name": policy.DOC_NAME}
        ).first()
    policy_created = 0
    if existing is None:
        bbox = [0.0, 0.0, 1.0, 1.0]
        parsed_policy = ParsedDocument(
            doc_name=policy.DOC_NAME,
            total_pages=1,
            parents=[
                ParentBlock(
                    content_md=policy.PARENT_MD,
                    page_num=1,
                    bbox=list(bbox),
                    is_table=False,
                    section_title="开源组件漏洞处置规范",
                )
            ],
            children=[
                ChildChunk(chunk, 1, list(bbox), 0) for chunk in policy.CHUNKS
            ],
        )
        n_parents, n_children = compliance_ingest.embed_and_ingest(
            parsed_policy, tenant_id="shared", classification="public"
        )
        total_parents += n_parents
        total_children += n_children
        policy_created = 1

    counts = {
        "pdf_docs": len(pdf_files),
        "parents": total_parents,
        "children": total_children,
        "policy_created": policy_created,
    }
    detail = (
        f"入库 {len(pdf_files)} 份合规 PDF（shared/public），父块 {total_parents} / "
        f"子块 {total_children}；{policy.DOC_NAME} "
        + ("已创建" if policy_created else "已存在跳过")
    )
    return counts, detail


def _bootstrap_internal_0day() -> tuple[dict[str, int], str]:
    doc_path = resolve_data_dir() / "mock_internal_0day.md"
    content = doc_path.read_text(encoding="utf-8")
    parsed = compliance_ingest.parse_text_document(doc_path.name, content)
    n_parents, n_children = compliance_ingest.embed_and_ingest(
        parsed, tenant_id="sec_audit", classification="internal_0day"
    )
    counts = {"parents": n_parents, "children": n_children}
    detail = (
        f"{doc_path.name} 入库（tenant_id=sec_audit / internal_0day），"
        f"父块 {n_parents} / 子块 {n_children}"
    )
    return counts, detail


_MODULE_RUNNERS: dict[str, Callable[[], tuple[dict[str, int], str]]] = {
    "sbom_baseline": _bootstrap_sbom_baseline,
    "day18_tickets": _bootstrap_day18_tickets,
    "compliance_policies": _bootstrap_compliance_policies,
    "internal_0day": _bootstrap_internal_0day,
}


def bootstrap_demo(modules: dict[str, bool]) -> dict[str, Any]:
    """四分项独立 try/except：单项失败不影响其他项（断网容错拆分）。

    Returns:
        {"modules": {name: {status, detail, counts, elapsed_ms}}, "total_elapsed_ms"}
    """
    results: dict[str, Any] = {}
    total_begin = time.perf_counter()
    for name, runner in _MODULE_RUNNERS.items():
        enabled = bool(modules.get(name, MODULE_DEFAULTS[name]))
        if not enabled:
            results[name] = {
                "status": "skipped",
                "detail": "未勾选，跳过",
                "counts": {},
                "elapsed_ms": 0,
            }
            continue
        begin = time.perf_counter()
        try:
            counts, detail = runner()
            results[name] = {
                "status": "ok",
                "detail": detail,
                "counts": counts,
                "elapsed_ms": int((time.perf_counter() - begin) * 1000),
            }
        except Exception as exc:
            logger.exception("[DATA-IMPORT] bootstrap 分项 %s 失败", name)
            results[name] = {
                "status": "error",
                "detail": f"{type(exc).__name__}: {exc}",
                "counts": {},
                "elapsed_ms": int((time.perf_counter() - begin) * 1000),
            }
    return {
        "modules": results,
        "total_elapsed_ms": int((time.perf_counter() - total_begin) * 1000),
    }
