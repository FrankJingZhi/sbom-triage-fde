"""Celery Git 仓库 Trivy 扫描任务。

任务只接收小型调度参数，漏洞报告通过共享文件交付。tenant_id/role 来自
投递接口的 JWT 身份快照，Worker 内仍通过 resolve_access_scope 重建权限；
进度归属始终保留调用方租户，入库归属则按 shared/public 或本租户/internal_dev
裁决。
"""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any

from app.access import AccessScope, resolve_access_scope
from app.auth import CurrentUser
from app.celery_app import celery_app
from app.db.session import SessionLocal
from app.services.data_import import ingest_sbom_scan, sync_pkg_registry
from app.services.repo_scanner import (
    ScannerExecutionError,
    check_scanner_binaries,
    clone_repo,
    delete_scan_credential,
    derive_default_scan_id,
    inspect_trivy_report_counts,
    pop_scan_credential,
    resolve_scan_report_path,
    run_trivy_fs,
    sanitize_scan_token,
    validate_git_ref,
    validate_repo_url,
    write_scan_progress,
)
from app.services.sbom_parser import parse_trivy_report

logger = logging.getLogger(__name__)

_EMPTY_DEP_SCOPES = {
    "runtime_direct": 0,
    "runtime_transitive": 0,
    "dev_only": 0,
}


def _rebuild_scope(tenant_id: str, role: str) -> AccessScope:
    user = CurrentUser(
        username=f"celery:{role}",
        tenant_id=tenant_id,
        role=role,
        allowed_classifications=[],
    )
    return resolve_access_scope(user)


@celery_app.task(bind=True, name="app.tasks.repo_scan.scan_repo_trivy_task")
def scan_repo_trivy_task(
    self,
    repo_url: str,
    ref: str | None,
    scan_id: str,
    auto_ingest: bool,
    sync_registry: bool,
    tenant_id: str,
    role: str,
    has_auth: bool = False,
) -> dict[str, Any]:
    """克隆 -> Trivy fs -> 可选幂等入库 -> 发布报告与统计摘要。"""
    task_id = str(self.request.id)
    resolved_ref = ref
    resolved_scan_id = scan_id
    git_username: str | None = None
    git_token: str | None = None

    def _write(
        status: str,
        stage: str,
        percent: int,
        **extra: Any,
    ) -> dict[str, Any]:
        return write_scan_progress(
            task_id,
            tenant_id=tenant_id,
            repo_url=repo_url,
            ref=resolved_ref,
            scan_id=resolved_scan_id,
            auto_ingest=auto_ingest,
            sync_registry=sync_registry,
            status=status,
            stage=stage,
            percent=percent,
            **extra,
        )

    try:
        # Worker 防御性复核：API 校验不是信任边界，消息也可能由运维直接投递。
        repo_url = validate_repo_url(repo_url)
        resolved_ref = validate_git_ref(ref)
        resolved_scan_id = sanitize_scan_token(scan_id)[:128]
        if not resolved_scan_id:
            resolved_scan_id = derive_default_scan_id(repo_url, resolved_ref)
        scope = _rebuild_scope(tenant_id, role)
        ingest_tenant_id, classification = (
            ("shared", "public")
            if scope.is_global_auditor
            else (tenant_id, "internal_dev")
        )
        git_bin, trivy_bin = check_scanner_binaries()
        if has_auth:
            credential = pop_scan_credential(task_id)
            if credential is None:
                raise ScannerExecutionError(
                    "私有仓库临时认证凭据已过期或缺失，请重新提交扫描"
                )
            git_username, git_token = credential

        _write("RUNNING", "cloning", 20)
        report_path = resolve_scan_report_path(task_id)
        # with 在扫描成功或任何异常后都立即退出，克隆源码绝不留存。
        with tempfile.TemporaryDirectory(prefix="trivy-repo-") as tmp_dir:
            repo_dir = Path(tmp_dir) / "repo"
            clone_repo(
                repo_url,
                repo_dir,
                ref=resolved_ref,
                git_bin=git_bin,
                git_username=git_username,
                git_token=git_token,
            )
            _write("RUNNING", "scanning", 55)
            run_trivy_fs(repo_dir, report_path, trivy_bin=trivy_bin)

        counts = inspect_trivy_report_counts(report_path)
        _write("RUNNING", "ingesting", 85)
        vuln_summary: dict[str, Any] = {
            **counts,
            "deduped_count": 0,
            "dep_scope_counts": dict(_EMPTY_DEP_SCOPES),
            "ingested": False,
            "ingest_note": "",
            "registry_synced_count": 0,
            "tenant_id": ingest_tenant_id,
            "classification": classification,
        }

        if counts["raw_count"] == 0:
            vuln_summary["ingest_note"] = (
                "报告未检出漏洞（0 条），已跳过入库，但可下载完整 Trivy JSON 报告"
            )
        else:
            parsed = parse_trivy_report(report_path)
            stats = parsed.stats
            vuln_summary["deduped_count"] = stats.deduped_count
            vuln_summary["dep_scope_counts"] = dict(stats.dep_scope_counts)
            if auto_ingest:
                ingest_sbom_scan(
                    resolved_scan_id,
                    parsed,
                    tenant_id=ingest_tenant_id,
                    classification=classification,
                )
                vuln_summary["ingested"] = True
                vuln_summary["ingest_note"] = (
                    f"已按 scan_id={resolved_scan_id} 幂等入库 "
                    f"{stats.deduped_count} 条漏洞"
                )
                if sync_registry:
                    with SessionLocal() as session, session.begin():
                        vuln_summary["registry_synced_count"] = sync_pkg_registry(session)
            else:
                vuln_summary["ingest_note"] = (
                    "未开启自动入库，可下载 Trivy JSON 报告后手动上传"
                )

        report_filename = f"{sanitize_scan_token(resolved_scan_id) or task_id}.json"
        report_size = report_path.stat().st_size
        _write(
            "COMPLETED",
            "completed",
            100,
            report_ready=True,
            report_filename=report_filename,
            report_size_bytes=report_size,
            vuln_summary=vuln_summary,
        )
        logger.info(
            "[REPO-SCAN] completed task_id=%s scan_id=%s raw=%d deduped=%d ingested=%s",
            task_id,
            resolved_scan_id,
            counts["raw_count"],
            vuln_summary["deduped_count"],
            vuln_summary["ingested"],
        )
        return {
            "task_id": task_id,
            "scan_id": resolved_scan_id,
            "status": "COMPLETED",
            "report_ready": True,
            "report_filename": report_filename,
            "report_size_bytes": report_size,
            "vuln_summary": vuln_summary,
        }
    except Exception as exc:
        # Scanner* 与其他异常都转为可读 FAILED 结果，避免遗留未处理临时目录。
        error = (str(exc).strip() or type(exc).__name__)[:1200]
        logger.exception("[REPO-SCAN] failed task_id=%s error=%s", task_id, error)
        _write("FAILED", "failed", 100, report_ready=False, error=error)
        return {
            "task_id": task_id,
            "scan_id": resolved_scan_id,
            "status": "FAILED",
            "report_ready": False,
            "error": error,
        }
    finally:
        try:
            delete_scan_credential(task_id)
        except Exception:
            logger.warning("[REPO-SCAN] 临时凭据清理失败 task_id=%s", task_id)
