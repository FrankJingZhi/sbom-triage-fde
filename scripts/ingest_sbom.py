#!/usr/bin/env python3
"""Trivy SBOM 漏洞幂等入库脚本（单事务：同 scan_id 先清理后批量插入）。

解析 data/sbom/ 下的 Trivy JSON（依赖范围三分类去噪 + 同扫描去重），
写入 sbom_vulns 表。同一 scan_id 重复执行 N 次，数据库行数完全不变。

运行方式（仓库根目录）：
    uv --project backend run python scripts/ingest_sbom.py
    uv --project backend run python scripts/ingest_sbom.py --file data/sbom/trivy_public_report.json --scan-id juice-shop-baseline-v1
或直接使用 backend 虚拟环境：
    backend/.venv/Scripts/python.exe scripts/ingest_sbom.py   (Windows)

VS Code 断点调试：参照 .vscode/launch.json 中 ingest_compliance 的配置，
program 换成本脚本即可（路径引导与 .env 加载已在脚本内完成）。

环境变量：
    DATABASE_URL  可选，覆盖默认数据库连接串（见 app/core/config.py）
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# --- 路径引导：保证从仓库根目录以 uv --project backend 方式运行时可导入 app 包 ---
REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# 显式 UTF-8：标准输出/错误统一 UTF-8，避免 Windows 控制台 GBK 编码报错
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass


def _load_env_files() -> None:
    """加载仓库根目录与 backend 下的 .env（若存在），不覆盖已导出的环境变量。"""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    for env_path in (REPO_ROOT / ".env", BACKEND_DIR / ".env"):
        if env_path.is_file():
            load_dotenv(env_path, encoding="utf-8", override=False)


_load_env_files()

from sqlalchemy import text  # noqa: E402

from app.db.session import SessionLocal  # noqa: E402
from app.services.sbom_parser import SbomParseResult, parse_trivy_report  # noqa: E402

# --- SQL：字段名与 backend/db/init.sql 的 sbom_vulns DDL 严格一致 -----------
# sbom_vulns 无业务唯一约束，幂等策略：同一事务内先按 scan_id 清理旧记录再批量插入
DELETE_SCAN_SQL = text("DELETE FROM sbom_vulns WHERE scan_id = :scan_id")

INSERT_VULN_SQL = text(
    """
    INSERT INTO sbom_vulns
        (scan_id, cve_id, pkg_name, installed_version, fixed_version,
         severity, pkg_path, dep_scope, raw_json)
    VALUES
        (:scan_id, :cve_id, :pkg_name, :installed_version, :fixed_version,
         :severity, :pkg_path, :dep_scope, CAST(:raw_json AS jsonb))
    """
)

COUNT_SCAN_SQL = text("SELECT COUNT(*) FROM sbom_vulns WHERE scan_id = :scan_id")


def ingest_scan(scan_id: str, parsed: SbomParseResult) -> int:
    """单事务幂等入库：先清理该 scan_id 旧记录，再批量插入；失败自动回滚。

    Returns:
        事务内复核的该 scan_id 行数（应等于去重后记录数）。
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
        }
        for r in parsed.records
    ]
    # session.begin() 上下文：正常退出提交，异常自动回滚
    with SessionLocal() as session, session.begin():
        deleted = session.execute(DELETE_SCAN_SQL, {"scan_id": scan_id}).rowcount
        # executemany 批量插入，单条 SQL 模板 + 参数列表
        session.execute(INSERT_VULN_SQL, params)
        row_count = session.execute(COUNT_SCAN_SQL, {"scan_id": scan_id}).scalar_one()
        if row_count != len(parsed.records):
            raise RuntimeError(
                f"scan_id={scan_id}: 事务内行数复核失败，"
                f"期望 {len(parsed.records)}，实际 {row_count}，回滚"
            )
    print(f"[TX] scan_id={scan_id} | 清理旧记录={deleted} | 插入={len(params)} | 复核行数={row_count}")
    return row_count


def main() -> None:
    parser = argparse.ArgumentParser(description="Trivy SBOM 漏洞幂等入库")
    parser.add_argument(
        "--file",
        default=str(REPO_ROOT / "data" / "sbom" / "trivy_public_report.json"),
        help="Trivy JSON 报告路径（默认 data/sbom/trivy_public_report.json）",
    )
    parser.add_argument(
        "--scan-id",
        default="juice-shop-baseline-v1",
        help="扫描批次标识（默认 juice-shop-baseline-v1）",
    )
    args = parser.parse_args()

    # 相对路径统一相对仓库根目录解析，兼容任意 cwd 与 VS Code 调试
    file_path = Path(args.file)
    if not file_path.is_absolute():
        file_path = REPO_ROOT / file_path

    parsed = parse_trivy_report(file_path)
    stats = parsed.stats
    ingest_scan(args.scan_id, parsed)

    scope_desc = " / ".join(f"{k}={v}" for k, v in stats.dep_scope_counts.items())
    severity_desc = " / ".join(f"{k}={v}" for k, v in stats.severity_counts.items())
    print(
        f"[OK] {file_path.name} | scan_id={args.scan_id} | "
        f"原始漏洞={stats.raw_count} | 无效跳过={stats.invalid_count} | "
        f"去重丢弃={stats.dropped_duplicates} | 入库={stats.deduped_count} | "
        f"唯一CVE={stats.unique_cve_count} | 回退分类={stats.fallback_count}"
    )
    print(f"     dep_scope: {scope_desc}")
    print(f"     severity : {severity_desc}")


if __name__ == "__main__":
    main()
