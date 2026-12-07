#!/usr/bin/env python3
"""pkg_registry_index 离线包版本索引幂等种子脚本（Day 6）。

数据来源（全部为公开数据，无任何敏感信息）：
  1. sbom_vulns 现有记录：pkg_name + installed_version（标记为非修复候选）
     与非空 fixed_version（逗号分隔多版本逐个拆分，跳过 ">=3.0.0" 等范围
     表达式，标记为修复候选）；ecosystem 优先从 raw_json.PkgIdentifier.PURL
     （pkg:npm/... / pkg:pypi/...）解析，解析失败时按 npm 归类。
  2. 额外补充一批公开常见 npm/PyPI 包的已知版本（lodash、express、
     jsonwebtoken、axios、minimist、pyyaml、requests 等），保证表内
     至少 20 条以上可查版本记录。

幂等策略：ON CONFLICT (ecosystem, pkg_name, version) DO NOTHING，
重复执行 N 次行数不变。脚本自带 CREATE TABLE IF NOT EXISTS DDL（与
backend/db/init.sql 严格一致），旧数据卷无需重建即可运行。

运行方式（仓库根目录）：
    uv --project backend run python backend/scripts/seed_pkg_registry.py
或直接使用 backend 虚拟环境：
    backend/.venv/Scripts/python.exe backend/scripts/seed_pkg_registry.py   (Windows Git Bash)
    backend/.venv/bin/python backend/scripts/seed_pkg_registry.py           (Linux/macOS)

环境变量：
    DATABASE_URL  可选，覆盖默认数据库连接串（见 app/core/config.py）
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

# --- 路径引导：保证从仓库根目录运行时可导入 backend 下的 app 包 -------------
REPO_ROOT = Path(__file__).resolve().parents[2]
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
    from dotenv import load_dotenv

    for env_path in (REPO_ROOT / ".env", BACKEND_DIR / ".env"):
        if env_path.is_file():
            load_dotenv(env_path, encoding="utf-8", override=False)


_load_env_files()

from sqlalchemy import text  # noqa: E402

from app.db.session import SessionLocal  # noqa: E402

# --- DDL：与 backend/db/init.sql 的 pkg_registry_index 严格一致 -------------
ENSURE_TABLE_SQL = text(
    """
    CREATE TABLE IF NOT EXISTS pkg_registry_index (
        id                 SERIAL PRIMARY KEY,
        ecosystem          VARCHAR(32) NOT NULL,
        pkg_name           VARCHAR(255) NOT NULL,
        version            VARCHAR(64) NOT NULL,
        is_fixed_candidate BOOLEAN NOT NULL DEFAULT TRUE,
        created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        UNIQUE (ecosystem, pkg_name, version)
    )
    """
)
ENSURE_INDEX_SQL = text(
    """
    CREATE INDEX IF NOT EXISTS idx_pkg_registry_lookup
        ON pkg_registry_index (ecosystem, pkg_name)
    """
)

FETCH_VULNS_SQL = text(
    "SELECT pkg_name, installed_version, fixed_version, raw_json FROM sbom_vulns"
)

INSERT_VERSION_SQL = text(
    """
    INSERT INTO pkg_registry_index (ecosystem, pkg_name, version, is_fixed_candidate)
    VALUES (:ecosystem, :pkg_name, :version, :is_fixed_candidate)
    ON CONFLICT (ecosystem, pkg_name, version) DO NOTHING
    """
)

COUNT_SQL = text("SELECT COUNT(*) FROM pkg_registry_index")
SAMPLE_SQL = text(
    """
    SELECT ecosystem, pkg_name, version, is_fixed_candidate
    FROM pkg_registry_index
    ORDER BY ecosystem, pkg_name, version
    LIMIT 10
    """
)

# 纯版本号（允许前导 v、预发布/构建后缀）；范围表达式（>=、~、^ 等）不入库
_PLAIN_VERSION = re.compile(r"^v?\d[0-9A-Za-z.\-+]*$")

# --- 额外补充的公开包版本（ecosystem, pkg_name, version, is_fixed_candidate）
# is_fixed_candidate=False 表示该版本存在已知漏洞（如 lodash 4.17.20 对应
# CVE-2021-23337），仅用于版本存在性查询，不作为升级候选。
_PUBLIC_VERSIONS: list[tuple[str, str, str, bool]] = [
    ("npm", "lodash", "4.17.20", False),
    ("npm", "lodash", "4.17.21", True),
    ("npm", "express", "4.17.1", False),
    ("npm", "express", "4.18.2", True),
    ("npm", "express", "4.19.2", True),
    ("npm", "express", "4.21.2", True),
    ("npm", "jsonwebtoken", "8.5.1", False),
    ("npm", "jsonwebtoken", "9.0.0", True),
    ("npm", "jsonwebtoken", "9.0.2", True),
    ("npm", "axios", "0.21.1", False),
    ("npm", "axios", "1.6.8", True),
    ("npm", "axios", "1.7.7", True),
    ("npm", "minimist", "1.2.5", False),
    ("npm", "minimist", "1.2.8", True),
    ("pypi", "pyyaml", "5.3.1", False),
    ("pypi", "pyyaml", "5.4.1", True),
    ("pypi", "pyyaml", "6.0.1", True),
    ("pypi", "pyyaml", "6.0.2", True),
    ("pypi", "requests", "2.19.1", False),
    ("pypi", "requests", "2.31.0", True),
    ("pypi", "requests", "2.32.3", True),
]


def _ecosystem_from_raw(raw_json: dict | None) -> str:
    """从 Trivy raw_json 的 PURL（pkg:npm/...）解析生态，失败时归为 npm。"""
    if isinstance(raw_json, dict):
        purl = (raw_json.get("PkgIdentifier") or {}).get("PURL") or ""
        if isinstance(purl, str) and purl.startswith("pkg:"):
            ecosystem = purl[4:].split("/", 1)[0].strip().lower()
            if ecosystem:
                return ecosystem
    return "npm"


def _normalize_version(token: str) -> str | None:
    """清洗单个版本 token：去空白/前导 v；范围表达式或非法格式返回 None。"""
    token = token.strip()
    if not _PLAIN_VERSION.match(token):
        return None
    return token.lstrip("v") or None


def collect_rows_from_sbom(session) -> list[dict]:
    """从 sbom_vulns 抽取 (ecosystem, pkg_name, version) 去重集合。"""
    seen: set[tuple[str, str, str]] = set()
    rows: list[dict] = []

    def _add(ecosystem: str, pkg_name: str, version: str | None, is_fixed: bool) -> None:
        if not version:
            return
        key = (ecosystem, pkg_name, version)
        if key in seen:
            return
        seen.add(key)
        rows.append(
            {
                "ecosystem": ecosystem,
                "pkg_name": pkg_name,
                "version": version,
                "is_fixed_candidate": is_fixed,
            }
        )

    for record in session.execute(FETCH_VULNS_SQL).mappings():
        pkg_name = (record["pkg_name"] or "").strip()
        if not pkg_name:
            continue
        ecosystem = _ecosystem_from_raw(record["raw_json"])
        # 当前安装版本：真实存在，但带漏洞，不作为修复候选
        _add(ecosystem, pkg_name, _normalize_version(record["installed_version"] or ""), False)
        # 修复版本：可能为 "3.0.1, 2.0.1" 多版本或 ">=3.0.0" 范围表达式
        for token in (record["fixed_version"] or "").split(","):
            _add(ecosystem, pkg_name, _normalize_version(token), True)
    return rows


def main() -> None:
    with SessionLocal() as session:
        # 旧数据卷 init.sql 不会重跑：脚本内幂等补建表与索引
        session.execute(ENSURE_TABLE_SQL)
        session.execute(ENSURE_INDEX_SQL)

        rows = collect_rows_from_sbom(session)
        sbom_row_count = len(rows)
        for ecosystem, pkg_name, version, is_fixed in _PUBLIC_VERSIONS:
            rows.append(
                {
                    "ecosystem": ecosystem,
                    "pkg_name": pkg_name,
                    "version": version,
                    "is_fixed_candidate": is_fixed,
                }
            )
        if rows:
            session.execute(INSERT_VERSION_SQL, rows)
        session.commit()

        total = session.execute(COUNT_SQL).scalar_one()
        samples = session.execute(SAMPLE_SQL).mappings().all()

    print(f"sbom_vulns 抽取版本数：{sbom_row_count}")
    print(f"公开补充版本数：{len(_PUBLIC_VERSIONS)}")
    print(f"pkg_registry_index 入库总行数：{total}")
    if total < 20:
        raise SystemExit("Sanity Check 失败：pkg_registry_index 少于 20 条记录")
    print("示例记录（前 10 条）：")
    for sample in samples:
        print(
            f"  {sample['ecosystem']:6s} {sample['pkg_name']:32s} "
            f"{sample['version']:12s} fixed_candidate={sample['is_fixed_candidate']}"
        )


if __name__ == "__main__":
    main()
