"""Day 8：幂等数据库初始化/迁移入口。

直接整体执行 backend/db/init.sql（全部语句均为 CREATE ... IF NOT EXISTS，
可重复执行，不会重建或清空已有数据表）。

运行方式（仓库根目录）：
    backend/.venv/bin/python backend/scripts/init_db.py        (Linux/macOS)
    backend/.venv/Scripts/python.exe backend/scripts/init_db.py (Windows Git Bash)
"""

from __future__ import annotations

import sys
from pathlib import Path

import psycopg
from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# 统一加载项目根目录 .env（不覆盖已导出的环境变量）
load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)

from app.core.config import settings  # noqa: E402

INIT_SQL_PATH = BACKEND_DIR / "db" / "init.sql"


def _psycopg_dsn(database_url: str) -> str:
    """SQLAlchemy 连接串 -> psycopg 原生 DSN（去掉 +psycopg 驱动后缀）。"""
    return database_url.replace("postgresql+psycopg://", "postgresql://")


def init_db(database_url: str | None = None) -> list[str]:
    """整体执行 init.sql（无参数 execute 走简单查询协议，支持多语句）。

    返回执行后 public schema 下的全部表名，供调用方核验。
    """
    sql = INIT_SQL_PATH.read_text(encoding="utf-8")
    dsn = _psycopg_dsn(database_url or settings.database_url)
    with psycopg.connect(dsn, connect_timeout=10) as conn:
        conn.execute(sql)
        conn.commit()
        rows = conn.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename"
        ).fetchall()
    return [str(row[0]) for row in rows]


if __name__ == "__main__":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    tables = init_db()
    print("init.sql 幂等执行完成，当前数据表：")
    for name in tables:
        print(f"  - {name}")
