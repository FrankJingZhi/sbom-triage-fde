"""FastAPI 应用入口。

本地启动（backend 目录下）：
    uvicorn app.main:app --reload
"""

from fastapi import FastAPI, HTTPException
from sqlalchemy import text

from app.db.session import engine

app = FastAPI(title="SBOM Triage FDE API")


@app.get("/health")
def health() -> dict:
    """健康检查：实际执行 SELECT 1 探测数据库连通性。"""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception as exc:  # 数据库不可达时返回 503，便于探活区分
        raise HTTPException(
            status_code=503, detail=f"database unavailable: {exc}"
        ) from exc
    return {"status": "ok", "db": "connected"}
