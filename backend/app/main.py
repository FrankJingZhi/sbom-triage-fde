"""FastAPI 应用入口。

本地启动（backend 目录下）：
    uvicorn app.main:app --reload
"""

from pathlib import Path

from dotenv import load_dotenv

# --- 环境引导：兼容从仓库根目录或 backend 目录启动，加载根目录与 backend 的 .env ---
_REPO_ROOT = Path(__file__).resolve().parents[2]
for _env_path in (_REPO_ROOT / ".env", _REPO_ROOT / "backend" / ".env"):
    if _env_path.is_file():
        load_dotenv(_env_path, encoding="utf-8", override=False)

from fastapi import FastAPI, HTTPException  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.api.documents import router as documents_router  # noqa: E402
from app.api.hitl import router as hitl_router  # noqa: E402
from app.api.triage import router as triage_router  # noqa: E402
from app.api.vulns import router as vulns_router  # noqa: E402
from app.db.session import engine  # noqa: E402

app = FastAPI(title="SBOM Triage FDE API")

# Day 5：前端开发源 CORS（Vite 默认 5173 端口），放行常用方法与 Header
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Day 3：SSE 流式研判接口
app.include_router(triage_router)
# Day 5：只读 PDF 获取 + SBOM 漏洞列表
app.include_router(documents_router)
app.include_router(vulns_router)
# Day 8：HITL 审批与查询
app.include_router(hitl_router)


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
