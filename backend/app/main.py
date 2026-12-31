"""FastAPI 应用入口。

本地启动（backend 目录下）：
    uvicorn app.main:app --reload
"""

import logging
import os
from pathlib import Path

from dotenv import load_dotenv

# --- 环境引导：兼容从仓库根目录或 backend 目录启动，加载根目录与 backend 的 .env ---
_REPO_ROOT = Path(__file__).resolve().parents[2]
for _env_path in (_REPO_ROOT / ".env", _REPO_ROOT / "backend" / ".env"):
    if _env_path.is_file():
        # override=True：.env 为唯一事实源，避免进程残留环境变量（如测试重载）
        # 导致 CHROME_EXTENSION_ORIGIN 等安全配置与 .env 漂移
        load_dotenv(_env_path, encoding="utf-8", override=True)

# --- Day 10：应用日志引导 ---------------------------------------------------
# uvicorn 启动时只配置 uvicorn.* 自身的 logger，root 无 handler 且默认 WARNING，
# 导致 app.* 的 INFO 日志（如 SSE 优雅断流 "SSE client disconnected"）被静默丢弃。
# 这里显式给 root 挂 handler（WARNING 起步，避免 httpx/openai 等三方库刷屏），
# 并将 app 包 logger 提升到 INFO，保证断流/审批等关键事件可见。
logging.basicConfig(
    level=logging.WARNING,
    format="%(levelname)s:     %(name)s - %(message)s",
)
logging.getLogger("app").setLevel(logging.INFO)

from fastapi import FastAPI  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402

from app.api.batch_triage import router as batch_triage_router  # noqa: E402
from app.api.compliance import router as compliance_router  # noqa: E402
from app.api.data_import import router as data_import_router  # noqa: E402
from app.api.documents import router as documents_router  # noqa: E402
from app.auth import router as auth_router  # noqa: E402
from app.api.hitl import router as hitl_router  # noqa: E402
from app.api.feedbacks import router as feedbacks_router  # noqa: E402
from app.api.metrics import router as metrics_router  # noqa: E402
from app.api.repo_scans import router as repo_scans_router  # noqa: E402
from app.api.tickets import router as tickets_router  # noqa: E402
from app.api.triage import router as triage_router  # noqa: E402
from app.api.vulns import router as vulns_router  # noqa: E402

app = FastAPI(title="SBOM Triage FDE API")

# Day 21：可观测性关停有界冲刷（引导层一行，业务零感知）
from app.observability import install_fastapi_shutdown  # noqa: E402

install_fastapi_shutdown(app)

# Day 5：前端开发源 CORS（Vite 默认 5173 端口），放行常用方法与 Header
# Day 18：Chrome 扩展源收紧为精确白名单——从环境变量 CHROME_EXTENSION_ORIGIN
# 读取（支持逗号分隔多个扩展源，空项自动忽略），逐一精确追加到 allow_origins；
# 不再使用宽泛的 allow_origin_regex 放行任意 chrome-extension://<id>。
# 其余安全策略保持不变（allow_credentials=False，无 Cookie 凭据跨源）。
_allow_origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]
_allow_origins += [
    origin.strip()
    for origin in os.getenv("CHROME_EXTENSION_ORIGIN", "").split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_allow_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Day 11：JWT 双角色登录 / 当前用户（login 免鉴权，me 依赖 get_current_user）
app.include_router(auth_router)
# Day 3：SSE 流式研判接口
app.include_router(triage_router)
# Day 5：只读 PDF 获取 + SBOM 漏洞列表
app.include_router(documents_router)
app.include_router(vulns_router)
# Day 8：HITL 审批与查询
app.include_router(hitl_router)
# 闭环升级：正式工单结果页统一数据源
app.include_router(tickets_router)
# Day 12：按租户/密级入库合规文档（internal_0day 仅 sec_auditor 可上传）
app.include_router(compliance_router)
# Day 16：批量异步研判投递 + 任务进度查询（Celery + Redis）
app.include_router(batch_triage_router)
# Day 22：误判纠错入库 + .jsonl 离线评测集导出
app.include_router(feedbacks_router)
# Day 25：研判效能聚合看板（与四个列表接口同一权限口径）
app.include_router(metrics_router)
# Git 仓库 Trivy 在线扫描、进度查询与 JSON 报告下载
app.include_router(repo_scans_router)
# 数据导入中心：一键导入演示基线（仅 sec_auditor，分项独立容错）
app.include_router(data_import_router)


@app.get("/health")
def health() -> dict:
    """Day 16 轻量健康检查：不做任何 DB/Redis/LLM 操作，直接返回。

    批量研判由 Celery Worker 独立进程消费，API 进程必须保持轻载；
    /health 作为并发验收探针（20 次高频请求最大耗时 < 50ms），
    严禁在此挂重型依赖探测（DB 连通性由 docker healthcheck 负责）。
    """
    return {"status": "ok"}
