"""Day 10 补充：真实 uvicorn + 真实 TCP 断开的端到端优雅断流验证。

复现前端「停止生成」的物理效果：fetch abort() 在响应头(200)已收到后，
浏览器 Network 面板仍显示 200（不会标 canceled），但底层 TCP 连接会被关闭。
本测试用原始 socket 收到若干 delta 帧后直接 close()，断言：
  1. 后端 LLM 生成循环立即停止（chunk 计数不再增长，流被 aclose）；
  2. app.services.triage 打出 INFO "SSE client disconnected, aborting stream"；
  3. 全程无未捕获异常堆栈。

运行方式（仓库根目录，需可访问本机 PostgreSQL；不可达时自动 skip）：
    uv --project backend run pytest backend/tests/test_day10_live_disconnect.py -v
"""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import psycopg
import pytest
import uvicorn
from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)

from app.core.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.services import triage as triage_service  # noqa: E402


def _dsn() -> str:
    return settings.database_url.replace("postgresql+psycopg://", "postgresql://")


@pytest.fixture(scope="module")
def db_conn():
    try:
        conn = psycopg.connect(_dsn(), connect_timeout=5, autocommit=True)
    except psycopg.OperationalError as exc:
        pytest.skip(f"PostgreSQL 不可达，跳过落库测试：{exc}")
    sql = (BACKEND_DIR / "db" / "init.sql").read_text(encoding="utf-8")
    conn.execute(sql)
    yield conn
    conn.close()


@pytest.fixture()
def seeded_vuln(db_conn):
    suffix = uuid.uuid4().hex[:8]
    scan_id = f"scan-day10-live-{suffix}"
    vuln_id = db_conn.execute(
        "INSERT INTO sbom_vulns (scan_id, cve_id, pkg_name, installed_version, fixed_version, "
        "severity, pkg_path, dep_scope, raw_json) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (scan_id, "CVE-2025-30002", f"day10-live-pkg-{suffix}", "1.0.0", "2.0.0",
         "HIGH", "package.json", "runtime_direct", json.dumps({})),
    ).fetchone()[0]
    yield SimpleNamespace(scan_id=scan_id, vuln_id=vuln_id)
    db_conn.execute("DELETE FROM sbom_vulns WHERE id = %s", (vuln_id,))


class _SlowFakeCompletions:
    """无限慢速 LLM 流：每 20ms 一个 chunk，用于观察断流后是否停止生成。"""

    def __init__(self, state: dict):
        self._state = state

    async def create(self, **kwargs):
        state = self._state

        async def gen():
            try:
                for i in range(100000):
                    state["produced"] += 1
                    yield SimpleNamespace(
                        choices=[SimpleNamespace(delta=SimpleNamespace(content=f"chunk{i} "))]
                    )
                    await asyncio.sleep(0.02)
            finally:
                state["closed"] = True

        return gen()


class _FakeAsyncOpenAI:
    """替身 AsyncOpenAI：不发起真实 LLM 请求。"""

    state: dict = {}

    def __init__(self, **kwargs):
        self.chat = SimpleNamespace(completions=_SlowFakeCompletions(type(self).state))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def test_live_client_disconnect_stops_generation_and_logs(
    db_conn, seeded_vuln, monkeypatch, caplog, auth_headers
):
    state = {"produced": 0, "closed": False}
    _FakeAsyncOpenAI.state = state
    monkeypatch.setattr(triage_service, "AsyncOpenAI", _FakeAsyncOpenAI)
    emb = MagicMock()
    emb.embed_query.return_value = [0.0] * 1024
    monkeypatch.setattr(triage_service, "get_embedding_client", lambda: emb)
    # Day 12：零召回护栏会直接拒答不进 LLM；断流测试需非空 citations 进入生成阶段
    _citation = {
        "parent_id": 1, "similarity": 0.9,
        "doc_name": "Day10断流测试规范（模拟）", "section_title": "3.2 处置规则",
        "page_num": 1, "bbox": [0.0, 0.0, 1.0, 1.0], "is_table": False,
        "content_md": "HIGH 及以上级别漏洞须升级至官方修复版本（模拟条款）。",
        "content_preview": "HIGH 及以上级别漏洞须升级至官方修复版本。", "index": 1,
    }
    monkeypatch.setattr(
        triage_service, "retrieve_citations",
        lambda vec, k, scope=None: [dict(_citation)],
    )
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    monkeypatch.setenv("LLM_MODEL", "test-model")

    # 真实 uvicorn 服务（随机端口，独立线程）
    config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.time() + 10
        while not server.started and time.time() < deadline:
            time.sleep(0.05)
        assert server.started, "uvicorn 启动超时"
        port = server.servers[0].sockets[0].getsockname()[1]

        body = json.dumps(
            {"scan_id": seeded_vuln.scan_id, "vuln_id": seeded_vuln.vuln_id, "top_k": 6}
        ).encode("utf-8")
        request = (
            f"POST /api/v1/triage/stream HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Content-Type: application/json\r\n"
            f"Authorization: {auth_headers['Authorization']}\r\n"
            "Accept: text/event-stream\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("utf-8") + body

        with caplog.at_level(logging.INFO, logger="app.services.triage"):
            sock = socket.create_connection(("127.0.0.1", port), timeout=10)
            sock.sendall(request)
            buf = b""
            deadline = time.time() + 10
            while buf.count(b"event: delta") < 3 and time.time() < deadline:
                data = sock.recv(4096)
                if not data:
                    break
                buf += data
            assert buf.count(b"event: delta") >= 3, "未收到流式 delta 帧"
            assert state["produced"] >= 3

            # 模拟前端 abort()：响应头已收到后关闭 TCP 连接
            sock.close()

            # 断流后生成循环必须停止：计数稳定 + 流被关闭
            deadline = time.time() + 5
            stopped = False
            while time.time() < deadline:
                snapshot = state["produced"]
                time.sleep(0.3)
                if state["produced"] == snapshot and state["closed"]:
                    stopped = True
                    break
            assert stopped, (
                f"客户端断开后后端仍在生成：produced={state['produced']}, closed={state['closed']}"
            )
            assert any(
                "SSE client disconnected" in r.getMessage() for r in caplog.records
            ), "未打出 SSE client disconnected INFO 日志"
            assert not any(
                r.levelno >= logging.ERROR for r in caplog.records
            ), "断流不应产生 ERROR 级日志/异常堆栈"
    finally:
        server.should_exit = True
        thread.join(timeout=5)
