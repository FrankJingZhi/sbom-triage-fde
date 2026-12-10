"""Day 10：可编辑 HITL 审批落库 + SSE 优雅断流测试。

覆盖场景：
  1. approve(override_action + override_fixed_version + review_comment)：
     人工覆写值真实写入 vuln_tickets（绝不沿用挂起缓存里的 AI 原始建议值）；
  2. exempt_vex 审批：vex_justification 优先取人工审批备注；
  3. 覆写审批后重复提交 -> 409，工单数不变（Day 8 幂等红线不回退）；
  4. free-text / structured SSE：客户端断开后仅推 meta 即优雅终止，
     不再触发检索 / 结构化研判，也不推 error 帧；
  5. asyncio.CancelledError：外层兜底 INFO 收尾，绝不向外抛异常堆栈。

运行方式（仓库根目录；落库测试需可访问本机 PostgreSQL，不可达时自动 skip）：
    uv --project backend run pytest backend/tests/test_day10_hitl_stream.py -v
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from pathlib import Path
from types import SimpleNamespace

import psycopg
import pytest
from dotenv import load_dotenv
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)

from app.core.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.services import triage as triage_service  # noqa: E402
from app.services import triage_sse  # noqa: E402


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


def _insert_pending(db_conn, *, action: str, version: str | None) -> SimpleNamespace:
    """直接插入一条 pending 挂起（含 AI 原始提案 proposal_json）。"""
    suffix = uuid.uuid4().hex[:8]
    pkg = f"day10-pkg-{suffix}"
    cve = "CVE-2025-30001"
    approval_id = str(uuid.uuid4())
    proposal = {
        "triage_result": {
            "cve_id": cve, "pkg_name": pkg, "action": action,
            "recommended_version": version, "confidence": 0.9,
            "rationale": "AI 原始研判理由（不应覆盖人工备注）。",
            "source_parent_ids": [1],
        },
        "vuln_meta": {"severity": "CRITICAL"},
        "citations": [],
    }
    db_conn.execute(
        "INSERT INTO hitl_approvals (id, cve_id, package_name, severity, proposed_action, "
        "proposed_fixed_version, trigger_reason, proposal_json) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
        (approval_id, cve, pkg, "CRITICAL", action, version,
         "high_risk_upgrade_requires_approval" if action == "upgrade"
         else "vex_exemption_requires_approval",
         json.dumps(proposal, ensure_ascii=False)),
    )
    return SimpleNamespace(approval_id=approval_id, pkg=pkg, cve=cve)


@pytest.fixture()
def pending_upgrade(db_conn):
    seeded = _insert_pending(db_conn, action="upgrade", version="2.0.0")
    yield seeded
    db_conn.execute("DELETE FROM vuln_tickets WHERE package_name = %s", (seeded.pkg,))
    db_conn.execute("DELETE FROM hitl_approvals WHERE package_name = %s", (seeded.pkg,))


@pytest.fixture()
def pending_vex(db_conn):
    seeded = _insert_pending(db_conn, action="exempt_vex", version=None)
    yield seeded
    db_conn.execute("DELETE FROM vuln_tickets WHERE package_name = %s", (seeded.pkg,))
    db_conn.execute("DELETE FROM hitl_approvals WHERE package_name = %s", (seeded.pkg,))


def test_approve_persists_all_edited_fields(db_conn, pending_upgrade, auth_headers):
    """人工覆写 版本 + 动作 + 备注 全部真实落库，而非沿用 AI 原始建议。"""
    client = TestClient(app, headers=auth_headers)
    resp = client.post("/api/hitl/approve", json={
        "approval_id": pending_upgrade.approval_id,
        "decision": "approved",
        "reviewer": "sec_auditor",
        "override_action": "upgrade",
        "override_fixed_version": " 3.1.4 ",
        "review_comment": "已人工覆写目标版本，按变更窗口执行",
    })
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "approved" and body["ticket_id"] is not None
    assert body["ticket"]["final_fixed_version"] == "3.1.4"
    row = db_conn.execute(
        "SELECT final_action, final_fixed_version, review_comment, reviewer "
        "FROM vuln_tickets WHERE approval_id = %s",
        (pending_upgrade.approval_id,),
    ).fetchone()
    assert row == ("upgrade", "3.1.4", "已人工覆写目标版本，按变更窗口执行", "sec_auditor")


def test_approve_override_action_to_vex_uses_human_reason(db_conn, pending_upgrade, auth_headers):
    """覆写动作为 exempt_vex 时，vex_justification 优先取人工审批备注。"""
    client = TestClient(app, headers=auth_headers)
    resp = client.post("/api/hitl/approve", json={
        "approval_id": pending_upgrade.approval_id,
        "decision": "approved",
        "override_action": "exempt_vex",
        "review_comment": "dev_only 生产构建不可达，同意豁免",
    })
    assert resp.status_code == 200
    row = db_conn.execute(
        "SELECT final_action, vex_justification FROM vuln_tickets WHERE approval_id = %s",
        (pending_upgrade.approval_id,),
    ).fetchone()
    assert row == ("exempt_vex", "dev_only 生产构建不可达，同意豁免")


def test_vex_justification_falls_back_to_ai_rationale(db_conn, pending_vex, auth_headers):
    """未填写人工备注时回退 AI rationale（兼容既有行为）。"""
    client = TestClient(app, headers=auth_headers)
    resp = client.post("/api/hitl/approve", json={
        "approval_id": pending_vex.approval_id, "decision": "approved",
    })
    assert resp.status_code == 200
    row = db_conn.execute(
        "SELECT vex_justification FROM vuln_tickets WHERE approval_id = %s",
        (pending_vex.approval_id,),
    ).fetchone()
    assert row[0] == "AI 原始研判理由（不应覆盖人工备注）。"


def test_repeat_approve_after_override_still_409(db_conn, pending_upgrade, auth_headers):
    """Day 8 幂等红线不回退：覆写审批后重复提交 409，工单仍 1 条。"""
    client = TestClient(app, headers=auth_headers)
    first = client.post("/api/hitl/approve", json={
        "approval_id": pending_upgrade.approval_id,
        "decision": "approved", "override_fixed_version": "2.0.1",
    })
    assert first.status_code == 200
    repeat = client.post("/api/hitl/approve", json={
        "approval_id": pending_upgrade.approval_id,
        "decision": "approved", "override_fixed_version": "9.9.9",
    })
    assert repeat.status_code == 409
    count = db_conn.execute(
        "SELECT COUNT(*) FROM vuln_tickets WHERE approval_id = %s",
        (pending_upgrade.approval_id,),
    ).fetchone()[0]
    assert count == 1


# ===== SSE 优雅断流（无需 DB / LLM，纯生成器单测） ==========================

_VULN = {
    "id": 1, "scan_id": "scan-day10", "cve_id": "CVE-2025-30001",
    "pkg_name": "day10-demo", "installed_version": "1.0.0",
    "fixed_version": "2.0.0", "severity": "CRITICAL",
    "pkg_path": "package.json", "dep_scope": "runtime_direct",
}


class _FakeRequest:
    """最小 Request 替身：is_disconnected 恒 True / 或抛 CancelledError。"""

    def __init__(self, *, raise_cancelled: bool = False) -> None:
        self._raise_cancelled = raise_cancelled

    async def is_disconnected(self) -> bool:
        if self._raise_cancelled:
            raise asyncio.CancelledError()
        return True


def _event_names(frames: list[str]) -> list[str]:
    return [f.split("\n", 1)[0].removeprefix("event: ") for f in frames]


async def _collect(gen) -> list[str]:
    return [frame async for frame in gen]


def test_free_text_stream_stops_on_disconnect(monkeypatch, caplog):
    def _boom():
        raise AssertionError("客户端已断开，不应再触发 Embedding 检索")

    monkeypatch.setattr(triage_service, "get_embedding_client", _boom)
    with caplog.at_level(logging.INFO, logger="app.services.triage"):
        frames = asyncio.run(_collect(
            triage_service.stream_triage(_VULN, 6, request=_FakeRequest())
        ))
    assert _event_names(frames) == ["meta"]
    assert any("SSE client disconnected" in r.message for r in caplog.records)


def test_structured_stream_stops_on_disconnect(monkeypatch, caplog):
    def _boom(*args, **kwargs):
        raise AssertionError("客户端已断开，不应再执行结构化研判")

    monkeypatch.setattr(triage_sse, "_run_guarded_sync", _boom)
    with caplog.at_level(logging.INFO, logger="app.services.triage_sse"):
        frames = asyncio.run(_collect(
            triage_sse.stream_structured_triage(_VULN, 6, request=_FakeRequest())
        ))
    assert _event_names(frames) == ["meta"]
    assert any("SSE client disconnected" in r.message for r in caplog.records)


def test_cancelled_error_swallowed_with_info_log(monkeypatch, caplog):
    monkeypatch.setattr(
        triage_service, "get_embedding_client",
        lambda: (_ for _ in ()).throw(AssertionError("不应触发检索")),
    )
    with caplog.at_level(logging.INFO, logger="app.services.triage"):
        frames = asyncio.run(_collect(
            triage_service.stream_triage(
                _VULN, 6, request=_FakeRequest(raise_cancelled=True)
            )
        ))
    # CancelledError 被外层兜底：仅 meta，无 error 帧、无异常外抛
    assert _event_names(frames) == ["meta"]
    assert any("SSE client disconnected" in r.message for r in caplog.records)


def test_no_request_keeps_existing_behavior(monkeypatch):
    """request=None（Day 3-9 调用方式）时行为不变：检索失败转 error+done 帧。"""
    monkeypatch.setattr(
        triage_service, "get_embedding_client",
        lambda: (_ for _ in ()).throw(RuntimeError("embedding down")),
    )
    frames = asyncio.run(_collect(triage_service.stream_triage(_VULN, 6)))
    assert _event_names(frames) == ["meta", "error", "done"]
