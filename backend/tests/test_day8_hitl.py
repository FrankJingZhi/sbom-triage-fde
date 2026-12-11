"""Day 8：HITL 挂起 + 审批入库集成测试（mock LLM/Embedding/检索，真实 PG 落库）。

覆盖 4 个必测场景：
  1. exempt_vex 挂起：SSE 出现 hitl_pending，vuln_tickets 对应记录数为 0；
  2. 高危(CRITICAL/HIGH) upgrade 挂起：SSE 出现 hitl_pending，vuln_tickets 为 0；
  3. approve(approved + override_fixed_version)：200，vuln_tickets 写 1 条且为覆写版本；
  4. 重复审批 409（vuln_tickets 仍 1 条）+ 驳回不写 vuln_tickets。

运行方式（仓库根目录，需可访问本机 PostgreSQL）：
    uv --project backend run pytest backend/tests/test_day8_hitl.py -v
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import psycopg
import pytest
from dotenv import load_dotenv
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)

from app.core.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.schemas.triage import VulnTriageResult  # noqa: E402
from app.services import triage_guardrail  # noqa: E402
from app.services.hitl import (  # noqa: E402
    REASON_HIGH_RISK_UPGRADE,
    REASON_VEX,
    should_require_hitl,
)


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
    conn.execute(sql)
    yield conn
    conn.close()


@pytest.fixture()
def seeded(db_conn):
    suffix = uuid.uuid4().hex[:8]
    pkg = f"day8-pkg-{suffix}"
    scan_id = f"scan-day8-{suffix}"
    cve = "CVE-2024-12345"
    parent_id = db_conn.execute(
        "INSERT INTO compliance_parents (doc_name, section_title, content_md, is_table, page_num, bbox) "
        "VALUES (%s, %s, %s, false, 1, %s) RETURNING id",
        ("Day8测试规范", "3.2 处置规则",
         "HIGH 及以上级别漏洞须升级至官方修复版本；VEX 豁免须经安全审批。",
         json.dumps([0.0, 0.0, 1.0, 1.0])),
    ).fetchone()[0]
    vuln_id = db_conn.execute(
        "INSERT INTO sbom_vulns (scan_id, cve_id, pkg_name, installed_version, fixed_version, "
        "severity, pkg_path, dep_scope, raw_json) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (scan_id, cve, pkg, "1.0.0", "2.0.0", "CRITICAL", "package.json", "runtime_direct",
         json.dumps({"PkgIdentifier": {"PURL": f"pkg:npm/{pkg}@1.0.0"}})),
    ).fetchone()[0]
    for ver in ("2.0.0", "2.0.1"):
        db_conn.execute(
            "INSERT INTO pkg_registry_index (ecosystem, pkg_name, version) VALUES ('npm', %s, %s) "
            "ON CONFLICT (ecosystem, pkg_name, version) DO NOTHING",
            (pkg, ver),
        )
    yield SimpleNamespace(pkg=pkg, scan_id=scan_id, cve=cve, parent_id=parent_id, vuln_id=vuln_id)
    db_conn.execute("DELETE FROM vuln_tickets WHERE package_name = %s", (pkg,))
    db_conn.execute("DELETE FROM hitl_approvals WHERE package_name = %s", (pkg,))
    db_conn.execute("DELETE FROM pkg_registry_index WHERE pkg_name = %s", (pkg,))
    db_conn.execute("DELETE FROM sbom_vulns WHERE id = %s", (vuln_id,))
    db_conn.execute("DELETE FROM compliance_parents WHERE id = %s", (parent_id,))


@pytest.fixture()
def mocked_llm(monkeypatch, seeded):
    state = SimpleNamespace(payload=None)

    def fake_runner(vuln_context, compliance_context, max_retries=3,
                    validation_context=None, retry_hook=None):
        return VulnTriageResult.model_validate(state.payload, context=validation_context)

    monkeypatch.setattr(triage_guardrail, "run_structured_triage", fake_runner)
    emb = MagicMock()
    emb.embed_query.return_value = [0.0] * 1024
    monkeypatch.setattr(triage_guardrail, "get_embedding_client", lambda: emb)
    citation = {
        "parent_id": seeded.parent_id, "similarity": 0.9,
        "doc_name": "Day8测试规范", "section_title": "3.2 处置规则", "page_num": 1,
        "bbox": [0.0, 0.0, 1.0, 1.0], "is_table": False,
        "content_md": "HIGH 及以上级别漏洞须升级至官方修复版本；VEX 豁免须经安全审批。",
        "content_preview": "HIGH 及以上级别漏洞须升级至官方修复版本。", "index": 1,
    }
    monkeypatch.setattr(triage_guardrail, "retrieve_citations", lambda vec, k, scope=None: [dict(citation)])
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    monkeypatch.setenv("LLM_MODEL", "test-model")
    return state


def _upgrade_payload(seeded, version="2.0.0"):
    return {
        "cve_id": seeded.cve, "pkg_name": seeded.pkg, "action": "upgrade",
        "recommended_version": version, "confidence": 0.9,
        "rationale": "高危漏洞，依据规范第 3.2 节升级至官方修复版本。",
        "source_parent_ids": [seeded.parent_id],
    }


def _vex_payload(seeded):
    return {
        "cve_id": seeded.cve, "pkg_name": seeded.pkg, "action": "exempt_vex",
        "recommended_version": None, "confidence": 0.8,
        "rationale": "组件运行态不可达，依据规范申请 VEX 豁免，须安全审批。",
        "source_parent_ids": [seeded.parent_id],
    }


def _parse_sse(body):
    events = []
    for block in body.split("\n\n"):
        block = block.strip()
        if not block:
            continue
        ev, data = None, None
        for line in block.splitlines():
            if line.startswith("event: "):
                ev = line[len("event: "):]
            elif line.startswith("data: "):
                data = json.loads(line[len("data: "):])
        if ev is not None:
            events.append((ev, data))
    return events


def _run_stream(seeded, auth_headers):
    client = TestClient(app, headers=auth_headers)
    with client.stream(
        "POST", "/api/v1/triage/structured-stream",
        json={"scan_id": seeded.scan_id, "cve_id": seeded.cve},
    ) as resp:
        assert resp.status_code == 200
        body = "".join(resp.iter_text())
    return _parse_sse(body)


def _counts(db_conn, pkg):
    approvals = db_conn.execute(
        "SELECT count(*) FROM hitl_approvals WHERE package_name = %s", (pkg,)
    ).fetchone()[0]
    tickets = db_conn.execute(
        "SELECT count(*) FROM vuln_tickets WHERE package_name = %s", (pkg,)
    ).fetchone()[0]
    return approvals, tickets

# 测试sse事件挂起和状态持久化
def test_exempt_vex_pending(db_conn, seeded, mocked_llm, auth_headers):
    mocked_llm.payload = _vex_payload(seeded)
    events = _run_stream(seeded, auth_headers)
    names = [e for e, _ in events]
    assert "hitl_pending" in names
    assert names.index("citations") < names.index("hitl_pending")
    by_name = dict(events)
    hp = by_name["hitl_pending"]
    assert hp["status"] == "pending"
    assert hp["trigger_reason"] == REASON_VEX
    assert hp["cve_id"] == seeded.cve and hp["package_name"] == seeded.pkg
    assert hp["proposal"]["triage_result"]["action"] == "exempt_vex"
    done = by_name["done"]
    assert done["hitl_required"] is True and done["approval_id"] == hp["approval_id"]
    approvals, tickets = _counts(db_conn, seeded.pkg)
    assert approvals == 1 and tickets == 0


@pytest.mark.parametrize("severity", ["CRITICAL", "HIGH"])
def test_high_risk_upgrade_pending(db_conn, seeded, mocked_llm, severity, auth_headers):
    db_conn.execute("UPDATE sbom_vulns SET severity = %s WHERE id = %s", (severity, seeded.vuln_id))
    mocked_llm.payload = _upgrade_payload(seeded)
    events = _run_stream(seeded, auth_headers)
    by_name = dict(events)
    assert "hitl_pending" in by_name
    hp = by_name["hitl_pending"]
    assert hp["trigger_reason"] == REASON_HIGH_RISK_UPGRADE
    assert hp["proposal"]["triage_result"]["recommended_version"] == "2.0.0"
    assert by_name["done"]["hitl_required"] is True
    approvals, tickets = _counts(db_conn, seeded.pkg)
    assert approvals == 1 and tickets == 0


def test_approve_with_override(db_conn, seeded, mocked_llm, auth_headers):
    mocked_llm.payload = _upgrade_payload(seeded)
    approval_id = dict(_run_stream(seeded, auth_headers))["hitl_pending"]["approval_id"]
    client = TestClient(app, headers=auth_headers)
    pending = client.get("/api/hitl/pending").json()
    assert any(it["id"] == approval_id for it in pending["items"])
    resp = client.post("/api/hitl/approve", json={
        "approval_id": approval_id, "decision": "approved", "reviewer": "sec_auditor",
        "override_fixed_version": "2.0.1", "review_comment": "同意升级至 2.0.1",
    })
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "approved" and body["ticket_id"] is not None
    assert body["ticket"]["final_fixed_version"] == "2.0.1"
    row = db_conn.execute(
        "SELECT final_fixed_version, final_action, reviewer FROM vuln_tickets WHERE approval_id = %s",
        (approval_id,),
    ).fetchone()
    assert row == ("2.0.1", "upgrade", "sec_auditor")
    _, tickets = _counts(db_conn, seeded.pkg)
    assert tickets == 1
    assert any(it["approval_id"] == approval_id for it in client.get("/api/hitl/tickets").json()["items"])


def test_repeat_approve_409_and_reject_no_ticket(db_conn, seeded, mocked_llm, auth_headers):
    mocked_llm.payload = _upgrade_payload(seeded)
    approval_id = dict(_run_stream(seeded, auth_headers))["hitl_pending"]["approval_id"]
    client = TestClient(app, headers=auth_headers)
    first = client.post("/api/hitl/approve", json={"approval_id": approval_id, "decision": "approved"})
    assert first.status_code == 200
    repeat = client.post("/api/hitl/approve", json={"approval_id": approval_id, "decision": "approved"})
    assert repeat.status_code == 409
    _, tickets = _counts(db_conn, seeded.pkg)
    assert tickets == 1
    mocked_llm.payload = _vex_payload(seeded)
    approval_id2 = dict(_run_stream(seeded, auth_headers))["hitl_pending"]["approval_id"]
    rejected = client.post("/api/hitl/approve", json={
        "approval_id": approval_id2, "decision": "rejected", "review_comment": "豁免依据不足",
    })
    assert rejected.status_code == 200
    rbody = rejected.json()
    assert rbody["status"] == "rejected" and rbody["ticket_id"] is None
    _, tickets_after = _counts(db_conn, seeded.pkg)
    assert tickets_after == 1
    status2 = db_conn.execute(
        "SELECT status FROM hitl_approvals WHERE id = %s", (approval_id2,)
    ).fetchone()[0]
    assert status2 == "rejected"


def test_should_require_hitl_unit():
    def make(action, version="2.0.0"):
        return VulnTriageResult.model_validate({
            "cve_id": "CVE-2024-12345", "pkg_name": "demo", "action": action,
            "recommended_version": version if action == "upgrade" else None,
            "confidence": 0.9, "rationale": "依据规范第 3.2 节给出处置结论。",
            "source_parent_ids": [1],
        })
    assert should_require_hitl(make("exempt_vex"), {"severity": "LOW"}) == REASON_VEX
    assert should_require_hitl(make("upgrade"), {"severity": "HIGH"}) == REASON_HIGH_RISK_UPGRADE
    assert should_require_hitl(make("upgrade"), {"severity": "CRITICAL"}) == REASON_HIGH_RISK_UPGRADE
    assert should_require_hitl(make("upgrade"), {"severity": "MEDIUM"}) is None
    assert should_require_hitl(make("upgrade"), {"severity": "LOW"}) is None
    assert should_require_hitl(make("upgrade"), {}) == REASON_HIGH_RISK_UPGRADE
    assert should_require_hitl(make("manual_review"), {"severity": "CRITICAL"}) is None

