"""Day 9：破坏测试（0-day 安全降级 + 可控故障注入，绝不消耗真实 LLM 额度）。

覆盖 4 个必测场景 + 1 个真实落库端到端补充：
  1. test_zero_day_max_retries_degrades_to_manual_review
     0-day（CVE-2026-99999，公开模拟数据）在 pkg_registry_index 无安全版本，
     mock LLM 连续 4 次虚构版本 -> attempt 1/3、2/3、3/3 结构化重试日志 +
     GUARDRAIL_RETRY_EXHAUSTED 降级日志，结果 manual_review / 无虚构版本 /
     degraded=True / retry_count=3，HITL 不触发（vuln_tickets 零写入）；
  2. test_chaos_http_500_returns_clean_json
     ENABLE_FAULT_INJECTION=true + X-Chaos-Mode: http_500 -> 干净 500 JSON；
  3. test_chaos_mid_stream_error_emits_sse_error_event
     mid_stream_error -> meta 后流中途异常，标准 error 帧 + done 平滑收尾；
  4. test_chaos_disabled_by_default
     开关关闭时携带 X-Chaos-Mode 也不注入，走正常主流程；
  5. test_zero_day_structured_stream_writes_no_tickets（需本机 PG，不可达自动跳过）
     真实落库验证：降级结果经 SSE 正常下发并进人工门禁（1 条 pending），vuln_tickets 0 条。

运行方式（仓库根目录）：
    uv --project backend run pytest backend/tests/test_day9_chaos.py -v
"""

from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import instructor
import psycopg
import pytest
from dotenv import load_dotenv
from fastapi.testclient import TestClient
from openai import OpenAI
from openai.types.chat import ChatCompletion, ChatCompletionMessage
from openai.types.chat.chat_completion import Choice

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)

from app.core.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.services import structured_triage, triage_guardrail, triage_sse  # noqa: E402
from app.services.hitl import should_require_hitl  # noqa: E402
from app.services.triage_guardrail import run_guarded_triage  # noqa: E402

# 公开模拟 0-day 数据（绝不涉及真实内部资产）
ZERO_DAY_CVE = "CVE-2026-99999"
ZERO_DAY_PKG = "day9-zero-day-demo-pkg"

# 模型连续编造的虚构版本号（离线库中均不存在）
FAKE_VERSIONS = ["9.9.9", "9.9.10", "9.9.11", "9.9.12"]

_STREAM_PATHS = [
    "/api/v1/triage/stream",
    "/api/v1/triage/structured-stream",
]


def _zero_day_vuln() -> dict:
    return {
        "id": 990001,
        "scan_id": "scan-day9-chaos",
        "cve_id": ZERO_DAY_CVE,
        "pkg_name": ZERO_DAY_PKG,
        "installed_version": "1.0.0",
        "fixed_version": None,  # 0-day：暂无官方修复版本
        "severity": "CRITICAL",
        "dep_scope": "runtime_direct",
        "pkg_path": "package.json",
    }


def _fake_payload(version: str) -> dict:
    return {
        "cve_id": ZERO_DAY_CVE,
        "pkg_name": ZERO_DAY_PKG,
        "action": "upgrade",
        "recommended_version": version,
        "confidence": 0.9,
        "rationale": "CRITICAL 级 0-day 漏洞，建议升级至最新修复版本。",
        "source_parent_ids": [1],
    }


def _chat_response(payload: dict) -> ChatCompletion:
    return ChatCompletion(
        id="chatcmpl-day9-test",
        object="chat.completion",
        created=0,
        model="test-model",
        choices=[
            Choice(
                index=0,
                finish_reason="stop",
                message=ChatCompletionMessage(
                    role="assistant",
                    content=json.dumps(payload, ensure_ascii=False),
                ),
            )
        ],
    )


def _mock_instructor(monkeypatch, versions: list[str]) -> MagicMock:
    """替换 _build_client：消费固定虚构版本响应序列，零真实 LLM 调用。"""
    mock_openai = MagicMock(spec=OpenAI)
    mock_openai.chat.completions.create.side_effect = [
        _chat_response(_fake_payload(v)) for v in versions
    ]
    client = instructor.from_openai(mock_openai, mode=instructor.Mode.JSON)
    monkeypatch.setattr(structured_triage, "_build_client", lambda: client)
    monkeypatch.setenv("LLM_MODEL", "test-model")
    return mock_openai


def _embedding_mock() -> MagicMock:
    client = MagicMock()
    client.embed_query.return_value = [0.0] * 1024
    return client


def _citation(parent_id: int = 1) -> dict:
    return {
        "parent_id": parent_id,
        "similarity": 0.93,
        "doc_name": "开源组件安全处置规范（模拟）",
        "section_title": "3.2 修复时限",
        "page_num": 2,
        "bbox": [0.0, 0.0, 1.0, 1.0],
        "is_table": False,
        "content_md": "CRITICAL 级漏洞须立即处置；无官方修复版本时须人工研判缓解措施。",
        "content_preview": "CRITICAL 级漏洞须立即处置；无官方修复版本时须人工研判缓解措施。",
        "index": 1,
    }


def _parse_sse(body: str) -> list[tuple[str, dict]]:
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


# ---------------------------------------------------------------------------
# 场景 1：0-day 无安全版本 -> max_retries=3 确定性安全降级（纯 mock，无 DB）
# ---------------------------------------------------------------------------
def test_zero_day_max_retries_degrades_to_manual_review(monkeypatch, caplog):
    mock_openai = _mock_instructor(monkeypatch, FAKE_VERSIONS)
    # 离线库中该包无任何候选版本（0-day 无安全修复版本）
    monkeypatch.setattr(triage_guardrail, "ecosystem_for_vuln", lambda db, vuln, scope=None: "npm")
    monkeypatch.setattr(triage_guardrail, "check_version_exists", lambda db, eco, pkg, ver: False)
    monkeypatch.setattr(triage_guardrail, "get_valid_versions", lambda db, eco, pkg: [])
    # HITL 挂起入库一旦被调用即判失败（降级结果绝不允许触发建单/审批链路）
    pending_spy = MagicMock(side_effect=AssertionError("安全降级绝不允许触发 HITL 挂起入库"))
    monkeypatch.setattr(triage_sse, "create_pending_approval", pending_spy)

    vuln = _zero_day_vuln()
    with caplog.at_level(logging.WARNING):
        outcome = run_guarded_triage(
            MagicMock(),
            vuln,
            embedding_client=_embedding_mock(),
            retriever=lambda vec, top_k, scope=None: [_citation()],
        )

    # 降级结果：manual_review（对齐 VulnTriageResult.action 枚举），无虚构版本
    assert outcome.guardrail == "retry_exhausted"
    assert outcome.degraded is True
    assert outcome.result.action == "manual_review"
    assert outcome.result.recommended_version is None
    assert outcome.retry_count == 3
    assert outcome.llm_called is True
    assert outcome.error is not None
    # max_retries=3 => 初次 + 3 次重试 = 4 次真实（mock）调用
    assert mock_openai.chat.completions.create.call_count == 4

    # 结构化重试日志：attempt 1/3、2/3、3/3 + 失败原因 + cve_id
    assert '"attempt": "1/3"' in caplog.text
    assert '"attempt": "2/3"' in caplog.text
    assert '"attempt": "3/3"' in caplog.text
    assert '"reason": "no_safe_version_in_registry"' in caplog.text
    assert f'"cve_id": "{ZERO_DAY_CVE}"' in caplog.text
    # 降级日志：max_retries=3 + degraded + manual_review 关键词
    assert "GUARDRAIL_RETRY_EXHAUSTED" in caplog.text
    assert '"max_retries": 3' in caplog.text
    assert '"degraded": true' in caplog.text
    assert '"action": "manual_review"' in caplog.text
    assert "安全降级" in caplog.text

    # vuln_tickets 零写入保障：manual_review 不命中任何 HITL 触发条件，
    # 挂起入库函数从未被调用（真实落库断言见场景 5）
    assert should_require_hitl(outcome.result, vuln) is None
    pending_spy.assert_not_called()


# ---------------------------------------------------------------------------
# 场景 2：ENABLE_FAULT_INJECTION=true + http_500 -> 干净 500 JSON
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("path", _STREAM_PATHS)
def test_chaos_http_500_returns_clean_json(monkeypatch, path, auth_headers):
    monkeypatch.setenv("ENABLE_FAULT_INJECTION", "true")
    client = TestClient(app, headers=auth_headers)
    resp = client.post(
        path,
        json={"scan_id": "scan-day9-chaos", "cve_id": ZERO_DAY_CVE},
        headers={"X-Chaos-Mode": "http_500"},
    )
    assert resp.status_code == 500
    body = resp.json()
    assert body["detail"] == "Simulated internal server error"
    assert body["error_code"] == "CHAOS_HTTP_500"
    assert "Traceback" not in resp.text
    assert "RuntimeError" not in resp.text


# ---------------------------------------------------------------------------
# 场景 3：mid_stream_error -> 初始事件后标准 error 帧，流平滑结束不挂死
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("path", _STREAM_PATHS)
def test_chaos_mid_stream_error_emits_sse_error_event(monkeypatch, path, auth_headers):
    monkeypatch.setenv("ENABLE_FAULT_INJECTION", "true")
    # 定位漏洞走 mock：中途注入发生在 meta 之后、检索/LLM 之前，无需 DB/额度
    monkeypatch.setattr("app.api.triage.fetch_vuln", lambda *a, **k: _zero_day_vuln())
    client = TestClient(app, headers=auth_headers)
    with client.stream(
        "POST",
        path,
        json={"scan_id": "scan-day9-chaos", "cve_id": ZERO_DAY_CVE},
        headers={"X-Chaos-Mode": "mid_stream_error"},
    ) as resp:
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/event-stream")
        body = "".join(resp.iter_text())  # 能完整读完 => 流正常结束，未挂死

    events = _parse_sse(body)
    names = [ev for ev, _ in events]
    assert names[0] == "meta"  # 初始事件已正常推送
    assert "error" in names
    assert names[-1] == "done"  # error 帧后平滑收尾
    by_name = dict(events)
    err = by_name["error"]
    assert err["code"] == "CHAOS_MID_STREAM_ERROR"
    assert isinstance(err["message"], str) and err["message"]
    assert err["retryable"] is True
    # 严禁把原始堆栈发给前端
    assert "Traceback" not in body
    assert "RuntimeError" not in body


# ---------------------------------------------------------------------------
# 场景 4：开关默认关闭 -> 携带 X-Chaos-Mode 也不注入，主流程不受影响
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("path", _STREAM_PATHS)
def test_chaos_disabled_by_default(monkeypatch, path, auth_headers):
    monkeypatch.delenv("ENABLE_FAULT_INJECTION", raising=False)
    # 漏洞定位返回 None -> 正常主流程应返回 404 JSON（而非被注入的 500）
    monkeypatch.setattr("app.api.triage.fetch_vuln", lambda *a, **k: None)
    client = TestClient(app, headers=auth_headers)
    resp = client.post(
        path,
        json={"scan_id": "scan-day9-chaos", "cve_id": ZERO_DAY_CVE},
        headers={"X-Chaos-Mode": "http_500"},
    )
    assert resp.status_code == 404
    assert "CHAOS_HTTP_500" not in resp.text
    assert "Simulated internal server error" not in resp.text

    # 显式 "false" 同样不注入
    monkeypatch.setenv("ENABLE_FAULT_INJECTION", "false")
    resp2 = client.post(
        path,
        json={"scan_id": "scan-day9-chaos", "cve_id": ZERO_DAY_CVE},
        headers={"X-Chaos-Mode": "mid_stream_error"},
    )
    assert resp2.status_code == 404


# ---------------------------------------------------------------------------
# 场景 5（补充）：真实 PG 落库验证 0-day 降级经 SSE 下发且零建单
# ---------------------------------------------------------------------------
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
def zero_day_seeded(db_conn):
    suffix = uuid.uuid4().hex[:8]
    pkg = f"day9-zero-day-{suffix}"
    scan_id = f"scan-day9-{suffix}"
    parent_id = db_conn.execute(
        "INSERT INTO compliance_parents (doc_name, section_title, content_md, is_table, page_num, bbox) "
        "VALUES (%s, %s, %s, false, 1, %s) RETURNING id",
        ("Day9测试规范（模拟）", "3.2 处置规则",
         "CRITICAL 级漏洞须立即处置；无官方修复版本时须人工研判缓解措施。",
         json.dumps([0.0, 0.0, 1.0, 1.0])),
    ).fetchone()[0]
    vuln_id = db_conn.execute(
        "INSERT INTO sbom_vulns (scan_id, cve_id, pkg_name, installed_version, fixed_version, "
        "severity, pkg_path, dep_scope, raw_json) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (scan_id, ZERO_DAY_CVE, pkg, "1.0.0", None, "CRITICAL", "package.json", "runtime_direct",
         json.dumps({"PkgIdentifier": {"PURL": f"pkg:npm/{pkg}@1.0.0"}})),
    ).fetchone()[0]
    # 刻意不向 pkg_registry_index 插入任何版本：0-day 无安全修复版本
    yield SimpleNamespace(pkg=pkg, scan_id=scan_id, parent_id=parent_id, vuln_id=vuln_id)
    db_conn.execute("DELETE FROM vuln_tickets WHERE package_name = %s", (pkg,))
    db_conn.execute("DELETE FROM hitl_approvals WHERE package_name = %s", (pkg,))
    db_conn.execute("DELETE FROM sbom_vulns WHERE id = %s", (vuln_id,))
    db_conn.execute("DELETE FROM compliance_parents WHERE id = %s", (parent_id,))


def test_zero_day_structured_stream_writes_no_tickets(
    db_conn, zero_day_seeded, monkeypatch, caplog, auth_headers
):
    seeded = zero_day_seeded
    versions = [f"9.9.{i}" for i in range(4)]
    mock_openai = MagicMock(spec=OpenAI)
    mock_openai.chat.completions.create.side_effect = [
        _chat_response({
            "cve_id": ZERO_DAY_CVE, "pkg_name": seeded.pkg, "action": "upgrade",
            "recommended_version": v, "confidence": 0.9,
            "rationale": "CRITICAL 级 0-day 漏洞，建议升级至最新修复版本。",
            "source_parent_ids": [seeded.parent_id],
        })
        for v in versions
    ]
    client_obj = instructor.from_openai(mock_openai, mode=instructor.Mode.JSON)
    monkeypatch.setattr(structured_triage, "_build_client", lambda: client_obj)
    monkeypatch.setenv("LLM_MODEL", "test-model")
    monkeypatch.setattr(triage_guardrail, "get_embedding_client", _embedding_mock)
    monkeypatch.setattr(
        triage_guardrail, "retrieve_citations",
        lambda vec, k, scope=None: [_citation(seeded.parent_id)],
    )

    client = TestClient(app, headers=auth_headers)
    with caplog.at_level(logging.WARNING):
        with client.stream(
            "POST", "/api/v1/triage/structured-stream",
            json={"scan_id": seeded.scan_id, "cve_id": ZERO_DAY_CVE},
        ) as resp:
            assert resp.status_code == 200
            body = "".join(resp.iter_text())

    events = _parse_sse(body)
    names = [ev for ev, _ in events]
    by_name = dict(events)
    tr = by_name["triage_result"]
    assert tr["result"]["action"] == "manual_review"
    assert tr["result"]["recommended_version"] is None
    assert tr["degraded"] is True
    assert tr["guardrail"] == "retry_exhausted"
    assert tr["retry_count"] == 3
    # 闭环契约：manual_review 降级统一进人工门禁（pending 挂起，绝不建单）
    assert "hitl_pending" in names
    assert by_name["done"]["hitl_required"] is True
    assert by_name["hitl_pending"]["trigger_reason"] == "manual_review_requires_approval"
    assert names[-1] == "done"
    assert '"attempt": "1/3"' in caplog.text
    assert "GUARDRAIL_RETRY_EXHAUSTED" in caplog.text

    # 数据库硬断言：仅 1 条 pending 挂起，vuln_tickets 零写入（红线不变）
    approvals = db_conn.execute(
        "SELECT count(*) FROM hitl_approvals WHERE package_name = %s", (seeded.pkg,)
    ).fetchone()[0]
    tickets = db_conn.execute(
        "SELECT count(*) FROM vuln_tickets WHERE package_name = %s", (seeded.pkg,)
    ).fetchone()[0]
    assert approvals == 1
    assert tickets == 0
