"""Day 25：GET /api/metrics/summary 鉴权、零除与多租户对账测试。

落库用例使用独立 day25 前缀并在 finally 清理，绝不清空既有开发数据；
空聚合夹具用于稳定验证空库零除语义（与 Day 22 空导出测试同思路）。
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import psycopg
import pytest
from dotenv import load_dotenv
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)

from app.access import resolve_access_scope  # noqa: E402
from app.auth import CurrentUser, create_access_token  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.services.metrics import get_metrics_summary  # noqa: E402

DEV_TENANT = "team_a"
SEC_TENANT = "sec_audit"


def _dsn() -> str:
    return settings.database_url.replace("postgresql+psycopg://", "postgresql://")


def _client(token: str) -> TestClient:
    return TestClient(app, headers={"Authorization": f"Bearer {token}"})


@pytest.fixture()
def team_a_token() -> str:
    return create_access_token(CurrentUser(
        username="dev_team_a",
        tenant_id=DEV_TENANT,
        role="dev_team_a",
        allowed_classifications=["public", "internal_dev"],
    ))


@pytest.fixture(scope="module")
def db_conn():
    try:
        conn = psycopg.connect(_dsn(), connect_timeout=5, autocommit=True)
    except psycopg.OperationalError as exc:
        pytest.skip(f"PostgreSQL 不可达，跳过落库测试：{exc}")
    conn.execute((BACKEND_DIR / "db" / "init.sql").read_text(encoding="utf-8"))
    yield conn
    conn.close()


def test_metrics_requires_auth_401():
    response = TestClient(app).get("/api/metrics/summary")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("query", [
    "tenant_id=sec_audit",
    "classification=internal_0day",
])
def test_metrics_rejects_forged_scope_403(query: str, team_a_token: str):
    response = _client(team_a_token).get("/api/metrics/summary?" + query)
    assert response.status_code == 403, response.text


_ZERO_AGGREGATE_ROW = {
    "total_vulns": 0,
    "dev_only_count": 0,
    "runtime_direct_count": 0,
    "runtime_transitive_count": 0,
    "unknown_scope_count": 0,
    "total_approvals": 0,
    "pending_count": 0,
    "approved_count": 0,
    "rejected_count": 0,
    "proposed_upgrade_count": 0,
    "proposed_exempt_vex_count": 0,
    "proposed_manual_review_count": 0,
    "total_tickets": 0,
    "auto_approved_count": 0,
    "human_approved_count": 0,
    "ticket_upgrade_count": 0,
    "ticket_exempt_vex_count": 0,
    "ticket_mitigate_count": 0,
    "total_feedbacks": 0,
    "corrected_ticket_count": 0,
    "stream_feedback_count": 0,
    "expected_upgrade_count": 0,
    "expected_exempt_vex_count": 0,
    "expected_mitigate_count": 0,
    "expected_manual_review_count": 0,
}


class _EmptyAggregateResult:
    def mappings(self):
        return self

    def first(self):
        return dict(_ZERO_AGGREGATE_ROW)

    def all(self):
        return []


class _EmptyAggregateDB:
    """四张空表的 COUNT 聚合均返回全零行，流向分组返回空集。"""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def execute(self, clause: Any, params: dict[str, Any]):
        self.calls.append((str(clause), params))
        return _EmptyAggregateResult()


def test_empty_database_all_rates_are_zero():
    user = CurrentUser(
        username="dev_team_a",
        tenant_id=DEV_TENANT,
        role="dev_team_a",
        allowed_classifications=["public", "internal_dev"],
    )
    db = _EmptyAggregateDB()
    summary = get_metrics_summary(db, resolve_access_scope(user))  # type: ignore[arg-type]

    assert summary.sbom.denoise_rate == 0.0
    assert summary.hitl.resolution_rate == 0.0
    assert summary.tickets.auto_approval_rate == 0.0
    assert summary.feedbacks.ticket_misjudgment_rate == 0.0
    assert summary.feedbacks.top_correction_flows == []
    assert summary.sbom.total_vulns == 0
    assert summary.hitl.total_approvals == 0
    assert summary.tickets.total_tickets == 0
    assert summary.feedbacks.total_feedbacks == 0
    parsed = datetime.fromisoformat(summary.generated_at.replace("Z", "+00:00"))
    assert parsed.utcoffset().total_seconds() == 0
    assert len(db.calls) == 5  # 四表聚合 + 一个同范围误判流向分组查询
    assert all("classification = ANY(:allowed_classifications)" in sql
               for sql, _ in db.calls if "FROM sbom_vulns" in sql)


@pytest.fixture()
def seeded(db_conn, team_a_token: str, sec_token: str):
    """三类租户/密级数据，含自动/人工工单、重复纠错与流式纠错。"""
    suffix = uuid.uuid4().hex[:10]
    prefix = f"day25-{suffix}"
    dev_before = _client(team_a_token).get("/api/metrics/summary").json()
    sec_before = _client(sec_token).get("/api/metrics/summary").json()

    def vuln(key: str, tenant: str, classification: str, dep_scope: str | None) -> int:
        return db_conn.execute(
            "INSERT INTO sbom_vulns "
            "(scan_id, cve_id, pkg_name, installed_version, fixed_version, severity, "
            " pkg_path, dep_scope, raw_json, tenant_id, classification) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
            (
                f"{prefix}-scan-{key}", "CVE-2025-25025", f"{prefix}-pkg-{key}",
                "1.0.0", "2.0.0", "HIGH", "package.json", dep_scope,
                json.dumps({}), tenant, classification,
            ),
        ).fetchone()[0]

    def approval(
        key: str, vuln_id: int, tenant: str, classification: str,
        action: str, status: str,
    ) -> str:
        approval_id = f"{prefix}-approval-{key}"
        scan_id = db_conn.execute(
            "SELECT scan_id FROM sbom_vulns WHERE id = %s", (vuln_id,)
        ).fetchone()[0]
        db_conn.execute(
            "INSERT INTO hitl_approvals "
            "(id, cve_id, package_name, severity, proposed_action, "
            " proposed_fixed_version, trigger_reason, proposal_json, status, "
            " reviewer, tenant_id, classification, vuln_id) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,CAST(%s AS jsonb),%s,%s,%s,%s,%s)",
            (
                approval_id, "CVE-2025-25025", f"{prefix}-pkg-{key}", "HIGH", action,
                "2.0.0", "manual_review_requires_approval",
                json.dumps({"vuln_meta": {"id": vuln_id, "scan_id": scan_id}}),
                status, "sec_auditor" if status != "pending" else None,
                tenant, classification, vuln_id,
            ),
        )
        return approval_id

    def ticket(
        key: str, vuln_id: int, tenant: str, classification: str,
        action: str, source: str, approval_id: str | None,
    ) -> int:
        return db_conn.execute(
            "INSERT INTO vuln_tickets "
            "(approval_id, cve_id, package_name, final_action, final_fixed_version, "
            " reviewer, approval_source, tenant_id, classification, vuln_id) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
            (
                approval_id, "CVE-2025-25025", f"{prefix}-pkg-{key}", action,
                "2.0.0", "sec_auditor", source, tenant, classification, vuln_id,
            ),
        ).fetchone()[0]

    def feedback(
        key: str, sample: int, vuln_id: int, ticket_id: int | None,
        tenant: str, classification: str, original: str, expected: str, source: str,
    ) -> int:
        return db_conn.execute(
            "INSERT INTO triage_feedbacks "
            "(ticket_id, vuln_id, cve_id, package_name, original_action, "
            " expected_action, approval_source, reason, submitted_by, "
            " tenant_id, classification) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
            (
                ticket_id, vuln_id, "CVE-2025-25025", f"{prefix}-pkg-{key}",
                original, expected, source, f"Day 25 对账纠错样本 {sample}",
                "dev_team_a" if tenant == DEV_TENANT else "sec_auditor",
                tenant, classification,
            ),
        ).fetchone()[0]

    try:
        shared_runtime = vuln("shared-runtime", "shared", "public", "runtime_direct")
        shared_dev = vuln("shared-dev", "shared", "public", "dev_only")
        team = vuln("team", DEV_TENANT, "internal_dev", "runtime_transitive")
        sec = vuln("sec", SEC_TENANT, "internal_0day", None)

        shared_pending = approval(
            "shared-runtime", shared_runtime, "shared", "public", "upgrade", "pending"
        )
        team_approved = approval(
            "team", team, DEV_TENANT, "internal_dev", "exempt_vex", "approved"
        )
        sec_rejected = approval(
            "sec-rejected", sec, SEC_TENANT, "internal_0day", "manual_review", "rejected"
        )
        sec_approved = approval(
            "sec", sec, SEC_TENANT, "internal_0day", "exempt_vex", "approved"
        )

        shared_auto_ticket = ticket(
            "shared-runtime", shared_runtime, "shared", "public",
            "upgrade", "auto_approved", None,
        )
        team_human_ticket = ticket(
            "team", team, DEV_TENANT, "internal_dev",
            "exempt_vex", "human_approved", team_approved,
        )
        sec_human_ticket = ticket(
            "sec", sec, SEC_TENANT, "internal_0day",
            "mitigate", "human_approved", sec_approved,
        )

        # 同一自动工单重复纠错两次：corrected_ticket_count 只能贡献 1。
        feedback("shared-runtime", 1, shared_runtime, shared_auto_ticket,
                 "shared", "public", "upgrade", "exempt_vex", "auto_approved")
        feedback("shared-runtime", 2, shared_runtime, shared_auto_ticket,
                 "shared", "public", "upgrade", "exempt_vex", "auto_approved")
        feedback("team", 3, team, team_human_ticket,
                 DEV_TENANT, "internal_dev", "exempt_vex", "mitigate", "human_approved")
        # 流式直接纠错不关联正式工单：只进入 stream_feedback_count，不进入分子。
        feedback("team", 4, team, None,
                 DEV_TENANT, "internal_dev", "manual_review", "upgrade", "triage_stream")
        feedback("sec", 5, sec, sec_human_ticket,
                 SEC_TENANT, "internal_0day", "mitigate", "upgrade", "human_approved")
        feedback("sec", 6, sec, None,
                 SEC_TENANT, "internal_0day", "upgrade", "manual_review", "triage_stream")

        yield SimpleNamespace(
            dev_before=dev_before,
            sec_before=sec_before,
            shared_dev=shared_dev,
            sec_vuln=sec,
            sec_approvals={sec_rejected, sec_approved},
            dev_approval_ids={shared_pending, team_approved},
            shared_auto_ticket=shared_auto_ticket,
            team_human_ticket=team_human_ticket,
            sec_human_ticket=sec_human_ticket,
        )
    finally:
        like = prefix + "%"
        db_conn.execute("DELETE FROM triage_feedbacks WHERE package_name LIKE %s", (like,))
        db_conn.execute("DELETE FROM vuln_tickets WHERE package_name LIKE %s", (like,))
        db_conn.execute("DELETE FROM hitl_approvals WHERE package_name LIKE %s", (like,))
        db_conn.execute("DELETE FROM sbom_vulns WHERE scan_id LIKE %s", (like,))


def _summary(client: TestClient) -> dict[str, Any]:
    response = client.get("/api/metrics/summary")
    assert response.status_code == 200, response.text
    return response.json()


def _assert_matches_four_lists(client: TestClient, metrics: dict[str, Any]) -> None:
    vulns = client.get("/api/vulns")
    approvals = client.get("/api/hitl/approvals?status=all")
    tickets = client.get("/api/tickets")
    feedbacks = client.get("/api/feedbacks")
    for response in (vulns, approvals, tickets, feedbacks):
        assert response.status_code == 200, response.text
    assert metrics["sbom"]["total_vulns"] == vulns.json()["total"]
    assert metrics["hitl"]["total_approvals"] == approvals.json()["total"]
    assert metrics["tickets"]["total_tickets"] == tickets.json()["total"]
    assert metrics["feedbacks"]["total_feedbacks"] == feedbacks.json()["total"]


def _flow_count(metrics: dict[str, Any], original: str, expected: str) -> int:
    return next((
        int(flow["count"])
        for flow in metrics["feedbacks"]["top_correction_flows"]
        if flow["original_action"] == original and flow["expected_action"] == expected
    ), 0)


def test_multi_tenant_metrics_reconcile_and_deduplicate(
    seeded, team_a_token: str, sec_token: str
):
    dev = _client(team_a_token)
    sec = _client(sec_token)
    dev_metrics = _summary(dev)
    sec_metrics = _summary(sec)

    # 四个总数与既有列表接口 100% 对账，而非另起一套宽松过滤。
    _assert_matches_four_lists(dev, dev_metrics)
    _assert_matches_four_lists(sec, sec_metrics)
    assert dev_metrics["scope"] == {
        "role": "dev_team_a", "tenant_id": DEV_TENANT, "is_global_auditor": False,
    }
    assert sec_metrics["scope"]["is_global_auditor"] is True

    dev_vulns = dev.get("/api/vulns").json()["items"]
    dev_approvals = dev.get("/api/hitl/approvals?status=all").json()["items"]
    dev_tickets = dev.get("/api/tickets").json()["items"]
    dev_feedbacks = dev.get("/api/feedbacks").json()["items"]
    assert seeded.sec_vuln not in {item["id"] for item in dev_vulns}
    assert not (seeded.sec_approvals & {item["id"] for item in dev_approvals})
    assert seeded.sec_human_ticket not in {item["id"] for item in dev_tickets}
    assert all(item["classification"] != "internal_0day" for item in dev_feedbacks)
    assert all(item["tenant_id"] in ("shared", DEV_TENANT) for item in dev_feedbacks)

    # 以插入前快照计算增量，避免开发库既有 shared/public 数据干扰断言。
    before = seeded.dev_before
    assert dev_metrics["sbom"]["total_vulns"] - before["sbom"]["total_vulns"] == 3
    assert dev_metrics["sbom"]["dev_only_count"] - before["sbom"]["dev_only_count"] == 1
    assert dev_metrics["sbom"]["unknown_scope_count"] - before["sbom"]["unknown_scope_count"] == 0
    assert dev_metrics["hitl"]["total_approvals"] - before["hitl"]["total_approvals"] == 2
    assert dev_metrics["tickets"]["total_tickets"] - before["tickets"]["total_tickets"] == 2
    assert dev_metrics["feedbacks"]["total_feedbacks"] - before["feedbacks"]["total_feedbacks"] == 4
    assert dev_metrics["feedbacks"]["stream_feedback_count"] - before["feedbacks"]["stream_feedback_count"] == 1
    assert dev_metrics["feedbacks"]["corrected_ticket_count"] - before["feedbacks"]["corrected_ticket_count"] == 2
    # 同一工单的两条重复纠错在流向中仍计 2 个样本，但去重纠错工单只增加 1。
    assert (
        _flow_count(dev_metrics, "upgrade", "exempt_vex")
        - _flow_count(before, "upgrade", "exempt_vex")
    ) == 2

    before = seeded.sec_before
    assert sec_metrics["sbom"]["total_vulns"] - before["sbom"]["total_vulns"] == 4
    assert sec_metrics["sbom"]["unknown_scope_count"] - before["sbom"]["unknown_scope_count"] == 1
    assert sec_metrics["hitl"]["total_approvals"] - before["hitl"]["total_approvals"] == 4
    assert sec_metrics["tickets"]["total_tickets"] - before["tickets"]["total_tickets"] == 3
    assert sec_metrics["feedbacks"]["total_feedbacks"] - before["feedbacks"]["total_feedbacks"] == 6
    assert sec_metrics["feedbacks"]["stream_feedback_count"] - before["feedbacks"]["stream_feedback_count"] == 2
    assert sec_metrics["feedbacks"]["corrected_ticket_count"] - before["feedbacks"]["corrected_ticket_count"] == 3

    # 4/6 条纠错样本中，重复工单与 stream 样本均不会额外推大去重分子。
    for metrics in (dev_metrics, sec_metrics):
        rate = metrics["feedbacks"]["ticket_misjudgment_rate"]
        assert 0.0 <= rate <= 1.0
        flows = metrics["feedbacks"]["top_correction_flows"]
        assert len(flows) <= 6
        assert [flow["count"] for flow in flows] == sorted(
            (flow["count"] for flow in flows), reverse=True
        )
