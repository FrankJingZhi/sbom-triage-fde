"""Day 16：批量异步研判单测（Celery eager + mock 替身，零 LLM Token / 零真实 Redis）。

覆盖：
  1. mock 模式 12 条批量：dev_only 去噪 >= 2、畸形 CVE 单条隔离 failed=1、
     整批 COMPLETED，进度逐条写入且最终 COMPLETED/done；
  2. real 模式链路 wiring：tenant_id/role 重建 AccessScope（非全局）、
     fetch_vuln / run_guarded_triage 收到该 scope；库内 dev_only 去噪
     跳过 LLM；HITL 命中仅写 hitl_approvals(pending)（create_pending_approval）；
  3. 投递接口：401（无 Token）、403（伪造 tenant_id）、202 契约与
     delay 透传 JWT 的 tenant_id/role；
  4. 进度查询：跨租户 403（Day 17 升级，原 404）、本租户 200 合并 Celery 状态、
     进度过期后 result_extended kwargs 兜底归属校验、归属未知 fail-closed 404；
  5. /health 轻量：DB engine.connect 被禁用时仍 200 {"status":"ok"}；
  6. 进度 Key/TTL 契约：sbom:batch:{task_id}:progress，TTL 3600。

运行方式（仓库根目录）：
    uv --project backend run pytest backend/tests/test_day16_batch_triage.py -v
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.api import batch_triage as batch_api
from app.main import app
from app.schemas.triage import VulnTriageResult
from app.services import batch_progress
from app.services.triage_guardrail import GuardedTriageOutcome
from app.tasks import sbom_triage as task_mod


@pytest.fixture()
def client() -> TestClient:
    return TestClient(app)


def _mk_item(cve="CVE-2021-44906", pkg="minimist", scope="runtime_direct", **extra):
    data = {
        "scan_id": "scan-day16-test",
        "cve_id": cve,
        "pkg_name": pkg,
        "installed_version": "1.2.5",
        "fixed_version": "1.2.6",
        "severity": "HIGH",
        "dep_scope": scope,
    }
    data.update(extra)
    return data


def _batch_items() -> list[dict]:
    items = [_mk_item(cve=f"CVE-2021-{40000 + i}") for i in range(9)]
    items += [
        _mk_item(cve="CVE-2021-3807", pkg="ansi-regex", scope="dev_only"),
        _mk_item(cve="CVE-2022-25881", pkg="http-cache-semantics", scope="dev_only"),
        _mk_item(cve="INVALID-CVE", pkg="broken-package"),
    ]
    return items


@pytest.fixture()
def progress_writes(monkeypatch) -> list[dict]:
    """截获任务模块的进度写入（不触真实 Redis）。"""
    writes: list[dict] = []

    def _capture(task_id, **payload):
        writes.append({"task_id": task_id, **payload})
        return payload

    monkeypatch.setattr(task_mod, "write_progress", _capture)
    return writes


# --- 1. mock 模式：去噪 / 单条隔离 / 进度契约 --------------------------------


def test_mock_batch_isolation_and_progress(progress_writes):
    result = task_mod.triage_sbom_batch_task.apply(
        kwargs={
            "batch_id": "batch-test-mock",
            "vuln_items": _batch_items(),
            "tenant_id": "tenant_a",
            "role": "dev_team_a",
            "mode": "mock",
            "item_delay_ms": 0,
        }
    )
    summary = result.get()
    assert summary["status"] == "COMPLETED"
    assert summary["total"] == summary["processed"] == 12
    assert summary["skipped_dev_only"] == 2
    assert summary["failed"] == 1
    assert summary["succeeded"] == 9
    # 单条隔离：畸形 CVE 进 errors，标记 manual_review/failed，整批不炸
    assert len(summary["errors"]) == 1
    err = summary["errors"][0]
    assert err["cve_id"] == "INVALID-CVE"
    assert err["status"] == "failed" and err["action"] == "manual_review"
    assert "非法 CVE" in err["error"]
    # dev_only 去噪红线：绝不调用 LLM
    for record in summary["results"]:
        if record["status"] == "skipped_dev_only":
            assert record["llm_called"] is False
            assert record["triage_result"]["action"] == "manual_review"
    # 进度：起跑 RUNNING + 每条 1 次 + 最终 COMPLETED/done
    assert len(progress_writes) == 12 + 2
    assert progress_writes[0]["status"] == "RUNNING"
    final = progress_writes[-1]
    assert final["status"] == "COMPLETED" and final["stage"] == "done"
    assert final["processed"] == 12 and final["tenant_id"] == "tenant_a"
    assert [w["processed"] for w in progress_writes[1:-1]] == list(range(1, 13))


def test_mock_simulate_error_isolated(progress_writes):
    items = [_mk_item(), _mk_item(simulate_error=True), _mk_item()]
    summary = task_mod.triage_sbom_batch_task.apply(
        kwargs={
            "batch_id": "batch-sim-err",
            "vuln_items": items,
            "tenant_id": "tenant_a",
            "role": "dev_team_a",
            "mode": "mock",
        }
    ).get()
    assert summary["failed"] == 1 and summary["succeeded"] == 2
    assert "模拟异常" in summary["errors"][0]["error"]


def test_invalid_task_params_rejected(progress_writes):
    for bad_kwargs in (
        {"mode": "chaos"},
        {"vuln_items": []},
        {"vuln_items": "not-a-list"},
    ):
        kwargs = {
            "batch_id": "b", "vuln_items": [_mk_item()],
            "tenant_id": "tenant_a", "role": "dev_team_a", "mode": "mock",
        }
        kwargs.update(bad_kwargs)
        result = task_mod.triage_sbom_batch_task.apply(kwargs=kwargs)
        with pytest.raises(ValueError):
            result.get()


# --- 2. real 模式 wiring：scope 透传 / dev_only 复核 / HITL 落库 --------------


class _FakeSession:
    def __init__(self):
        self.committed = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def commit(self):
        self.committed = True


def test_real_mode_scope_and_hitl(monkeypatch, progress_writes):
    sessions: list[_FakeSession] = []
    monkeypatch.setattr(
        task_mod, "SessionLocal", lambda: sessions.append(_FakeSession()) or sessions[-1]
    )
    seen: dict = {}

    # 模拟库内行：cve -> (pkg, dep_scope)，fetch 按请求回显（与真实定位一致）
    db_rows = {
        "CVE-2021-44906": ("minimist", "runtime_direct"),
        "CVE-2021-3807": ("ansi-regex", "dev_only"),
        "CVE-2099-00001": ("ghost-pkg", "runtime_transitive"),
    }

    def _fake_fetch(db, scan_id, cve_id, vuln_id, scope):
        seen["fetch_scope"] = scope
        pkg, dep_scope = db_rows[cve_id]
        vuln = _mk_item(cve=cve_id, pkg=pkg, scope=dep_scope)
        vuln["id"] = 101
        return vuln

    monkeypatch.setattr(task_mod, "fetch_vuln", _fake_fetch)

    upgrade_result = VulnTriageResult.model_validate(
        {
            "cve_id": "CVE-2021-44906", "pkg_name": "minimist",
            "action": "upgrade", "recommended_version": "1.2.6",
            "confidence": 0.9, "rationale": "依据 SLA 条款须升级至官方修复版本。",
            "source_parent_ids": [1],
        }
    )

    def _fake_guarded(db, vuln, question=None, top_k=5, *, scope=None, **kw):
        seen["guarded_scope"] = scope
        return GuardedTriageOutcome(
            result=upgrade_result.model_copy(update={"cve_id": vuln["cve_id"]}),
            llm_called=True, max_similarity=0.8, citations=[],
        )

    monkeypatch.setattr(task_mod, "run_guarded_triage", _fake_guarded)
    captured_approval: dict = {}

    def _fake_dispatch(db, *, triage_result, vuln_meta, similarity_score,
                       proposal, scope=None, **kw):
        # 统一双轨分流器替身：HIGH upgrade 必进人工门禁（与真实规则一致）
        from app.services.triage_dispatcher import hitl_trigger_reason
        reason = hitl_trigger_reason(
            triage_result.action, vuln_meta.get("severity"), similarity_score, True
        )
        assert reason is not None, "HIGH upgrade 必须进人工门禁"
        captured_approval.update(
            trigger_reason=reason, proposal=proposal,
            package_name=triage_result.pkg_name,
        )
        return {"outcome": "pending_approval",
                "approval_id": "approval-uuid-test", "trigger_reason": reason}

    monkeypatch.setattr(task_mod, "dispatch_triage_outcome", _fake_dispatch)

    items = [
        _mk_item(),  # HIGH upgrade -> HITL pending 落库
        _mk_item(cve="CVE-2021-3807", pkg="ansi-regex", scope="dev_only"),
        _mk_item(cve="CVE-2099-00001", pkg="ghost-pkg"),  # fetch 命中 -> 正常
    ]
    summary = task_mod.triage_sbom_batch_task.apply(
        kwargs={
            "batch_id": "batch-real", "vuln_items": items,
            "tenant_id": "tenant_a", "role": "dev_team_a", "mode": "real",
        }
    ).get()

    # scope 由 JWT 身份重建：非全局、租户限定 shared+tenant_a、无 internal_0day
    for key in ("fetch_scope", "guarded_scope"):
        scope = seen[key]
        assert scope.is_global_auditor is False
        assert scope.allowed_tenants == ("shared", "tenant_a")
        assert "internal_0day" not in scope.allowed_classifications
    assert summary["skipped_dev_only"] == 1 and summary["failed"] == 0
    hitl_records = [r for r in summary["results"] if r.get("hitl_required")]
    assert len(hitl_records) == 2  # 两条 HIGH upgrade 均须 HITL
    assert hitl_records[0]["approval_id"] == "approval-uuid-test"
    assert captured_approval["trigger_reason"] == "high_risk_upgrade_requires_approval"
    assert captured_approval["proposal"]["source"] == "celery_batch"
    assert any(s.committed for s in sessions)  # 仅 pending 入库后提交
    # 闭环升级：双轨计数进 summary 与最终进度
    assert summary["pending_approval_count"] == 2
    assert summary["auto_ticketed_count"] == 0
    assert progress_writes[-1]["pending_approval_count"] == 2
    assert progress_writes[-1]["auto_ticketed_count"] == 0


def test_real_mode_out_of_scope_vuln_isolated(monkeypatch, progress_writes):
    monkeypatch.setattr(task_mod, "SessionLocal", lambda: _FakeSession())
    monkeypatch.setattr(task_mod, "fetch_vuln", lambda *a, **k: None)
    summary = task_mod.triage_sbom_batch_task.apply(
        kwargs={
            "batch_id": "batch-oos", "vuln_items": [_mk_item(), _mk_item()],
            "tenant_id": "tenant_a", "role": "dev_team_a", "mode": "real",
        }
    ).get()
    # 越权/不可见条目：单条隔离 failed，绝不整批崩溃
    assert summary["failed"] == 2 and summary["succeeded"] == 0
    assert all("未找到" in e["error"] for e in summary["errors"])


def test_rebuild_scope_roles():
    dev = task_mod._rebuild_scope("tenant_a", "dev_team_a")
    assert dev.allowed_tenants == ("shared", "tenant_a")
    sec = task_mod._rebuild_scope("tenant_sec", "sec_auditor")
    assert sec.is_global_auditor and sec.allowed_tenants is None


# --- 3. 投递接口：鉴权 / 防伪造 / 202 契约 -----------------------------------


def test_submit_requires_auth(client):
    resp = client.post("/api/triage/batch", json={"vuln_items": [_mk_item()]})
    assert resp.status_code == 401


def test_submit_rejects_forged_tenant(client, dev_token):
    resp = client.post(
        "/api/triage/batch",
        json={"vuln_items": [_mk_item()], "tenant_id": "sec_audit"},
        headers={"Authorization": f"Bearer {dev_token}"},
    )
    assert resp.status_code == 403


def test_submit_202_and_delay_context(client, dev_token, monkeypatch):
    captured: dict = {}

    def _fake_delay(**kwargs):
        captured.update(kwargs)
        return SimpleNamespace(id="task-202-test")

    monkeypatch.setattr(task_mod.triage_sbom_batch_task, "delay", _fake_delay)
    monkeypatch.setattr(batch_api, "write_progress", lambda *a, **k: None)
    resp = client.post(
        "/api/triage/batch",
        json={"vuln_items": [_mk_item()], "mode": "mock", "item_delay_ms": 10},
        headers={"Authorization": f"Bearer {dev_token}"},
    )
    assert resp.status_code == 202
    body = resp.json()
    assert body["task_id"] == "task-202-test"
    assert body["status"] == "QUEUED" and body["batch_id"]
    # tenant_id/role 只来自验签 JWT，显式透传 Worker
    assert captured["tenant_id"] == "tenant_a"
    assert captured["role"] == "dev_team_a"
    assert captured["mode"] == "mock" and captured["item_delay_ms"] == 10


# --- 4. 进度查询：租户归属 / 合并状态 / fail-closed ---------------------------


def _progress_payload(tenant="tenant_a", status="RUNNING"):
    return {
        "task_id": "task-x", "batch_id": "batch-x", "tenant_id": tenant,
        "status": status, "stage": "triaging", "total": 12, "processed": 5,
        "succeeded": 4, "skipped_dev_only": 1, "failed": 0,
        "updated_at": "2026-12-15T12:00:00.000+08:00",
    }


def test_status_cross_tenant_403(client, dev_token, monkeypatch):
    monkeypatch.setattr(batch_api, "read_progress", lambda tid: _progress_payload("tenant_other"))
    monkeypatch.setattr(batch_api, "_get_task_meta", lambda tid: {"status": "STARTED"})
    resp = client.get(
        "/api/triage/tasks/task-x", headers={"Authorization": f"Bearer {dev_token}"}
    )
    assert resp.status_code == 403  # Day 17：跨租户明确 403（sec_auditor 全局审计例外）


def test_status_own_tenant_merged(client, dev_token, monkeypatch):
    monkeypatch.setattr(batch_api, "read_progress", lambda tid: _progress_payload())
    monkeypatch.setattr(batch_api, "_get_task_meta", lambda tid: {"status": "STARTED"})
    resp = client.get(
        "/api/triage/tasks/task-x", headers={"Authorization": f"Bearer {dev_token}"}
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "RUNNING" and body["celery_status"] == "STARTED"
    assert body["progress"]["processed"] == 5 and body["batch_id"] == "batch-x"


def test_status_expired_progress_kwargs_fallback(client, dev_token, sec_token, monkeypatch):
    monkeypatch.setattr(batch_api, "read_progress", lambda tid: None)
    summary = {"batch_id": "batch-x", "total": 12, "succeeded": 9}
    monkeypatch.setattr(
        batch_api, "_get_task_meta",
        lambda tid: {
            "status": "SUCCESS", "result": summary,
            "kwargs": {"tenant_id": "tenant_a"},
        },
    )
    resp = client.get(
        "/api/triage/tasks/task-x", headers={"Authorization": f"Bearer {dev_token}"}
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "COMPLETED"
    assert resp.json()["result"]["succeeded"] == 9
    # sec_auditor 全局审计视角可跨租户查看
    resp_sec = client.get(
        "/api/triage/tasks/task-x", headers={"Authorization": f"Bearer {sec_token}"}
    )
    assert resp_sec.status_code == 200


def test_status_unknown_task_fail_closed(client, dev_token, monkeypatch):
    monkeypatch.setattr(batch_api, "read_progress", lambda tid: None)
    monkeypatch.setattr(batch_api, "_get_task_meta", lambda tid: {"status": "PENDING"})
    resp = client.get(
        "/api/triage/tasks/nope", headers={"Authorization": f"Bearer {dev_token}"}
    )
    assert resp.status_code == 404


def test_status_requires_auth(client):
    assert client.get("/api/triage/tasks/task-x").status_code == 401


# --- 5. /health 轻量红线 ------------------------------------------------------


def test_health_no_db_dependency(client, monkeypatch):
    from app.db import session as session_mod

    def _boom(*a, **k):
        raise AssertionError("/health 绝不允许触碰数据库")

    monkeypatch.setattr(session_mod.engine, "connect", _boom)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


# --- 6. 进度 Key/TTL 契约 -----------------------------------------------------


def test_progress_key_and_ttl(monkeypatch):
    calls: dict = {}

    class _StubRedis:
        def setex(self, key, ttl, value):
            calls.update(key=key, ttl=ttl, value=json.loads(value))

        def set(self, key, value, ex=None, nx=None):
            calls.update(key=key, ttl=ex, nx=nx, value=json.loads(value))

    monkeypatch.setattr(batch_progress, "get_redis", lambda: _StubRedis())
    batch_progress.write_progress(
        "task-ttl", batch_id="b", tenant_id="tenant_a", status="RUNNING",
        stage="triaging", total=12, processed=1, succeeded=1,
        skipped_dev_only=0, failed=0,
    )
    assert calls["key"] == "sbom:batch:task-ttl:progress"
    assert calls["ttl"] == 3600
    assert calls["value"]["tenant_id"] == "tenant_a"
    assert set(calls["value"]) == {
        "task_id", "batch_id", "tenant_id", "status", "stage", "total",
        "processed", "succeeded", "skipped_dev_only", "failed", "updated_at",
    }
    batch_progress.write_progress(
        "task-ttl", batch_id="b", tenant_id="tenant_a", status="PENDING",
        stage="denoising", total=12, processed=0, succeeded=0,
        skipped_dev_only=0, failed=0, only_if_absent=True,
    )
    assert calls["nx"] is True  # PENDING 占位不覆盖 Worker 已写进度
