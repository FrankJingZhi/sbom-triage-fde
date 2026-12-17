"""Day 19：批量任务心跳超时判定 + 上传进度 UTC/tenant_id/TTL 契约 + 租户鉴权。

覆盖：
  1. write_upload_progress / write_progress 每次写入均带 tenant_id 与 UTC ISO-8601
     updated_at；上传 TTL=86400，Day16 TTL=3600；
  2. evaluate_staleness：非终态超阈值 -> is_stale/stale_seconds/stale_reason；
     终态不判 stale；缺失/非法 updated_at -> is_stale；BATCH_TASK_STALE_SECONDS 可配置；
  3. GET /api/triage/tasks/{task_id}：401 无 Token；跨租户 403；sec_auditor 跨租户 200；
     归属未知 404；非终态心跳超时显式 is_stale=true，不伪造成功；
  4. POST /api/triage/upload：202 + 初始 QUEUED 进度（tenant_id/updated_at/TTL 86400）；
     非法 UTF-8 / 损坏 JSON 400。

运行（仓库根目录，零真实 Redis / 零 LLM Token）：
    backend/.venv/bin/python -m pytest backend/tests/test_day19_batch_heartbeat.py -v
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.api import batch_triage as batch_api
from app.main import app
from app.services import batch_progress as bp
from app.tasks import sbom_triage as task_mod


@pytest.fixture()
def client() -> TestClient:
    return TestClient(app)


def _utc_iso(seconds_ago: float = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).isoformat(timespec="milliseconds")


def _progress_payload(tenant="tenant_a", status="RUNNING", *, updated_at=None, **extra):
    data = {
        "task_id": "task-x", "tenant_id": tenant, "filename": "sbom.json",
        "status": status, "stage": "triaging", "stage_label": "研判中",
        "percent": 50, "total": 10, "processed": 5,
        "dev_only_skipped": 0, "failed_count": 0, "errors": [],
        "updated_at": updated_at if updated_at is not None else _utc_iso(),
    }
    data.update(extra)
    return data


# --- 1. 写入契约：UTC updated_at + tenant_id + TTL ---------------------------


class _StubRedis:
    def __init__(self):
        self.calls: list[dict] = []

    def setex(self, key, ttl, value):
        self.calls.append({"op": "setex", "key": key, "ttl": ttl, "value": json.loads(value)})

    def set(self, key, value, ex=None, nx=None):
        self.calls.append({"op": "set", "key": key, "ttl": ex, "nx": nx, "value": json.loads(value)})


def test_upload_progress_utc_tenant_ttl(monkeypatch):
    stub = _StubRedis()
    monkeypatch.setattr(bp, "get_redis", lambda: stub)
    payload = bp.write_upload_progress(
        "task-ttl", tenant_id="tenant_a", filename="a.json",
        status="QUEUED", stage="queued", percent=0,
    )
    call = stub.calls[-1]
    assert call["key"] == "sbom:batch:task-ttl:progress"
    assert call["ttl"] == 86400
    assert call["value"]["tenant_id"] == "tenant_a"
    ts = call["value"]["updated_at"]
    dt = datetime.fromisoformat(ts)
    assert dt.utcoffset() == timedelta(0), "updated_at 必须是 UTC（+00:00）"
    assert payload["updated_at"] == ts
    assert "T" in ts and ("+00:00" in ts or ts.endswith("Z"))


def test_batch_progress_utc_tenant_ttl(monkeypatch):
    stub = _StubRedis()
    monkeypatch.setattr(bp, "get_redis", lambda: stub)
    bp.write_progress(
        "task-b", batch_id="b", tenant_id="tenant_sec", status="RUNNING",
        stage="triaging", total=3, processed=1, succeeded=1,
        skipped_dev_only=0, failed=0,
    )
    call = stub.calls[-1]
    assert call["ttl"] == 3600
    assert call["value"]["tenant_id"] == "tenant_sec"
    assert datetime.fromisoformat(call["value"]["updated_at"]).utcoffset() == timedelta(0)


def test_worker_per_item_heartbeat(monkeypatch):
    """Worker 每处理完 1 条写进度：均含 tenant_id 与可解析 UTC updated_at。"""
    writes: list[dict] = []
    real_write = bp.write_upload_progress

    def _capture(task_id, **kw):
        payload = real_write(task_id, **kw)
        writes.append(payload)
        return payload

    stub = _StubRedis()
    monkeypatch.setattr(bp, "get_redis", lambda: stub)
    monkeypatch.setattr(task_mod, "write_upload_progress", _capture)
    monkeypatch.setattr(task_mod, "read_progress", lambda tid: {
        "filename": "x.json", "role": "dev_team_a", "triage_mode": "mock", "item_delay_ms": 0,
    })

    # 构造最小 Trivy 报告（2 条 runtime_direct + 1 条 dev_only）
    report = {
        "Results": [{
            "Target": "app",
            "Packages": [
                {"ID": "lodash@4.17.20", "Name": "lodash", "Version": "4.17.20", "Relationship": "direct"},
                {"ID": "minimist@1.2.5", "Name": "minimist", "Version": "1.2.5", "Relationship": "direct"},
                {"ID": "jest@29.0.0", "Name": "jest", "Version": "29.0.0", "Dev": True},
            ],
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "InstalledVersion": "4.17.20", "Severity": "HIGH", "FixedVersion": "4.17.21"},
                {"VulnerabilityID": "CVE-2021-44906", "PkgName": "minimist", "InstalledVersion": "1.2.5", "Severity": "CRITICAL", "FixedVersion": "1.2.6"},
                {"VulnerabilityID": "CVE-2022-00001", "PkgName": "jest", "InstalledVersion": "29.0.0", "Severity": "LOW"},
            ],
        }]
    }
    import tempfile
    from pathlib import Path
    fp = Path(tempfile.mktemp(suffix=".json"))
    fp.write_text(json.dumps(report), encoding="utf-8")

    # 替身 DB：避免真实 PostgreSQL；入库 SQL 返回自增 id
    class _FakeResult:
        def __init__(self, n): self.n = n
        def scalar_one(self): return self.n

    class _FakeSession:
        def __init__(self): self.n = 0
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def begin(self): return self
        def execute(self, sql, params=None):
            self.n += 1
            return _FakeResult(self.n)

    monkeypatch.setattr(task_mod, "SessionLocal", lambda: _FakeSession())
    try:
        result = task_mod.triage_sbom_upload_task.apply(kwargs={
            "task_id": "task-hb", "file_path": str(fp), "tenant_id": "tenant_a",
        })
        summary = result.get()
    finally:
        fp.unlink(missing_ok=True)

    assert summary["status"] == "COMPLETED"
    assert len(writes) >= 4  # parsing/denoising/triaging/completed + 每条
    for w in writes:
        assert w["tenant_id"] == "tenant_a"
        assert datetime.fromisoformat(w["updated_at"]).utcoffset() == timedelta(0)
    # 每条处理后 processed 递增
    processed_seq = [w["processed"] for w in writes if w["stage"] == "triaging"]
    assert processed_seq == sorted(processed_seq)
    assert processed_seq[-1] == summary["processed"]


# --- 2. evaluate_staleness 纯函数 -------------------------------------------


def test_stale_non_terminal_over_threshold(monkeypatch):
    monkeypatch.setenv("BATCH_TASK_STALE_SECONDS", "90")
    old = _utc_iso(seconds_ago=120)
    for status in ("QUEUED", "PENDING", "RUNNING", "queued", "pending", "processing", "running"):
        out = bp.evaluate_staleness(status, old)
        assert out["is_stale"] is True, status
        assert out["stale_seconds"] >= 120
        assert "90" in out["stale_reason"]


def test_stale_terminal_never(monkeypatch):
    monkeypatch.setenv("BATCH_TASK_STALE_SECONDS", "90")
    old = _utc_iso(seconds_ago=9999)
    for status in ("COMPLETED", "FAILED", "FAILURE", "completed", "succeeded", "failed"):
        out = bp.evaluate_staleness(status, old)
        assert out["is_stale"] is False, status


def test_stale_fresh_not_stale(monkeypatch):
    monkeypatch.setenv("BATCH_TASK_STALE_SECONDS", "90")
    out = bp.evaluate_staleness("RUNNING", _utc_iso(seconds_ago=5))
    assert out["is_stale"] is False
    assert out["stale_reason"] is None


def test_stale_missing_heartbeat(monkeypatch):
    monkeypatch.setenv("BATCH_TASK_STALE_SECONDS", "90")
    for bad in (None, "", "not-a-date", "2026-12-17T10:00:00"):  # naive 无时区也拒绝
        out = bp.evaluate_staleness("RUNNING", bad)
        assert out["is_stale"] is True
        assert out["stale_seconds"] is None


def test_stale_configurable_threshold(monkeypatch):
    monkeypatch.setenv("BATCH_TASK_STALE_SECONDS", "30")
    assert bp.stale_threshold_seconds() == 30
    out = bp.evaluate_staleness("RUNNING", _utc_iso(seconds_ago=45))
    assert out["is_stale"] is True and "30" in out["stale_reason"]
    monkeypatch.setenv("BATCH_TASK_STALE_SECONDS", "abc")
    assert bp.stale_threshold_seconds() == 90
    monkeypatch.setenv("BATCH_TASK_STALE_SECONDS", "-5")
    assert bp.stale_threshold_seconds() == 90


# --- 3. GET /api/triage/tasks/{task_id} 鉴权 + is_stale ----------------------


def test_status_requires_auth(client):
    assert client.get("/api/triage/tasks/task-x").status_code == 401


def test_status_cross_tenant_403(client, dev_token, monkeypatch):
    monkeypatch.setattr(batch_api, "read_progress", lambda tid: _progress_payload("tenant_other"))
    monkeypatch.setattr(batch_api, "_get_task_meta", lambda tid: {"status": "STARTED"})
    resp = client.get("/api/triage/tasks/task-x", headers={"Authorization": f"Bearer {dev_token}"})
    assert resp.status_code == 403


def test_status_sec_auditor_cross_tenant_200(client, sec_token, monkeypatch):
    monkeypatch.setattr(batch_api, "read_progress", lambda tid: _progress_payload("tenant_a"))
    monkeypatch.setattr(batch_api, "_get_task_meta", lambda tid: {"status": "STARTED"})
    resp = client.get("/api/triage/tasks/task-x", headers={"Authorization": f"Bearer {sec_token}"})
    assert resp.status_code == 200
    assert resp.json()["progress"]["tenant_id"] == "tenant_a"


def test_status_unknown_owner_404(client, dev_token, monkeypatch):
    monkeypatch.setattr(batch_api, "read_progress", lambda tid: None)
    monkeypatch.setattr(batch_api, "_get_task_meta", lambda tid: {"status": "PENDING"})
    resp = client.get("/api/triage/tasks/nope", headers={"Authorization": f"Bearer {dev_token}"})
    assert resp.status_code == 404


def test_status_stale_true_explicit(client, dev_token, monkeypatch):
    monkeypatch.setenv("BATCH_TASK_STALE_SECONDS", "90")
    monkeypatch.setattr(
        batch_api, "read_progress",
        lambda tid: _progress_payload(status="RUNNING", updated_at=_utc_iso(seconds_ago=200)),
    )
    monkeypatch.setattr(batch_api, "_get_task_meta", lambda tid: {"status": "STARTED"})
    resp = client.get("/api/triage/tasks/task-x", headers={"Authorization": f"Bearer {dev_token}"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["is_stale"] is True
    assert body["stale_seconds"] >= 200
    assert body["stale_reason"] and "90" in body["stale_reason"]
    assert body["status"] == "RUNNING"  # 不伪造成功


def test_status_completed_not_stale(client, dev_token, monkeypatch):
    monkeypatch.setattr(
        batch_api, "read_progress",
        lambda tid: _progress_payload(status="COMPLETED", updated_at=_utc_iso(seconds_ago=9999)),
    )
    monkeypatch.setattr(batch_api, "_get_task_meta", lambda tid: {"status": "SUCCESS"})
    resp = client.get("/api/triage/tasks/task-x", headers={"Authorization": f"Bearer {dev_token}"})
    assert resp.status_code == 200
    assert resp.json()["is_stale"] is False


def test_status_queued_stale(client, dev_token, monkeypatch):
    monkeypatch.setattr(
        batch_api, "read_progress",
        lambda tid: _progress_payload(status="QUEUED", updated_at=_utc_iso(seconds_ago=100)),
    )
    monkeypatch.setattr(batch_api, "_get_task_meta", lambda tid: {"status": "PENDING"})
    resp = client.get("/api/triage/tasks/task-x", headers={"Authorization": f"Bearer {dev_token}"})
    assert resp.json()["is_stale"] is True


# --- 4. POST /api/triage/upload 202 + 初始进度 + UTF-8 抽检 ------------------


def test_upload_202_initial_progress(client, dev_token, monkeypatch, tmp_path):
    captured: dict = {}
    monkeypatch.setattr(batch_api, "UPLOAD_TMP_DIR", tmp_path)

    def _fake_write(task_id, **kw):
        captured.update(kw)
        captured["task_id"] = task_id
        return kw

    monkeypatch.setattr(batch_api, "write_upload_progress", _fake_write)

    class _FakeTask:
        def apply_async(self, kwargs=None, task_id=None):
            captured["celery_kwargs"] = kwargs
            captured["celery_task_id"] = task_id
            return SimpleNamespace(id=task_id)

    monkeypatch.setattr(task_mod, "triage_sbom_upload_task", _FakeTask())
    content = json.dumps({"Results": []}).encode("utf-8")
    resp = client.post(
        "/api/triage/upload",
        files={"file": ("sbom.json", content, "application/json")},
        data={"mode": "mock"},
        headers={"Authorization": f"Bearer {dev_token}"},
    )
    assert resp.status_code == 202
    body = resp.json()
    assert body["status"] == "QUEUED" and body["poll_url"].startswith("/api/triage/tasks/")
    assert captured["tenant_id"] == "tenant_a"
    assert captured["status"] == "QUEUED" and captured["stage"] == "queued"
    assert captured["celery_kwargs"]["tenant_id"] == "tenant_a"
    assert captured["celery_task_id"] == body["task_id"]


def test_upload_rejects_invalid_utf8(client, dev_token, monkeypatch, tmp_path):
    monkeypatch.setattr(batch_api, "UPLOAD_TMP_DIR", tmp_path)
    resp = client.post(
        "/api/triage/upload",
        files={"file": ("bad.json", b'{"x": "\xff\xfe"}', "application/json")},
        headers={"Authorization": f"Bearer {dev_token}"},
    )
    assert resp.status_code == 400
    assert "UTF-8" in resp.json()["detail"] or "utf-8" in resp.json()["detail"].lower()


def test_upload_rejects_broken_json(client, dev_token, monkeypatch, tmp_path):
    monkeypatch.setattr(batch_api, "UPLOAD_TMP_DIR", tmp_path)
    resp = client.post(
        "/api/triage/upload",
        files={"file": ("bad.json", b"{not json", "application/json")},
        headers={"Authorization": f"Bearer {dev_token}"},
    )
    assert resp.status_code == 400
