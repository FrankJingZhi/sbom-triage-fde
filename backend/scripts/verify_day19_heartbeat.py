#!/usr/bin/env python3
"""Day 19 接口验收：上传 202 + UTC 心跳 + is_stale 超时兜底 + 租户隔离。

需本机 sbom-pg / sbom-redis / API(8000) / Celery Worker 均已启动。
默认 mock 模式（零 LLM Token）。验证点：
  1. POST /api/triage/upload 202，初始 QUEUED 进度含 tenant_id + UTC updated_at，TTL≈86400；
  2. 轮询 GET /api/triage/tasks/{task_id}：非终态心跳新鲜时 is_stale=false；
  3. 人为把 Redis updated_at 回拨 > BATCH_TASK_STALE_SECONDS（默认 90s），
     断言 is_stale=true / stale_seconds / stale_reason，且 status 不被伪造成功；
  4. 跨租户 dev Token 查他人任务 403；sec_auditor 跨租户 200；无 Token 401；
  5. 恢复心跳后继续轮询至 COMPLETED，is_stale=false。

运行（仓库根目录）：
    backend/.venv/bin/python backend/scripts/verify_day19_heartbeat.py
    BATCH_TASK_STALE_SECONDS=30 backend/.venv/bin/python backend/scripts/verify_day19_heartbeat.py
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

from dotenv import load_dotenv  # noqa: E402
load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)

import httpx  # noqa: E402
from app.auth import CurrentUser, create_access_token  # noqa: E402
from app.services.batch_progress import get_redis, progress_key, stale_threshold_seconds  # noqa: E402

BASE = os.getenv("VERIFY_API_BASE", "http://127.0.0.1:8000")
THRESHOLD = stale_threshold_seconds()


def _login(client: httpx.Client, username: str, password: str) -> str:
    r = client.post(f"{BASE}/api/auth/login", json={"username": username, "password": password})
    r.raise_for_status()
    return r.json()["access_token"]


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _mock_report() -> bytes:
    pkgs = [
        {"ID": "lodash@4.17.20", "Name": "lodash", "Version": "4.17.20", "Relationship": "direct"},
        {"ID": "minimist@1.2.5", "Name": "minimist", "Version": "1.2.5", "Relationship": "direct"},
        {"ID": "jest@29.0.0", "Name": "jest", "Version": "29.0.0", "Dev": True},
    ]
    vulns = [
        {"VulnerabilityID": "CVE-2021-23337", "PkgName": "lodash", "InstalledVersion": "4.17.20", "Severity": "HIGH", "FixedVersion": "4.17.21"},
        {"VulnerabilityID": "CVE-2021-44906", "PkgName": "minimist", "InstalledVersion": "1.2.5", "Severity": "CRITICAL", "FixedVersion": "1.2.6"},
        {"VulnerabilityID": "CVE-2022-00001", "PkgName": "jest", "InstalledVersion": "29.0.0", "Severity": "LOW"},
    ]
    return json.dumps({"Results": [{"Target": "day19-verify", "Packages": pkgs, "Vulnerabilities": vulns}]}).encode("utf-8")


def main() -> int:
    ok = True
    with httpx.Client(timeout=15) as client:
        dev = _login(client, "dev_team_a", "dev123456")
        sec = _login(client, "sec_auditor", "sec123456")

        # 401
        r = client.get(f"{BASE}/api/triage/tasks/nope")
        print(f"[1] 无 Token -> {r.status_code} (expect 401)")
        ok &= r.status_code == 401

        # 202 upload
        r = client.post(
            f"{BASE}/api/triage/upload",
            files={"file": ("day19.json", _mock_report(), "application/json")},
            data={"mode": "mock", "item_delay_ms": "400"},
            headers=_headers(dev),
        )
        print(f"[2] upload -> {r.status_code} (expect 202)")
        ok &= r.status_code == 202
        task_id = r.json()["task_id"]

        redis = get_redis()
        raw = redis.get(progress_key(task_id))
        ttl = redis.ttl(progress_key(task_id))
        init = json.loads(raw) if raw else {}
        utc_ok = False
        if init.get("updated_at"):
            dt = datetime.fromisoformat(init["updated_at"])
            utc_ok = dt.utcoffset() == timedelta(0)
        print(f"[3] 初始进度 tenant_id={init.get('tenant_id')} updated_at={init.get('updated_at')} ttl={ttl}")
        ok &= init.get("tenant_id") == "tenant_a" and utc_ok and 86000 < ttl <= 86400

        # 跨租户 403 / sec 200
        other = create_access_token(CurrentUser(username="other", tenant_id="tenant_other", role="dev_team_a", allowed_classifications=["public"]))
        r403 = client.get(f"{BASE}/api/triage/tasks/{task_id}", headers=_headers(other))
        rsec = client.get(f"{BASE}/api/triage/tasks/{task_id}", headers=_headers(sec))
        print(f"[4] 跨租户 dev -> {r403.status_code} (expect 403); sec_auditor -> {rsec.status_code} (expect 200)")
        ok &= r403.status_code == 403 and rsec.status_code == 200

        # 新鲜心跳 is_stale=false
        time.sleep(0.5)
        body = client.get(f"{BASE}/api/triage/tasks/{task_id}", headers=_headers(dev)).json()
        print(f"[5] 新鲜心跳 status={body['status']} is_stale={body['is_stale']} (expect False)")
        ok &= body["is_stale"] is False

        # 人为回拨心跳 -> is_stale=true
        data = json.loads(redis.get(progress_key(task_id)))
        data["updated_at"] = (datetime.now(timezone.utc) - timedelta(seconds=THRESHOLD + 30)).isoformat(timespec="milliseconds")
        data["status"] = "RUNNING"
        redis.setex(progress_key(task_id), 86400, json.dumps(data, ensure_ascii=False))
        body = client.get(f"{BASE}/api/triage/tasks/{task_id}", headers=_headers(dev)).json()
        print(f"[6] 回拨心跳 is_stale={body['is_stale']} stale_seconds={body['stale_seconds']} reason={body['stale_reason']}")
        ok &= body["is_stale"] is True and body["stale_seconds"] >= THRESHOLD and str(THRESHOLD) in (body["stale_reason"] or "")
        ok &= body["status"] not in ("COMPLETED", "succeeded")  # 不伪造成功

        # 恢复心跳，轮询至终态
        data["updated_at"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        redis.setex(progress_key(task_id), 86400, json.dumps(data, ensure_ascii=False))
        final = None
        for _ in range(120):
            body = client.get(f"{BASE}/api/triage/tasks/{task_id}", headers=_headers(dev)).json()
            if body["status"] in ("COMPLETED", "FAILED", "FAILURE", "completed", "failed"):
                final = body
                break
            time.sleep(0.4)
        print(f"[7] 终态 status={final and final['status']} is_stale={final and final['is_stale']} (expect COMPLETED/False)")
        ok &= final is not None and final["status"] in ("COMPLETED", "completed") and final["is_stale"] is False

    print("\n" + ("Day 19 heartbeat API verification: ALL PASS" if ok else "Day 19 heartbeat API verification: FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
