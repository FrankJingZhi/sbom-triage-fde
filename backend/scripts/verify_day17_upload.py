#!/usr/bin/env python3
"""Day 17 专项验收：批量 SBOM 上传接口 + 分阶段实时进度 + 刻意破坏验证。

验证点：
  1. 性能红线：上传 50+ 条模拟公开 CVE 的 Trivy JSON 到 POST /api/triage/upload，
     断言 HTTP 202 且总耗时严格 < 1.0 秒；
  2. Redis 实时递增：每 0.3s 读取 sbom:batch:{task_id}:progress 与
     GET /api/triage/tasks/{task_id}，打印时间戳/stage/percent/processed，
     断言观察到多个递增 percent 值并最终 100% COMPLETED；
  3. 破坏边界 1（脏文件）：上传损坏 JSON，断言 400 且未在 Redis 生成任务、
     未残留临时文件；
  4. 破坏边界 2（越权查进度）：另一租户 dev Token 查询 task_id，断言 403
     （sec_auditor 为全局审计角色，业务显式允许跨租户，不作为越权样本）。

样本仅使用公开 CVE 编号 + 虚构版本的模拟 Trivy JSON（脚本自动生成，
严禁涉及任何内部资产）；默认 mock 模式不消耗 LLM Token，可 --mode real。

运行方式（仓库根目录；需 sbom-pg / sbom-redis / API / Worker 均已启动）：
    uv --project backend run python backend/scripts/verify_day17_upload.py
    uv --project backend run python backend/scripts/verify_day17_upload.py --mode real
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

# --- 路径引导：保证从仓库根目录运行时可导入 backend 下的 app 包 -------------
REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

from dotenv import load_dotenv  # noqa: E402

load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)
if (BACKEND_DIR / ".env").is_file():
    load_dotenv(BACKEND_DIR / ".env", encoding="utf-8", override=False)

import httpx  # noqa: E402

from app.auth import CurrentUser, create_access_token  # noqa: E402
from app.services.batch_progress import get_redis, progress_key  # noqa: E402

UPLOAD_DEADLINE_S = 1.0
POLL_INTERVAL_S = 0.3
TOTAL_VULNS = 60          # 50+ 条模拟公开 CVE
DEV_ONLY_COUNT = 8        # 其中 dev_only（规则去噪跳过）
BROKEN_COUNT = 1          # 畸形 CVE（单条异常隔离，failed_count=1）
REPORT_PATH = BACKEND_DIR / "scripts" / "day17_upload_report.json"

# 公开 npm 组件 + 公开 CVE 编号 + 虚构安装版本（不触内部资产）
_PUBLIC_PKGS = [
    ("lodash", "CVE-2019-10744", "4.17.11", "4.17.21", "CRITICAL"),
    ("minimist", "CVE-2021-44906", "1.2.5", "1.2.6", "CRITICAL"),
    ("axios", "CVE-2023-45857", "1.5.0", "1.6.1", "MEDIUM"),
    ("semver", "CVE-2022-25883", "7.3.7", "7.5.2", "HIGH"),
    ("glob-parent", "CVE-2020-28469", "5.1.1", "5.1.2", "HIGH"),
    ("qs", "CVE-2022-24999", "6.5.2", "6.5.3", "HIGH"),
    ("braces", "CVE-2024-4068", "3.0.2", "3.0.3", "HIGH"),
    ("acorn", "CVE-2020-7598", "7.1.0", "7.1.1", "MEDIUM"),
    ("ansi-regex", "CVE-2021-3807", "5.0.0", "5.0.1", "HIGH"),
    ("node-fetch", "CVE-2020-15168", "2.6.0", "2.6.1", "MEDIUM"),
]


def build_mock_trivy_report() -> dict:
    """生成模拟 Trivy JSON：60 条漏洞（8 dev_only + 1 畸形 CVE + 51 runtime）。"""
    packages: list[dict] = []
    vulns: list[dict] = []
    normal_count = TOTAL_VULNS - DEV_ONLY_COUNT - BROKEN_COUNT
    for i in range(normal_count + DEV_ONLY_COUNT):
        pkg, cve, installed, fixed, severity = _PUBLIC_PKGS[i % len(_PUBLIC_PKGS)]
        # 同名包多条 CVE：以序号后缀保证 (PkgName, InstalledVersion) 索引可区分
        name = f"{pkg}-sim{i:02d}"
        is_dev = i >= normal_count
        cve_id = f"CVE-{2020 + (i % 5)}-{10000 + i}" if i >= len(_PUBLIC_PKGS) else cve
        packages.append(
            {
                "ID": f"{name}@1.0.{i}",
                "Name": name,
                "Version": f"1.0.{i}",
                "Dev": is_dev,
                "Relationship": "indirect" if i % 3 == 0 else "direct",
            }
        )
        vulns.append(
            {
                "VulnerabilityID": cve_id,
                "PkgID": f"{name}@1.0.{i}",
                "PkgName": name,
                "InstalledVersion": f"1.0.{i}",
                "FixedVersion": fixed,
                "Severity": severity,
                "Title": f"simulated public vulnerability {cve_id}",
                "Description": "Day 17 验收用模拟公开数据（虚构版本，不涉内部资产）",
            }
        )
    # 刻意破坏：畸形 CVE 编号（入库后由单条隔离分支计入 failed_count）
    packages.append(
        {"ID": "broken-sim@0.0.0", "Name": "broken-sim", "Version": "0.0.0",
         "Dev": False, "Relationship": "direct"}
    )
    vulns.append(
        {
            "VulnerabilityID": "INVALID-CVE",
            "PkgID": "broken-sim@0.0.0",
            "PkgName": "broken-sim",
            "InstalledVersion": "0.0.0",
            "FixedVersion": "",
            "Severity": "HIGH",
            "Title": "刻意破坏样本：畸形 CVE 编号验证单条异常隔离",
        }
    )
    return {
        "SchemaVersion": 2,
        "ArtifactName": "day17-simulated-public-sbom",
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Packages": packages,
                "Vulnerabilities": vulns,
            }
        ],
    }


def login(client: httpx.Client, username: str, password: str) -> str:
    resp = client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def main() -> int:
    parser = argparse.ArgumentParser(description="Day 17 批量上传与实时进度验收")
    parser.add_argument("--mode", choices=["real", "mock"], default="mock")
    parser.add_argument("--delay-ms", type=int, default=120,
                        help="mock 模式单条模拟耗时（默认 120ms，保证可观察多次递增）")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--username", default="dev_team_a")
    parser.add_argument("--password", default="dev123456")
    parser.add_argument("--timeout", type=float, default=300.0)
    args = parser.parse_args()

    print(f"========== Day 17 验收：mode={args.mode} delay_ms={args.delay_ms} ==========")

    # Worker 存活预检
    from app.celery_app import celery_app

    pings = celery_app.control.ping(timeout=2.0)
    if not pings:
        print("RESULT: FAIL —— 未发现在线 Celery Worker，请先启动：")
        print("  uv --project backend run celery -A app.celery_app:celery_app "
              "worker --loglevel=INFO --concurrency=4")
        return 2
    print(f"Worker 预检：{len(pings)} 个在线")

    failures: list[str] = []
    redis = get_redis()
    report: dict = {"mode": args.mode, "delay_ms": args.delay_ms}

    with httpx.Client(base_url=args.base_url, timeout=30.0) as client:
        token = login(client, args.username, args.password)
        headers = {"Authorization": f"Bearer {token}"}
        client.get("/health").raise_for_status()  # 预热连接

        # --- 验证点 1：50+ 条模拟 CVE 上传，202 且 < 1.0s --------------------
        report_path = BACKEND_DIR / "tmp" / f"day17_verify_{uuid.uuid4().hex[:8]}.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(build_mock_trivy_report(), ensure_ascii=False),
            encoding="utf-8",
        )
        try:
            started = time.perf_counter()
            with report_path.open("rb") as fp:
                resp = client.post(
                    "/api/triage/upload",
                    headers=headers,
                    files={"file": (report_path.name, fp, "application/json")},
                    data={"mode": args.mode, "item_delay_ms": str(args.delay_ms)},
                )
            upload_elapsed = time.perf_counter() - started
        finally:
            report_path.unlink(missing_ok=True)

        print(f"\n--- 验证点 1：上传 {TOTAL_VULNS} 条模拟 CVE ---")
        print(f"HTTP {resp.status_code}  耗时 {upload_elapsed:.3f}s（红线 < {UPLOAD_DEADLINE_S}s）")
        if resp.status_code != 202:
            print(f"RESULT: FAIL —— 上传返回 {resp.status_code}: {resp.text}")
            return 1
        submit = resp.json()
        task_id = submit["task_id"]
        print(f"task_id={task_id} status={submit['status']} stage={submit['stage']} "
              f"poll_url={submit['poll_url']}")
        report["upload"] = {
            "task_id": task_id, "http_status": resp.status_code,
            "elapsed_s": round(upload_elapsed, 4),
        }
        if upload_elapsed >= UPLOAD_DEADLINE_S:
            failures.append(f"上传耗时 {upload_elapsed:.3f}s >= {UPLOAD_DEADLINE_S}s")
        if submit.get("status") != "QUEUED" or submit.get("stage") != "queued":
            failures.append(f"202 响应契约不符：{submit}")
        if submit.get("poll_url") != f"/api/triage/tasks/{task_id}":
            failures.append(f"poll_url 契约不符：{submit.get('poll_url')}")

        # --- 验证点 2：0.3s 间隔双通道轮询，观察多次递增 ----------------------
        # 辅助 micro-sampler（5ms 间隔）：parsing/denoising 为毫秒级快阶段，
        # 0.3s 采样可能整段跳过；用高频轨迹断言 4 阶段全部真实发生（不放宽契约）。
        stage_trace: list[tuple[str, int]] = []
        sampler_stop = threading.Event()

        def _micro_sample() -> None:
            last: tuple[str, int] | None = None
            while not sampler_stop.is_set():
                raw = redis.get(progress_key(task_id))
                if raw:
                    p = json.loads(raw)
                    cur = (str(p.get("stage")), int(p.get("percent") or 0))
                    if cur != last:
                        stage_trace.append(cur)
                        last = cur
                time.sleep(0.005)

        sampler = threading.Thread(target=_micro_sample, daemon=True)
        sampler.start()
        print(f"\n--- 验证点 2：每 {POLL_INTERVAL_S}s 读 Redis + GET 任务接口 ---")
        percents: list[int] = []
        processed_seen: list[int] = []
        stages_seen: list[str] = []
        samples: list[dict] = []
        deadline = time.monotonic() + args.timeout
        final_progress: dict | None = None
        while time.monotonic() < deadline:
            raw = redis.get(progress_key(task_id))
            redis_progress = json.loads(raw) if raw else None
            api_resp = client.get(f"/api/triage/tasks/{task_id}", headers=headers)
            api_resp.raise_for_status()
            api_data = api_resp.json()
            p = redis_progress or {}
            sample = {
                "ts": utc_now(),
                "stage": p.get("stage"),
                "percent": p.get("percent"),
                "processed": p.get("processed"),
                "total": p.get("total"),
                "dev_only_skipped": p.get("dev_only_skipped"),
                "failed_count": p.get("failed_count"),
                "api_status": api_data.get("status"),
            }
            samples.append(sample)
            print(
                f"  [{sample['ts']}] stage={sample['stage']} "
                f"percent={sample['percent']} processed={sample['processed']}"
                f"/{sample['total']} skip={sample['dev_only_skipped']} "
                f"fail={sample['failed_count']} api={sample['api_status']}"
            )
            if p.get("percent") is not None:
                percents.append(int(p["percent"]))
            if p.get("processed") is not None:
                processed_seen.append(int(p["processed"]))
            if p.get("stage") and p["stage"] not in stages_seen:
                stages_seen.append(p["stage"])
            # Redis 与 API 双通道一致性抽检
            api_progress = api_data.get("progress") or {}
            if redis_progress and api_progress.get("percent") != redis_progress.get("percent"):
                # 两次读取存在时间差，仅当 stage 相同且 percent 回退才算异常
                if (api_progress.get("stage") == redis_progress.get("stage")
                        and (api_progress.get("percent") or 0) < (redis_progress.get("percent") or 0)):
                    failures.append("API 与 Redis 进度不一致（percent 回退）")
            if p.get("status") == "COMPLETED":
                final_progress = p
                break
            if p.get("status") == "FAILED" or api_data.get("status") in ("FAILURE", "REVOKED"):
                print(f"RESULT: FAIL —— 任务失败：{json.dumps(p or api_data, ensure_ascii=False)}")
                return 1
            time.sleep(POLL_INTERVAL_S)

        sampler_stop.set()
        sampler.join(timeout=2.0)
        trace_stages = [st for st, _ in stage_trace]
        print(f"micro-sampler 阶段轨迹：{stage_trace}")
        report["poll_samples"] = samples
        report["stages_seen"] = stages_seen
        report["stage_trace"] = stage_trace
        if final_progress is None:
            print(f"RESULT: FAIL —— 轮询超时（{args.timeout}s）未到 COMPLETED")
            return 1

        distinct_increasing = sorted(set(percents))
        print(f"\n观察到的 percent 序列（去重升序）：{distinct_increasing}")
        print(f"观察到的阶段：{stages_seen}")
        if len(distinct_increasing) < 3:
            failures.append(f"percent 递增值不足（{distinct_increasing}），未体现实时推进")
        if percents != sorted(percents):
            failures.append("percent 出现回退，进度非单调递增")
        if final_progress.get("percent") != 100 or final_progress.get("stage") != "completed":
            failures.append(f"最终进度非 100%/completed：{final_progress}")
        if final_progress.get("total") != TOTAL_VULNS:
            failures.append(f"total != {TOTAL_VULNS}：{final_progress.get('total')}")
        if final_progress.get("dev_only_skipped") != DEV_ONLY_COUNT:
            failures.append(
                f"dev_only_skipped != {DEV_ONLY_COUNT}：{final_progress.get('dev_only_skipped')}"
            )
        if final_progress.get("failed_count") != BROKEN_COUNT:
            failures.append(
                f"failed_count != {BROKEN_COUNT}（畸形 CVE 应被单条隔离）："
                f"{final_progress.get('failed_count')}"
            )
        expected_processed = TOTAL_VULNS - DEV_ONLY_COUNT
        if final_progress.get("processed") != expected_processed:
            failures.append(
                f"processed != {expected_processed}：{final_progress.get('processed')}"
            )
        # 4 阶段必须全部真实发生（以高频轨迹为准，0.3s 采样仅作展示）
        for required_stage in ("parsing", "denoising", "triaging", "completed"):
            if required_stage not in trace_stages:
                failures.append(f"未观察到阶段 {required_stage}（micro-sampler 轨迹）")
        # 阶段顺序契约：parsing -> denoising -> triaging -> completed 严格递进
        order = [st for st in trace_stages if st in ("parsing", "denoising", "triaging", "completed")]
        dedup_order = [k for i, k in enumerate(order) if i == 0 or k != order[i - 1]]
        if dedup_order != ["parsing", "denoising", "triaging", "completed"]:
            failures.append(f"阶段推进顺序异常：{dedup_order}")
        report["final_progress"] = final_progress

        # 临时上传文件必须已被 Worker finally 清理
        upload_tmp = BACKEND_DIR / "tmp" / "uploads" / f"{task_id}.json"
        if upload_tmp.exists():
            failures.append(f"临时上传文件未清理：{upload_tmp}")
        # 进度 Key TTL 契约（86400，写入刷新）
        ttl = redis.ttl(progress_key(task_id))
        print(f"进度 Key TTL={ttl}s（契约 86400，允许消费损耗）")
        if not (0 < ttl <= 86400):
            failures.append(f"进度 Key TTL 异常：{ttl}")

        # --- 验证点 3：脏文件 -> 400 且不产生 Redis 任务 ----------------------
        print("\n--- 验证点 3：损坏 JSON 上传（刻意破坏） ---")
        dirty = b'{"SchemaVersion": 2, "Results": [ {"Target": "broken", '
        resp3 = client.post(
            "/api/triage/upload",
            headers=headers,
            files={"file": ("broken.json", dirty, "application/json")},
        )
        print(f"HTTP {resp3.status_code}: {resp3.text[:200]}")
        if resp3.status_code != 400:
            failures.append(f"脏文件应返回 400，实际 {resp3.status_code}")
        # 扫描 Redis：不允许出现任何以脏文件名义生成的任务
        dirty_keys = [
            k for k in redis.scan_iter("sbom:batch:*:progress")
            if (lambda v: v and v.get("filename") == "broken.json")(
                json.loads(redis.get(k) or "null")
            )
        ]
        if dirty_keys:
            failures.append(f"脏文件竟生成了 Redis 任务：{dirty_keys}")
        else:
            print("Redis 中无 broken.json 任务记录 ✓")
        leftovers = list((BACKEND_DIR / "tmp" / "uploads").glob("*.json"))
        if leftovers:
            failures.append(f"上传临时目录残留文件：{leftovers}")
        report["dirty_file"] = {"http_status": resp3.status_code, "redis_keys": dirty_keys}

        # --- 验证点 4：另一租户 Token 越权查进度 -> 403 -----------------------
        print("\n--- 验证点 4：另一租户 Token 越权查询（刻意破坏） ---")
        other_token = create_access_token(
            CurrentUser(
                username="dev_other_tenant",
                tenant_id="tenant_other_day17",
                role="dev_team_a",
                allowed_classifications=["public"],
            )
        )
        resp4 = client.get(
            f"/api/triage/tasks/{task_id}",
            headers={"Authorization": f"Bearer {other_token}"},
        )
        print(f"HTTP {resp4.status_code}: {resp4.text[:200]}")
        if resp4.status_code != 403:
            failures.append(f"越权查询应返回 403，实际 {resp4.status_code}")
        report["cross_tenant"] = {"http_status": resp4.status_code}
        # 附：sec_auditor 全局审计角色按业务显式允许跨租户（非越权样本）
        sec_token = login(client, "sec_auditor", "sec123456")
        resp_sec = client.get(
            f"/api/triage/tasks/{task_id}",
            headers={"Authorization": f"Bearer {sec_token}"},
        )
        print(f"sec_auditor 全局审计跨租户查询：HTTP {resp_sec.status_code}（业务允许，期望 200）")
        if resp_sec.status_code != 200:
            failures.append(f"sec_auditor 全局审计查询应 200，实际 {resp_sec.status_code}")

    REPORT_PATH.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"\n报告已写入：{REPORT_PATH}")
    if failures:
        print("RESULT: FAIL")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
