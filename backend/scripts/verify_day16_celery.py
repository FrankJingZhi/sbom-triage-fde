#!/usr/bin/env python3
"""Day 16 专项验收：Redis + Celery 批量异步研判 + /health 并发轻量验证。

流程：
  1. 构造 12 条批量漏洞：>=2 条 dev_only（规则去噪跳过 LLM）、
     1 条畸形 cve_id="INVALID-CVE"（单条异常隔离）、其余 runtime_* 正常条目；
     real 模式样本取自库内 shared/public 真实数据（dev_team_a 可见），
     mock 模式使用公开模拟数据（断网可跑，不消耗 LLM Token）；
  2. POST /api/auth/login 取 JWT -> POST /api/triage/batch 投递（202）；
  3. Worker 消费期间以 ~150ms 间隔连续请求 20 次 GET /health（约 3 秒窗口），
     打印每次耗时（ms）/ 平均 / P95 / 最大，断言最大耗时 < 50ms；
  4. 轮询 GET /api/triage/tasks/{task_id} 直到 COMPLETED，
     打印最终汇总与错误隔离明细，校验计数契约。

运行方式（仓库根目录；需 sbom-pg / sbom-redis / API / Worker 均已启动）：
    uv --project backend run python backend/scripts/verify_day16_celery.py \
        --mode mock --delay-ms 300
    uv --project backend run python backend/scripts/verify_day16_celery.py --mode real
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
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
from sqlalchemy import text  # noqa: E402

HEALTH_PROBES = 20
HEALTH_INTERVAL_S = 0.15  # 20 次 × 150ms ≈ 3 秒高频窗口
HEALTH_MAX_MS = 50.0
TOTAL_ITEMS = 12
REPORT_PATH = BACKEND_DIR / "scripts" / "day16_celery_report.json"

# mock 模式公开模拟样本（真实公开 CVE 编号 + 虚构安装版本，不触库不调 LLM）
_MOCK_NORMAL = [
    ("CVE-2019-10744", "lodash", "4.17.11", "4.17.12", "CRITICAL", "runtime_direct"),
    ("CVE-2021-44906", "minimist", "1.2.5", "1.2.6", "CRITICAL", "runtime_transitive"),
    ("CVE-2023-45857", "axios", "1.5.0", "1.6.0", "MEDIUM", "runtime_direct"),
    ("CVE-2022-25883", "semver", "7.3.7", "7.5.2", "HIGH", "runtime_transitive"),
    ("CVE-2020-28469", "glob-parent", "5.1.1", "5.1.2", "HIGH", "runtime_transitive"),
    ("CVE-2021-23337", "lodash.template", "4.5.0", "", "HIGH", "runtime_transitive"),
    ("CVE-2022-24999", "qs", "6.5.2", "6.5.3", "HIGH", "runtime_direct"),
    ("CVE-2024-4068", "braces", "3.0.2", "3.0.3", "HIGH", "runtime_transitive"),
    ("CVE-2020-7598", "acorn", "7.1.0", "7.1.1", "MEDIUM", "runtime_direct"),
]
_MOCK_DEV_ONLY = [
    ("CVE-2021-3807", "ansi-regex", "5.0.0", "5.0.1", "HIGH", "dev_only"),
    ("CVE-2022-25881", "http-cache-semantics", "4.1.0", "4.1.1", "HIGH", "dev_only"),
]


def _item(cve, pkg, installed, fixed, severity, scope, scan_id, vuln_id=None):
    data = {
        "scan_id": scan_id,
        "cve_id": cve,
        "pkg_name": pkg,
        "installed_version": installed,
        "fixed_version": fixed or None,
        "severity": severity,
        "dep_scope": scope,
    }
    if vuln_id is not None:
        data["vuln_id"] = vuln_id
    return data


def build_mock_items() -> list[dict]:
    scan_id = "scan-day16-mock"
    items = [
        _item(*row, scan_id=scan_id) for row in _MOCK_NORMAL + _MOCK_DEV_ONLY
    ]
    # 刻意破坏的畸形数据：验证单条异常隔离不炸整批
    items.append(
        _item("INVALID-CVE", "broken-package", "0.0.0", None, "HIGH",
              "runtime_direct", scan_id)
    )
    assert len(items) == TOTAL_ITEMS
    return items


def build_real_items() -> list[dict]:
    """从库内挑 dev_team_a 可见（shared/public）的真实漏洞样本。"""
    from app.db.session import SessionLocal

    # 列名与 backend/db/init.sql 严格一致；仅挑选 shared/public，
    # 保证演示账号 dev_team_a 的租户/密级硬过滤下全部可定位。
    pick_sql = text(
        """
        SELECT id, scan_id, cve_id, pkg_name, installed_version,
               fixed_version, severity, dep_scope
        FROM sbom_vulns
        WHERE tenant_id = 'shared' AND classification = 'public'
          AND dep_scope = :dep_scope AND cve_id LIKE 'CVE-%'
        ORDER BY (fixed_version IS NOT NULL AND fixed_version <> '') DESC, id
        LIMIT :limit
        """
    )
    with SessionLocal() as session:
        dev_rows = session.execute(
            pick_sql, {"dep_scope": "dev_only", "limit": 2}
        ).mappings().all()
        direct_rows = session.execute(
            pick_sql, {"dep_scope": "runtime_direct", "limit": 5}
        ).mappings().all()
        trans_rows = session.execute(
            pick_sql, {"dep_scope": "runtime_transitive", "limit": 4}
        ).mappings().all()
    rows = list(dev_rows) + list(direct_rows) + list(trans_rows)
    if len(rows) < TOTAL_ITEMS - 1:
        raise SystemExit(
            f"库内 shared/public 样本不足（{len(rows)} 条），请先执行 SBOM 入库脚本"
        )
    items = [
        _item(
            r["cve_id"], r["pkg_name"], r["installed_version"],
            r["fixed_version"], r["severity"], r["dep_scope"],
            r["scan_id"], vuln_id=r["id"],
        )
        for r in rows[: TOTAL_ITEMS - 1]
    ]
    items.append(
        _item("INVALID-CVE", "broken-package", "0.0.0", None, "HIGH",
              "runtime_direct", rows[0]["scan_id"])
    )
    return items


def login(client: httpx.Client, username: str, password: str) -> str:
    resp = client.post(
        "/api/auth/login", json={"username": username, "password": password}
    )
    resp.raise_for_status()
    return resp.json()["access_token"]


def probe_health(client: httpx.Client) -> list[float]:
    """Worker 消费窗口内连续高频探测 /health，返回每次耗时（ms）。"""
    latencies: list[float] = []
    for i in range(HEALTH_PROBES):
        started = time.perf_counter()
        resp = client.get("/health")
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if resp.status_code != 200 or resp.json().get("status") != "ok":
            raise SystemExit(f"/health 第 {i + 1} 次异常：{resp.status_code} {resp.text}")
        latencies.append(elapsed_ms)
        print(f"  /health #{i + 1:02d}: {elapsed_ms:7.2f} ms")
        if i < HEALTH_PROBES - 1:
            time.sleep(HEALTH_INTERVAL_S)
    return latencies


def poll_task(
    client: httpx.Client, headers: dict, task_id: str, timeout_s: float
) -> dict:
    deadline = time.monotonic() + timeout_s
    last_status = ""
    while time.monotonic() < deadline:
        resp = client.get(f"/api/triage/tasks/{task_id}", headers=headers)
        resp.raise_for_status()
        data = resp.json()
        status = data.get("status") or ""
        progress = data.get("progress") or {}
        if status != last_status or progress:
            print(
                f"  [poll] status={status} celery={data.get('celery_status')} "
                f"stage={progress.get('stage')} "
                f"processed={progress.get('processed')}/{progress.get('total')} "
                f"ok={progress.get('succeeded')} skip={progress.get('skipped_dev_only')} "
                f"fail={progress.get('failed')}"
            )
        last_status = status
        if status == "COMPLETED":
            return data
        if status in ("FAILURE", "REVOKED"):
            raise SystemExit(f"任务异常终止：{json.dumps(data, ensure_ascii=False)}")
        time.sleep(0.5)
    raise SystemExit(f"轮询超时（{timeout_s}s）：task_id={task_id}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Day 16 Celery 批量研判验收")
    parser.add_argument("--mode", choices=["real", "mock"], default="real")
    parser.add_argument("--delay-ms", type=int, default=0,
                        help="mock 模式单条模拟耗时（如 300）")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--username", default="dev_team_a")
    parser.add_argument("--password", default="dev123456")
    parser.add_argument("--timeout", type=float, default=300.0,
                        help="任务完成轮询超时（秒）")
    args = parser.parse_args()
    delay_ms = args.delay_ms if args.delay_ms > 0 else (300 if args.mode == "mock" else 0)

    print(f"========== Day 16 验收：mode={args.mode} delay_ms={delay_ms} ==========")

    # Worker 存活预检：无 Worker 时给出清晰启动指引，避免任务永远排队
    from app.celery_app import celery_app

    pings = celery_app.control.ping(timeout=2.0)
    if not pings:
        print("RESULT: FAIL —— 未发现在线 Celery Worker，请先启动：")
        print("  uv --project backend run celery -A app.celery_app:celery_app "
              "worker --loglevel=INFO --concurrency=2 --pool=prefork")
        return 2
    print(f"Worker 预检：{len(pings)} 个在线 -> {[list(p)[0] for p in pings]}")

    items = build_mock_items() if args.mode == "mock" else build_real_items()
    dev_cnt = sum(1 for i in items if i["dep_scope"] == "dev_only")
    print(f"批量样本：{len(items)} 条（dev_only={dev_cnt}，畸形 INVALID-CVE=1，其余 runtime_*）")

    failures: list[str] = []
    with httpx.Client(base_url=args.base_url, timeout=30.0) as client:
        token = login(client, args.username, args.password)
        headers = {"Authorization": f"Bearer {token}"}
        # 预热连接（keep-alive），排除首包 TCP 握手对时延统计的干扰
        client.get("/health").raise_for_status()

        resp = client.post(
            "/api/triage/batch",
            json={"vuln_items": items, "mode": args.mode, "item_delay_ms": delay_ms},
            headers=headers,
        )
        if resp.status_code != 202:
            print(f"RESULT: FAIL —— 投递接口返回 {resp.status_code}: {resp.text}")
            return 1
        submit = resp.json()
        task_id, batch_id = submit["task_id"], submit["batch_id"]
        print(f"投递成功：task_id={task_id} batch_id={batch_id} status={submit['status']}")
        if submit.get("status") != "QUEUED":
            failures.append(f"投递响应 status != QUEUED：{submit}")

        print(f"\n--- Worker 消费窗口内连续 {HEALTH_PROBES} 次 /health（间隔 {HEALTH_INTERVAL_S * 1000:.0f}ms）---")
        latencies = probe_health(client)
        avg = sum(latencies) / len(latencies)
        ordered = sorted(latencies)
        p95 = ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]
        worst = max(latencies)
        print(f"avg={avg:.2f}ms  p95={p95:.2f}ms  max={worst:.2f}ms  (阈值 <{HEALTH_MAX_MS:.0f}ms)")
        if worst >= HEALTH_MAX_MS:
            failures.append(f"/health 最大耗时 {worst:.2f}ms >= {HEALTH_MAX_MS}ms")

        print("\n--- 轮询任务进度直到 COMPLETED ---")
        final = poll_task(client, headers, task_id, args.timeout)

    result = final.get("result") or {}
    progress = final.get("progress") or {}
    errors = result.get("errors") or []
    print("\n========== Day 16 最终汇总 ==========")
    for key in ("total", "processed", "succeeded", "skipped_dev_only", "failed"):
        print(f"{key}={result.get(key)}")
    print(f"progress.status={progress.get('status')} progress.stage={progress.get('stage')}")
    print("\n--- 错误隔离明细（单条失败绝不炸整批）---")
    for err in errors:
        print(f"  index={err.get('index')} cve_id={err.get('cve_id')} "
              f"status={err.get('status')} action={err.get('action')} error={err.get('error')}")

    # --- 计数契约断言 -------------------------------------------------------
    expected_succeeded = TOTAL_ITEMS - dev_cnt - 1
    checks = [
        (result.get("total") == TOTAL_ITEMS, f"total != {TOTAL_ITEMS}"),
        (result.get("processed") == TOTAL_ITEMS, f"processed != {TOTAL_ITEMS}"),
        (result.get("skipped_dev_only", 0) >= 2, "skipped_dev_only < 2（dev_only 去噪未生效）"),
        (result.get("failed") == 1, "failed != 1（畸形条目应被隔离且仅 1 条）"),
        (result.get("succeeded") == expected_succeeded,
         f"succeeded != {expected_succeeded}"),
        (progress.get("status") == "COMPLETED" and progress.get("stage") == "done",
         "最终进度非 COMPLETED/done"),
        (any(e.get("cve_id") == "INVALID-CVE" for e in errors),
         "errors 中未找到 INVALID-CVE 隔离记录"),
        (all(r.get("llm_called") is False
             for r in result.get("results", []) if r.get("status") == "skipped_dev_only"),
         "dev_only 条目存在 llm_called=True（去噪红线被突破）"),
    ]
    for ok, message in checks:
        if not ok:
            failures.append(message)

    report = {
        "mode": args.mode,
        "delay_ms": delay_ms,
        "task_id": task_id,
        "batch_id": batch_id,
        "health": {
            "probes": HEALTH_PROBES,
            "latencies_ms": [round(v, 3) for v in latencies],
            "avg_ms": round(avg, 3),
            "p95_ms": round(p95, 3),
            "max_ms": round(worst, 3),
            "threshold_ms": HEALTH_MAX_MS,
        },
        "summary": {k: result.get(k) for k in
                    ("total", "processed", "succeeded", "skipped_dev_only", "failed")},
        "errors": errors,
        "results": result.get("results", []),
        "failures": failures,
    }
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
