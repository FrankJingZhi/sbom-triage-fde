#!/usr/bin/env python3
"""Day 21 验收：Langfuse v2 私有化全链路 Trace（SSE 单条 + Celery 批量）。

流程：
  1. 检查 http://localhost:3001/api/public/health（Langfuse 就绪）；
  2. POST /api/auth/login 取 JWT；从库内挑 shared/public 真实漏洞样本；
  3. 触发 1 次单条 SSE 结构化研判（question 注入模拟内网 IP / AKSK /
     私服域名 / 私有 Git URL，验证脱敏防泄漏红线）；
  4. 触发 1 次批量 Celery 研判（默认 mock 模式：不耗 LLM 配额，完整 Span
     树 + 模拟 token/cost；--batch-mode real 走真实链路），轮询至 COMPLETED；
  5. Langfuse Public API（Basic Auth pk:sk）轮询 <=15s 断言：
     - 存在 triage.sse.single 与 triage.batch.celery 两类 Trace；
     - SSE Trace 含 vector_retrieval / triage_dispatch / GENERATION，
       存在 response_latency_ms、无伪 TTFT 且 total_cost > 0；
     - Batch Trace 含 sbom_parse_and_denoise（denoise_compression_rate）、
       双轨统计与成本汇总；
     - Trace 全文零明文命中注入的模拟内网 IP / AKSK / 私服域名 / Git 路径；
  6. 刻意破坏（Fail-Open）：LANGFUSE_HOST 指向不可达端口 127.0.0.1:19999，
     执行完整埋点调用（trace/span/generation/flush），断言不抛异常；
  7. 打印 SSE / Batch Trace 的 Span 树摘要（名称/类型/耗时/响应时延/Token/
     费用/双轨结果/去噪压缩率）。

运行（仓库根目录；需 sbom-pg / sbom-redis / API / Worker / Langfuse 已启动）：
    uv --project backend run python scripts/verify_day21_langfuse.py
    uv --project backend run python scripts/verify_day21_langfuse.py --batch-mode real

所有文件读写显式 encoding="utf-8"；退出码 0=全部通过 / 1=存在失败。
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env", encoding="utf-8", override=False)

import httpx  # noqa: E402
from sqlalchemy import text  # noqa: E402

API_BASE = "http://localhost:8000"
LANGFUSE_HOST = "http://localhost:3001"
PUBLIC_KEY = "pk-lf-day21-sbom-triage-local"
SECRET_KEY = "sk-lf-day21-sbom-triage-local"
LF_AUTH = (PUBLIC_KEY, SECRET_KEY)

# 模拟敏感资产（全部假数据，绝不涉及真实内网）——同时用于注入与零明文断言
FAKE_IP = "10.21.33.44"
FAKE_AKSK = "AKIAMOCKDAY21TEST1234"  # 标准 20 字符（AKIA+16），整体命中 Day 13 AKSK 模式
FAKE_HOST = "nexus.day21-mock.corp"
FAKE_GIT = "git@gitlab.day21-mock.internal:team/secret-repo.git"
SECRETS = (FAKE_IP, FAKE_AKSK, FAKE_HOST, FAKE_GIT)

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  — {detail}" if detail else ""))


def login(client: httpx.Client) -> tuple[str, dict]:
    resp = client.post(
        f"{API_BASE}/api/auth/login",
        json={"username": "dev_team_a", "password": "dev123456"},
    )
    resp.raise_for_status()
    data = resp.json()
    return data["access_token"], data["user"]


def pick_vulns() -> tuple[dict, list[dict]]:
    """挑 SSE 样本（有修复版本的 runtime 漏洞）与批量样本（含 dev_only）。"""
    from app.db.session import SessionLocal

    with SessionLocal() as s:
        sse_row = s.execute(text(
            """
            SELECT id, scan_id, cve_id, pkg_name, installed_version,
                   fixed_version, severity, dep_scope
            FROM sbom_vulns
            WHERE tenant_id='shared' AND classification='public'
              AND dep_scope <> 'dev_only' AND cve_id LIKE 'CVE-%'
              AND fixed_version IS NOT NULL AND fixed_version <> ''
            ORDER BY id LIMIT 1
            """
        )).mappings().first()
        if sse_row is None:
            raise RuntimeError("库内无可用于 SSE 验收的 shared/public 漏洞样本")
        batch_rows = s.execute(text(
            """
            SELECT id, scan_id, cve_id, pkg_name, installed_version,
                   fixed_version, severity, dep_scope
            FROM sbom_vulns
            WHERE tenant_id='shared' AND classification='public'
              AND cve_id LIKE 'CVE-%' AND dep_scope <> 'dev_only'
            ORDER BY id LIMIT 3
            """
        )).mappings().all()
        dev_rows = s.execute(text(
            """
            SELECT id, scan_id, cve_id, pkg_name, installed_version,
                   fixed_version, severity, dep_scope
            FROM sbom_vulns
            WHERE tenant_id='shared' AND classification='public'
              AND cve_id LIKE 'CVE-%' AND dep_scope='dev_only'
            ORDER BY id LIMIT 2
            """
        )).mappings().all()
    return dict(sse_row), [dict(r) for r in list(batch_rows) + list(dev_rows)]


def run_sse(client: httpx.Client, token: str, vuln: dict) -> dict:
    """触发单条 SSE 结构化研判，question 注入模拟敏感资产。"""
    # 政策域词汇与 app.services.triage._POLICY_QUERY_SUFFIX 对齐：
    # 保证追问检索相似度过 0.72 阈值（触发真实 LLM Generation），
    # 敏感资产句仅作脱敏防泄漏金丝雀。
    question = (
        f"该漏洞影响内网节点 {FAKE_IP}，制品私服 {FAKE_HOST}，"
        f"代码仓库 {FAKE_GIT}，凭证 {FAKE_AKSK} 是否需要轮换？"
        "高危开源组件漏洞升级与人工安全审批（HITL）处置工单；"
        "漏洞修复时限 maximum remediation timelines for vulnerabilities "
        "in shipped software components, severity CVSS v3.1 remediate within。"
    )
    events: list[tuple[str, dict]] = []
    with client.stream(
        "POST",
        f"{API_BASE}/api/v1/triage/structured-stream",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "scan_id": vuln["scan_id"], "vuln_id": vuln["id"],
            "cve_id": vuln["cve_id"], "top_k": 5, "question": question,
        },
        timeout=180.0,
    ) as resp:
        resp.raise_for_status()
        event_name = None
        for line in resp.iter_lines():
            if line.startswith("event: "):
                event_name = line[len("event: "):]
            elif line.startswith("data: ") and event_name:
                try:
                    events.append((event_name, json.loads(line[len("data: "):])))
                except ValueError:
                    pass
                event_name = None
    names = [n for n, _ in events]
    by_name = dict(events)
    check("SSE 帧契约完整（meta/citations/sources/triage_result/done）",
          all(n in names for n in ("meta", "citations", "sources", "triage_result", "done")),
          f"帧序={names}")
    done = by_name.get("done", {})
    outcome = done.get("outcome") or (
        "pending_approval" if done.get("hitl_required") else "unknown"
    )
    check("SSE 双轨分流结果返回", outcome in ("auto_ticketed", "pending_approval"),
          f"outcome={outcome}")
    return {"events": events, "outcome": outcome, "cve_id": vuln["cve_id"]}


def run_sse_default(client: httpx.Client, token: str, vuln: dict) -> dict:
    """默认一键研判（无 question）：build_query 政策域检索，稳定触发 LLM。"""
    events: list[tuple[str, dict]] = []
    with client.stream(
        "POST",
        f"{API_BASE}/api/v1/triage/structured-stream",
        headers={"Authorization": f"Bearer {token}"},
        json={"scan_id": vuln["scan_id"], "vuln_id": vuln["id"],
              "cve_id": vuln["cve_id"], "top_k": 5},
        timeout=180.0,
    ) as resp:
        resp.raise_for_status()
        event_name = None
        for line in resp.iter_lines():
            if line.startswith("event: "):
                event_name = line[len("event: "):]
            elif line.startswith("data: ") and event_name:
                try:
                    events.append((event_name, json.loads(line[len("data: "):])))
                except ValueError:
                    pass
                event_name = None
    by_name = dict(events)
    done = by_name.get("done", {})
    outcome = done.get("outcome") or (
        "pending_approval" if done.get("hitl_required") else "unknown"
    )
    check("默认一键研判触发真实 LLM", bool(by_name.get("triage_result", {}).get("llm_called")),
          f"outcome={outcome}")
    return {"events": events, "outcome": outcome, "cve_id": vuln["cve_id"]}


def run_batch(client: httpx.Client, token: str, items: list[dict], mode: str) -> dict:
    """投递批量 Celery 任务并轮询至 COMPLETED。"""
    payload_items = [
        {
            "scan_id": r["scan_id"], "vuln_id": r["id"], "cve_id": r["cve_id"],
            "pkg_name": r["pkg_name"], "installed_version": r["installed_version"],
            "fixed_version": r["fixed_version"], "severity": r["severity"],
            "dep_scope": r["dep_scope"],
        }
        for r in items
    ]
    resp = client.post(
        f"{API_BASE}/api/triage/batch",
        headers={"Authorization": f"Bearer {token}"},
        json={"vuln_items": payload_items, "mode": mode, "item_delay_ms": 50},
    )
    resp.raise_for_status()
    task_id = resp.json()["task_id"]
    print(f"      batch task_id={task_id} mode={mode} items={len(payload_items)}")
    deadline = time.time() + 300
    while time.time() < deadline:
        status_resp = client.get(
            f"{API_BASE}/api/triage/tasks/{task_id}",
            headers={"Authorization": f"Bearer {token}"},
        )
        status_resp.raise_for_status()
        data = status_resp.json()
        if data["status"] in ("COMPLETED", "FAILED", "FAILURE", "REVOKED"):
            check("批量 Celery 任务完成", data["status"] == "COMPLETED",
                  f"status={data['status']}")
            return {"task_id": task_id, "status": data}
        time.sleep(1.0)
    check("批量 Celery 任务完成", False, "轮询 300s 超时")
    return {"task_id": task_id, "status": {}}


def lf_get(client: httpx.Client, path: str, **params) -> dict:
    resp = client.get(
        f"{LANGFUSE_HOST}{path}", auth=LF_AUTH, params=params, timeout=10.0
    )
    resp.raise_for_status()
    return resp.json()


def wait_traces(client: httpx.Client, sse_cve: str, task_id: str) -> tuple[dict, dict]:
    """轮询 <=15s 等待两类 Trace 落库（后台批量上报有秒级延迟）。

    同一 CVE 可能有多条 SSE Trace（追问短路 + 默认研判），优先选带
    GENERATION 的那条做完整断言。
    """
    deadline = time.time() + 15
    sse_trace = batch_trace = None
    while time.time() < deadline:
        traces = lf_get(client, "/api/public/traces", limit=50).get("data", [])
        candidates = [
            t for t in traces
            if t.get("name") == "triage.sse.single"
            and sse_cve in str(t.get("sessionId", ""))
        ]
        if sse_trace is None and candidates:
            sse_trace = candidates[0]
        if sse_trace is not None:
            obs = fetch_observations(client, sse_trace["id"])
            has_gen = any(o.get("type") == "GENERATION" for o in obs)
            if not has_gen:
                for cand in candidates[1:]:
                    obs2 = fetch_observations(client, cand["id"])
                    if any(o.get("type") == "GENERATION" for o in obs2):
                        sse_trace = cand
                        has_gen = True
                        break
        else:
            has_gen = False
        if batch_trace is None:
            for t in traces:
                if t.get("name") == "triage.batch.celery" and t.get("sessionId") == task_id:
                    batch_trace = t
                    break
        if batch_trace is not None and sse_trace is not None and has_gen:
            break
        time.sleep(1.5)
    return sse_trace, batch_trace


def fetch_observations(client: httpx.Client, trace_id: str) -> list[dict]:
    return lf_get(
        client, "/api/public/observations", traceId=trace_id, limit=100
    ).get("data", [])


def obs_cost(o: dict) -> float:
    """兼容 v2 返回：totalCost / calculatedTotalCost / costDetails.total。"""
    for key in ("totalCost", "calculatedTotalCost"):
        v = o.get(key)
        if isinstance(v, (int, float)) and v > 0:
            return float(v)
    cd = o.get("costDetails") or {}
    return float(cd.get("total") or 0.0)


def obs_tokens(o: dict) -> tuple[int, int]:
    ud = o.get("usageDetails") or {}
    if ud:
        return int(ud.get("input") or 0), int(ud.get("output") or 0)
    usage = o.get("usage") or {}
    return int(usage.get("promptTokens") or usage.get("input") or 0), \
        int(usage.get("completionTokens") or usage.get("output") or 0)


def obs_response_latency_ms(o: dict) -> float | None:
    meta = o.get("metadata") or {}
    if isinstance(meta, dict) and meta.get("response_latency_ms") is not None:
        return float(meta["response_latency_ms"])
    return None


def duration_ms(o: dict) -> float | None:
    latency = o.get("latency")
    if isinstance(latency, (int, float)):
        return float(latency) * 1000  # v2 API latency 单位为秒
    start, end = o.get("startTime"), o.get("endTime")
    if start and end:
        from datetime import datetime

        fmt = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00"))
        return (fmt(end) - fmt(start)).total_seconds() * 1000
    return None


def verify_sse_trace(trace: dict, obs: list[dict], sse_outcome: str) -> None:
    names = {o.get("name") for o in obs}
    gens = [o for o in obs if o.get("type") == "GENERATION"]
    check("SSE Trace 存在", trace is not None, f"trace_id={trace.get('id')}")
    check("SSE 含 vector_retrieval Span", "vector_retrieval" in names)
    check("SSE 含 triage_dispatch Span", "triage_dispatch" in names)
    check("SSE 含 LLM GENERATION（llm_triage_attempt_N）",
          any(str(o.get("name", "")).startswith("llm_triage_attempt_") for o in gens),
          f"generations={[o.get('name') for o in gens]}")
    response_latencies = [obs_response_latency_ms(o) for o in gens]
    check("SSE Generation 存在整体响应时延",
          any(t is not None for t in response_latencies),
          f"response_latency_ms={response_latencies}")
    total_cost = sum(obs_cost(o) for o in gens)
    check("SSE total_cost > 0", total_cost > 0, f"total_cost=${total_cost:.8f}")
    check("SSE 非流式 Generation 不写伪 TTFT",
          all(o.get("completionStartTime") is None
              and "ttft_ms" not in (o.get("metadata") or {}) for o in gens),
          "completionStartTime 与 metadata.ttft_ms 均不存在")
    tmeta = trace.get("metadata") or {}
    check("SSE 顶层含 sse_first_result_ms 独立指标",
          isinstance(tmeta.get("sse_first_result_ms"), (int, float))
          and tmeta["sse_first_result_ms"] >= 0,
          f"sse_first_result_ms={tmeta.get('sse_first_result_ms')}")
    tags = trace.get("tags") or []
    check("SSE tags 含分流结果", sse_outcome in tags, f"tags={tags}")
    # 零明文断言（Trace + 全部 Observation 全文）
    blob = json.dumps({"trace": trace, "observations": obs}, ensure_ascii=False)
    hits = [s for s in SECRETS if s in blob]
    check("SSE Trace 零明文敏感资产", not hits, f"命中={hits}" if hits else "IP/AKSK/HOST/GIT 全部脱敏")


def verify_batch_trace(trace: dict, obs: list[dict], mode: str) -> None:
    names = {o.get("name") for o in obs}
    meta = trace.get("metadata") or {}
    check("Batch Trace 存在", trace is not None, f"trace_id={trace.get('id')}")
    check("Batch 含 sbom_parse_and_denoise Span", "sbom_parse_and_denoise" in names)
    denoise = next((o for o in obs if o.get("name") == "sbom_parse_and_denoise"), {})
    dmeta = {**(denoise.get("metadata") or {}), **(denoise.get("output") or {})}
    check("去噪压缩率 denoise_compression_rate 记录",
          "denoise_compression_rate" in dmeta or "denoise_compression_rate" in meta,
          f"rate={dmeta.get('denoise_compression_rate', meta.get('denoise_compression_rate'))}")
    check("Batch 双轨统计（auto_ticketed/pending_approval）",
          "auto_ticketed_count" in meta and "pending_approval_count" in meta,
          f"auto={meta.get('auto_ticketed_count')} pending={meta.get('pending_approval_count')}")
    check("Batch 成本汇总 total_cost_usd > 0",
          float(meta.get("total_cost_usd") or 0) > 0,
          f"total_cost_usd={meta.get('total_cost_usd')}")
    check("Batch token 汇总",
          int(meta.get("total_input_tokens") or 0) + int(meta.get("total_output_tokens") or 0) > 0,
          f"in={meta.get('total_input_tokens')} out={meta.get('total_output_tokens')}")
    item_spans = [o for o in obs if o.get("name") == "vuln_item_triage"]
    check("Batch 逐条 vuln_item_triage Span", len(item_spans) >= 3,
          f"count={len(item_spans)}")
    gens = [o for o in obs if o.get("type") == "GENERATION"]
    check("Batch LLM Generation 存在", len(gens) >= 1, f"count={len(gens)}")
    if mode == "mock":
        check("mock Generation 带 mock_mode=True 标记",
              any((o.get("metadata") or {}).get("mock_mode") is True for o in gens))
        check("mock Generation 记录响应时延且不写伪 TTFT",
              all(obs_response_latency_ms(o) is not None
                  and o.get("completionStartTime") is None for o in gens),
              "response_latency_ms 存在，completionStartTime 不存在")
    blob = json.dumps({"trace": trace, "observations": obs}, ensure_ascii=False)
    hits = [s for s in SECRETS if s in blob]
    check("Batch Trace 零明文敏感资产", not hits, f"命中={hits}" if hits else "无注入资产明文")


def verify_fail_open() -> None:
    """刻意破坏：Langfuse 指向不可达端口，完整埋点调用绝不抛异常。"""
    import os

    from app.observability import langfuse_client as lf

    old_host = os.environ.get("LANGFUSE_HOST")
    old_enabled = os.environ.get("LANGFUSE_ENABLED")
    os.environ["LANGFUSE_HOST"] = "http://127.0.0.1:19999"
    os.environ["LANGFUSE_ENABLED"] = "true"
    lf.reset_langfuse()
    try:
        trace = lf.start_trace(
            name="triage.failopen.probe",
            session_id="fail-open-probe",
            tags=["fail_open"],
            input={"secret": FAKE_AKSK, "ip": FAKE_IP},
        )
        span = lf.start_span(trace, name="vector_retrieval", metadata={"top_k": 5})
        gen = lf.start_generation(
            trace, name="llm_triage_attempt_1", model="probe",
            input="hello", start_time=lf.utcnow(),
        )
        uc = lf.estimate_usage_and_cost(None, None, input_text="你好 hello", output_text="ok")
        lf.safe_end(gen, output="ok", usage=lf.usage_payload(uc),
                    metadata={"response_latency_ms": 1.0})
        lf.safe_end(span, output={"recalled_parent_count": 0})
        lf.safe_update(trace, tags=["fail_open", "done"], output={"final_action": "ok"})
        lf.flush_langfuse()
        check("Fail-Open：不可达 Langfuse 埋点全程无异常", True,
              "host=http://127.0.0.1:19999，trace/span/generation/flush 均静默完成")
    except Exception as exc:  # noqa: BLE001
        check("Fail-Open：不可达 Langfuse 埋点全程无异常", False,
              f"{type(exc).__name__}: {exc}")
    finally:
        if old_host is None:
            os.environ.pop("LANGFUSE_HOST", None)
        else:
            os.environ["LANGFUSE_HOST"] = old_host
        if old_enabled is not None:
            os.environ["LANGFUSE_ENABLED"] = old_enabled
        lf.reset_langfuse()

    # 补充：LANGFUSE_ENABLED=false 时全 NoOp
    os.environ["LANGFUSE_ENABLED"] = "false"
    lf.reset_langfuse()
    try:
        t = lf.start_trace(name="noop")
        s = lf.start_span(t, name="x")
        g = lf.start_generation(t, name="y")
        lf.safe_end(g)
        lf.safe_end(s)
        lf.safe_update(t, tags=["noop"])
        lf.flush_langfuse()
        check("Fail-Open：LANGFUSE_ENABLED=false 全 NoOp",
              isinstance(t, lf.NoOpTrace) and isinstance(s, lf.NoOpSpan)
              and isinstance(g, lf.NoOpGeneration))
    except Exception as exc:  # noqa: BLE001
        check("Fail-Open：LANGFUSE_ENABLED=false 全 NoOp", False, str(exc))
    finally:
        if old_enabled is None:
            os.environ.pop("LANGFUSE_ENABLED", None)
        else:
            os.environ["LANGFUSE_ENABLED"] = old_enabled
        lf.reset_langfuse()


def print_tree(label: str, trace: dict, obs: list[dict]) -> None:
    print(f"\n=== {label} Span 树摘要 ===")
    meta = trace.get("metadata") or {}
    print(f"Trace: {trace.get('name')}  id={trace.get('id')}")
    print(f"  session={trace.get('sessionId')}  user={trace.get('userId')}  tags={trace.get('tags')}")
    interesting = (
        "denoise_compression_rate", "auto_ticketed_count", "pending_approval_count",
        "ignored_dev_count", "total_input_tokens", "total_output_tokens",
        "total_cost_usd", "avg_response_latency_ms", "final_action",
    )
    top = {k: meta[k] for k in interesting if k in meta}
    if top:
        print(f"  顶层汇总: {json.dumps(top, ensure_ascii=False)}")
    by_parent: dict[str | None, list[dict]] = {}
    for o in obs:
        by_parent.setdefault(o.get("parentObservationId"), []).append(o)

    def walk(parent_id: str | None, depth: int) -> None:
        for o in sorted(by_parent.get(parent_id, []), key=lambda x: x.get("startTime") or ""):
            dur = duration_ms(o)
            response_latency = obs_response_latency_ms(o)
            ti, to = obs_tokens(o)
            cost = obs_cost(o)
            ometa = o.get("metadata") or {}
            extras = []
            if dur is not None:
                extras.append(f"{dur:.0f}ms")
            if response_latency is not None:
                extras.append(f"响应时延={response_latency:.0f}ms")
            if ti or to:
                extras.append(f"tokens={ti}+{to}")
            if cost:
                extras.append(f"${cost:.6f}")
            if ometa.get("outcome"):
                extras.append(f"outcome={ometa['outcome']}")
            if ometa.get("denoise_compression_rate") is not None:
                extras.append(f"压缩率={ometa['denoise_compression_rate']}")
            if ometa.get("mock_mode"):
                extras.append("mock")
            print(f"  {'  ' * depth}├─ {o.get('name')} [{o.get('type')}] " + " ".join(extras))
            walk(o.get("id"), depth + 1)

    walk(None, 0)


def main() -> int:
    parser = argparse.ArgumentParser(description="Day 21 Langfuse 验收")
    parser.add_argument("--batch-mode", choices=["mock", "real"], default="mock")
    args = parser.parse_args()

    # 1. Langfuse 健康检查
    try:
        resp = httpx.get(f"{LANGFUSE_HOST}/api/public/health", timeout=5.0)
        check("Langfuse 健康检查", resp.status_code == 200, resp.text[:120])
    except Exception as exc:  # noqa: BLE001
        check("Langfuse 健康检查", False, f"{type(exc).__name__}: {exc}")
        return finish()

    with httpx.Client(timeout=60.0) as client:
        token, user = login(client)
        check("API 登录取 JWT", bool(token), f"user={user['username']} tenant={user['tenant_id']}")
        sse_vuln, batch_vulns = pick_vulns()
        print(f"      SSE 样本: {sse_vuln['cve_id']} {sse_vuln['pkg_name']} (id={sse_vuln['id']})")

        # 2. 单条 SSE（注入模拟敏感资产）
        sse = run_sse(client, token, sse_vuln)
        # 若追问被低相似度护栏短路（llm_called=false，无 GENERATION），
        # 补一次默认一键研判（无 question，build_query 政策域检索稳定过阈），
        # 保证验收覆盖真实 LLM Generation / 整体响应时延 / 成本链路。
        by_name = dict(sse["events"])
        if not by_name.get("triage_result", {}).get("llm_called"):
            print("      追问被低相似度短路，补跑默认一键研判以覆盖 LLM Generation…")
            sse = run_sse_default(client, token, sse_vuln)

        # 3. 批量 Celery
        batch = run_batch(client, token, batch_vulns, args.batch_mode)

        # 4. Langfuse Trace 断言（轮询 <=15s）
        sse_trace, batch_trace = wait_traces(client, sse_vuln["cve_id"], batch["task_id"])
        if sse_trace is None:
            check("SSE Trace 存在", False, "15s 内未检索到 triage.sse.single")
        else:
            sse_obs = fetch_observations(client, sse_trace["id"])
            verify_sse_trace(sse_trace, sse_obs, sse["outcome"])
        if batch_trace is None:
            check("Batch Trace 存在", False, "15s 内未检索到 triage.batch.celery")
        else:
            batch_obs = fetch_observations(client, batch_trace["id"])
            verify_batch_trace(batch_trace, batch_obs, args.batch_mode)

    # 5. 刻意破坏（Fail-Open）
    verify_fail_open()

    # 6. Span 树摘要
    if sse_trace is not None:
        with httpx.Client(timeout=30.0) as client:
            print_tree("SSE 单条研判", sse_trace, fetch_observations(client, sse_trace["id"]))
    if batch_trace is not None:
        with httpx.Client(timeout=30.0) as client:
            print_tree("Celery 批量研判", batch_trace, fetch_observations(client, batch_trace["id"]))

    return finish()


def finish() -> int:
    failed = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n{'=' * 60}\n总计 {len(RESULTS)} 项检查，失败 {len(failed)} 项")
    if failed:
        for name in failed:
            print(f"  FAIL: {name}")
        return 1
    print("Day 21 验收全部通过 ✅")
    return 0


if __name__ == "__main__":
    sys.exit(main())
