#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Measure Nginx SSE event arrival times using only the Python standard library."""

from __future__ import annotations

import argparse
import json
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

DEFAULT_BASE_URL = "http://127.0.0.1"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Login and print elapsed_ms / interval_ms for every SSE event line. "
            "Run once with Nginx proxy_buffering on and once with it off."
        )
    )
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL)
    parser.add_argument("--scan-id", required=True)
    locator = parser.add_mutually_exclusive_group(required=True)
    locator.add_argument("--cve-id")
    locator.add_argument("--vuln-id", type=int)
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--question")
    parser.add_argument("--username", default="dev_team_a")
    parser.add_argument("--password", default="dev123456")
    parser.add_argument(
        "--chaos-mode",
        choices=("mid_stream_error", "http_500"),
        help="Optional existing Day 9 fault injection; requires ENABLE_FAULT_INJECTION=true.",
    )
    parser.add_argument("--label", default="unlabeled")
    parser.add_argument("--timeout", type=float, default=300.0)
    args = parser.parse_args()
    args.base_url = args.base_url.rstrip("/")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")
    return args


def main() -> int:
    args = parse_args()
    opener = build_opener(ProxyHandler({}))
    login_request = Request(
        f"{args.base_url}/api/auth/login",
        data=json.dumps(
            {"username": args.username, "password": args.password}
        ).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with opener.open(login_request, timeout=args.timeout) as response:
        login_body = json.loads(response.read().decode("utf-8"))
    token = login_body["access_token"]
    print(f"login_ok username={args.username}", flush=True)

    payload: dict[str, object] = {"scan_id": args.scan_id, "top_k": args.top_k}
    if args.cve_id is not None:
        payload["cve_id"] = args.cve_id
    if args.vuln_id is not None:
        payload["vuln_id"] = args.vuln_id
    if args.question is not None:
        payload["question"] = args.question
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "text/event-stream",
        "Accept-Encoding": "identity",
        "Cache-Control": "no-cache",
    }
    if args.chaos_mode:
        headers["X-Chaos-Mode"] = args.chaos_mode
    stream_request = Request(
        f"{args.base_url}/api/v1/triage/structured-stream",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    print(
        f"stream_start label={args.label} "
        f"url={args.base_url}/api/v1/triage/structured-stream",
        flush=True,
    )
    started = time.perf_counter()
    previous_elapsed_ms: float | None = None
    event_count = 0
    with opener.open(stream_request, timeout=args.timeout) as response:
        print(
            f"http_status={response.status} elapsed_ms={(time.perf_counter() - started) * 1000:.1f}",
            flush=True,
        )
        for raw_line in response:
            line = raw_line.decode("utf-8").rstrip("\r\n")
            if not line.startswith("event:"):
                continue
            elapsed_ms = (time.perf_counter() - started) * 1000
            interval_ms = (
                0.0 if previous_elapsed_ms is None else elapsed_ms - previous_elapsed_ms
            )
            event_name = line[len("event:") :].strip()
            print(
                f"elapsed_ms={elapsed_ms:.1f} interval_ms={interval_ms:.1f} "
                f"event: {event_name}",
                flush=True,
            )
            previous_elapsed_ms = elapsed_ms
            event_count += 1
    total_ms = (time.perf_counter() - started) * 1000
    print(
        f"stream_end label={args.label} events={event_count} total_elapsed_ms={total_ms:.1f}",
        flush=True,
    )
    return 0 if event_count > 0 else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        print(f"HTTP {exc.code} {exc.reason}: {body}", file=sys.stderr, flush=True)
        raise SystemExit(1) from None
    except (URLError, TimeoutError, KeyError, json.JSONDecodeError) as exc:
        print(f"Verification failed: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        raise SystemExit(130) from None
