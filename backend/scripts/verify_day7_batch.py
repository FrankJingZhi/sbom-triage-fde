#!/usr/bin/env python3
"""Day 7 专项验收：20 次真实研判压测 + 2 个库外无关问题短路验证。

验收指标（全部打印）：
  - total_runs=20
  - json_parse_errors=0        （结构化输出必须全部通过 pydantic 硬校验）
  - hallucinated_versions=0    （每条 upgrade 推荐版本反查 pkg_registry_index）
  - retry_triggered_count      （Instructor 自动重试触发总次数）
  - manual_review_count        （含护栏安全降级）
  - 2 个库外无关问题：打印 max_similarity / action / llm_called=False 日志证据

运行方式（仓库根目录，需可访问 DB / Embedding / LLM 网关）：
    uv --project backend run python backend/scripts/verify_day7_batch.py
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

# --- 路径引导：保证从仓库根目录运行时可导入 backend 下的 app 包 -------------
REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# 显式 UTF-8：标准输出/错误统一 UTF-8，避免 Windows 控制台 GBK 编码报错
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

# 顶部加载项目根目录 .env（不覆盖已导出的环境变量）
from dotenv import load_dotenv  # noqa: E402

load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)
if (BACKEND_DIR / ".env").is_file():
    load_dotenv(BACKEND_DIR / ".env", encoding="utf-8", override=False)

from sqlalchemy import text  # noqa: E402

from app.db.session import SessionLocal  # noqa: E402
from app.services.triage_guardrail import (  # noqa: E402
    LOW_SIMILARITY_THRESHOLD,
    check_version_exists,
    ecosystem_for_vuln,
    run_guarded_triage,
)

# 护栏结构化日志（GUARDRAIL_*）直接打到 stdout，作为验收证据
logging.basicConfig(
    level=logging.INFO,
    stream=sys.stdout,
    format="%(levelname)s %(name)s %(message)s",
)

TOTAL_RUNS = 20
OFF_TOPIC_QUESTIONS = ["请给我一份红烧肉的菜谱", "2026年世界杯冠军是谁"]

# 真实合规追问（与库内 vuln_sla_policy_v1.pdf 的 SLA 条款同主题，实测相似度
# 约 0.77 > 0.72）：用于驱动“真实可升级漏洞”走 LLM + 离线版本硬校验路径。
UPGRADE_QUESTION = (
    "CVSS severity bands and remediation SLA: CRITICAL vulnerabilities must be "
    "upgraded to the official fixed version within how many days?"
)
# 走 LLM 路径的样本数（其余为纯漏洞轮询的边界样本，验证低相似度短路）
LLM_PATH_RUNS = 12

FETCH_VULNS_SQL = text(
    """
    SELECT id, scan_id, cve_id, pkg_name, installed_version, fixed_version,
           severity, pkg_path, dep_scope
    FROM sbom_vulns
    WHERE cve_id LIKE 'CVE-%'
    ORDER BY id
    """
)
COUNT_REGISTRY_SQL = text("SELECT COUNT(*) FROM pkg_registry_index")

REPORT_PATH = BACKEND_DIR / "scripts" / "day7_batch_report.json"


def _ensure_registry_seeded(db) -> int:
    """离线制品库为空时自动执行幂等种子脚本（Day 6 已交付）。"""
    count = int(db.execute(COUNT_REGISTRY_SQL).scalar() or 0)
    if count == 0:
        print("pkg_registry_index 为空，自动执行幂等种子脚本 seed_pkg_registry.py ...")
        sys.path.insert(0, str(BACKEND_DIR / "scripts"))
        import seed_pkg_registry

        seed_pkg_registry.main()
        count = int(db.execute(COUNT_REGISTRY_SQL).scalar() or 0)
    print(f"pkg_registry_index 版本记录数：{count}")
    return count


def _is_json_parse_error(error: str | None) -> bool:
    if not error:
        return False
    lowered = error.lower()
    return any(token in lowered for token in ("jsondecode", "json decode", "invalid json", "expecting value"))


def _build_run_plan(db, vulns: list[dict]) -> list[tuple[dict, str | None]]:
    """构造 20 次压测计划：真实可升级漏洞（带合规追问）+ 边界轮询样本。

    可升级样本要求 fixed_version 非空且首个修复版本真实存在于
    pkg_registry_index，保证升级类输出有真实版本可选。
    """
    upgradeable: list[dict] = []
    for vuln in vulns:
        fixed = (vuln.get("fixed_version") or "").split(",")[0].strip().lstrip("v")
        if not fixed:
            continue
        ecosystem = ecosystem_for_vuln(db, vuln)
        if check_version_exists(db, ecosystem, vuln["pkg_name"], fixed):
            upgradeable.append(vuln)
    plan: list[tuple[dict, str | None]] = []
    for i in range(min(LLM_PATH_RUNS, len(upgradeable))):
        plan.append((upgradeable[i % len(upgradeable)], UPGRADE_QUESTION))
    while len(plan) < TOTAL_RUNS:
        i = len(plan) - min(LLM_PATH_RUNS, len(upgradeable))
        plan.append((vulns[i % len(vulns)], None))
    print(
        f"样本计划：可升级漏洞（带合规追问）{min(LLM_PATH_RUNS, len(upgradeable))} 次"
        f" + 边界轮询 {TOTAL_RUNS - min(LLM_PATH_RUNS, len(upgradeable))} 次"
    )
    return plan


def main() -> int:
    failures: list[str] = []
    run_records: list[dict] = []
    json_parse_errors = 0
    hallucinated_versions = 0
    retry_triggered_count = 0
    manual_review_count = 0
    run_errors = 0
    llm_called_count = 0

    with SessionLocal() as db:
        if _ensure_registry_seeded(db) == 0:
            print("FATAL: pkg_registry_index 仍为空，无法做离线版本硬校验")
            return 2
        vulns = [dict(row) for row in db.execute(FETCH_VULNS_SQL).mappings().all()]
        if not vulns:
            print("FATAL: sbom_vulns 中没有 CVE 格式漏洞样本，请先导入 SBOM")
            return 2
        print(f"漏洞样本数：{len(vulns)}（轮询执行 {TOTAL_RUNS} 次真实研判）")

        run_plan = _build_run_plan(db, vulns)
        for i, (vuln, question) in enumerate(run_plan):
            label = f"[run {i + 1:02d}/{TOTAL_RUNS}] {vuln['cve_id']} {vuln['pkg_name']}@{vuln['installed_version']}"
            try:
                outcome = run_guarded_triage(db, vuln, question=question)
            except Exception as exc:  # 网络/网关等基础设施异常：记录后继续
                run_errors += 1
                message = f"{label} 执行异常：{type(exc).__name__}: {exc}"
                print(message)
                failures.append(message)
                run_records.append({"run": i + 1, "cve_id": vuln["cve_id"], "error": str(exc)[:300]})
                continue

            result = outcome.result
            retry_triggered_count += outcome.retry_count
            if outcome.llm_called:
                llm_called_count += 1
            if result.action == "manual_review":
                manual_review_count += 1
            if _is_json_parse_error(outcome.error):
                json_parse_errors += 1

            # 幻觉版本反查：每条 upgrade 推荐版本逐一复核 pkg_registry_index
            version_ok = None
            if result.action == "upgrade" and result.recommended_version:
                ecosystem = ecosystem_for_vuln(db, vuln)
                version_ok = check_version_exists(db, ecosystem, vuln["pkg_name"], result.recommended_version)
                if not version_ok:
                    hallucinated_versions += 1
                    failures.append(f"{label} 幻觉版本：{result.recommended_version}")

            print(
                f"{label} -> action={result.action} version={result.recommended_version} "
                f"max_similarity={outcome.max_similarity:.4f} llm_called={outcome.llm_called} "
                f"guardrail={outcome.guardrail} retries={outcome.retry_count} "
                f"version_in_registry={version_ok}"
            )
            run_records.append(
                {
                    "run": i + 1,
                    "cve_id": vuln["cve_id"],
                    "pkg_name": vuln["pkg_name"],
                    "question": question,
                    "action": result.action,
                    "recommended_version": result.recommended_version,
                    "version_in_registry": version_ok,
                    "max_similarity": outcome.max_similarity,
                    "llm_called": outcome.llm_called,
                    "guardrail": outcome.guardrail,
                    "retry_count": outcome.retry_count,
                    "source_parent_ids": result.source_parent_ids,
                }
            )

        # --- 2 个库外无关问题：必须短路拦截，llm_called=False ---------------
        off_topic_records: list[dict] = []
        probe_vuln = vulns[0]
        for question in OFF_TOPIC_QUESTIONS:
            outcome = run_guarded_triage(db, probe_vuln, question=question)
            print(
                f"[off-topic] question={question!r} max_similarity={outcome.max_similarity:.6f} "
                f"action={outcome.result.action} llm_called={outcome.llm_called} "
                f"guardrail={outcome.guardrail} threshold={LOW_SIMILARITY_THRESHOLD}"
            )
            if outcome.llm_called or outcome.result.action != "manual_review":
                failures.append(f"库外问题未短路：{question!r}")
            off_topic_records.append(
                {
                    "question": question,
                    "max_similarity": outcome.max_similarity,
                    "action": outcome.result.action,
                    "llm_called": outcome.llm_called,
                    "guardrail": outcome.guardrail,
                }
            )

    print("\n========== Day 7 批量验收统计 ==========")
    print(f"total_runs={TOTAL_RUNS}")
    print(f"json_parse_errors={json_parse_errors}")
    print(f"hallucinated_versions={hallucinated_versions}")
    print(f"retry_triggered_count={retry_triggered_count}")
    print(f"manual_review_count={manual_review_count}")
    print(f"llm_called_count={llm_called_count}")
    print(f"run_errors={run_errors}")
    print(f"off_topic_llm_called={sum(1 for r in off_topic_records if r['llm_called'])}")

    report = {
        "total_runs": TOTAL_RUNS,
        "json_parse_errors": json_parse_errors,
        "hallucinated_versions": hallucinated_versions,
        "retry_triggered_count": retry_triggered_count,
        "manual_review_count": manual_review_count,
        "llm_called_count": llm_called_count,
        "run_errors": run_errors,
        "runs": run_records,
        "off_topic": off_topic_records,
        "failures": failures,
    }
    REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"报告已写入：{REPORT_PATH}")

    if json_parse_errors or hallucinated_versions or run_errors or failures:
        print("RESULT: FAIL")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

