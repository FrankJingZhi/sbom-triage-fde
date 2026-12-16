"""Day 13：内网敏感资产前置脱敏 + 滑动窗口流式本地还原测试（纯本地，零网络/零 DB）。

覆盖三大验收 + 链路集成：
  1. 4 类资产全覆盖 + 零明文断言：假 AKSK / 内网 Git 路径 / 私服域名 /
     内网 IP 全部消失，github.com 等公开域名不被误杀，desanitize 100% 无损；
  2. 刻意破坏：1/2/3 字符步进与刻意在 __IP_1__ / __AKSK_1__ 正中间切开的
     chunk 序列，每次 feed() 输出绝不出现半截占位符，拼接 + flush 与
     预期明文 100% 精确相等；
  3. 并发/多请求隔离：两个 RequestSanitizer 实例映射完全隔离互不串台；
  4. 集成：free-text /stream 外发 messages 零明文 + [SANITIZER_OUTBOUND]
     日志 + delta 本地还原；结构化链路 LLM 回显占位符可还原、审计帧
     不含原文、Day 3/8 既有帧顺序不变。

测试数据一律为模拟假资产（AKIA…EXAMPLE 官方示例 / 10.x / *.corp 等）。

运行方式（仓库根目录）：
    uv --project backend run pytest backend/tests/test_day13_sanitizer.py -v
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)

from app.core.sanitizer import (  # noqa: E402
    RequestSanitizer,
    StreamDesanitizer,
)
from app.schemas.triage import VulnTriageResult  # noqa: E402
from app.services import structured_triage, triage_guardrail  # noqa: E402
from app.services import triage as triage_service  # noqa: E402
from app.services import triage_sse  # noqa: E402

# --- 模拟假资产（绝不涉及真实内网资产） --------------------------------------
FAKE_AKSK = "AKIAIOSFODNN7EXAMPLE"          # AWS 官方文档示例 Key
FAKE_GIT = "git@git.corp.local:sec/billing.git"
FAKE_HOST = "nexus.internal.corp:8081"
FAKE_IP = "10.24.8.15:9000"
PUBLIC_HOST = "github.com"

# 尾部未闭合占位符前缀（半截占位符）：_ / __ / __I / __IP_ / __AKSK_1_ 等
_TAIL_PARTIAL_RE = re.compile(r"_{1,2}[A-Z]*(?:_\d*_?)?$")
_FULL_PLACEHOLDER_RE = re.compile(r"__[A-Z]+_\d+__")


def _assert_no_partial_placeholder(text: str) -> None:
    """断言输出不含半截占位符：完整占位符不应出现（应已还原），
    尾部也不得残留任何未闭合占位符前缀（如 __IP / __AKSK / _1__）。"""
    assert not _FULL_PLACEHOLDER_RE.search(text), f"输出含未还原占位符：{text!r}"
    assert not _TAIL_PARTIAL_RE.search(text), f"输出尾部出现半截占位符：{text!r}"
    for fragment in ("__IP", "__AKSK", "__HOST", "__GIT", "_1__"):
        assert fragment not in text, f"输出含截断片段 {fragment!r}：{text!r}"


def _run_chunks(mapping: dict[str, str], expected: str, chunks: list[str]) -> None:
    """按给定 chunk 序列喂 StreamDesanitizer，逐帧断言 + 全量精确相等。"""
    desanitizer = StreamDesanitizer(mapping)
    outputs: list[str] = []
    for chunk in chunks:
        out = desanitizer.feed(chunk)
        _assert_no_partial_placeholder(out)
        outputs.append(out)
    tail = desanitizer.flush()
    _assert_no_partial_placeholder(tail)
    outputs.append(tail)
    assert "".join(outputs) == expected


# ---------------------------------------------------------------------------
# 测试 1：4 类资产全覆盖 + 零明文断言 + 无损还原
# ---------------------------------------------------------------------------
class TestSanitizeAllFourKinds:
    def test_four_kinds_redacted_public_domain_kept_lossless_restore(self):
        text = (
            f"部署脚本使用密钥 {FAKE_AKSK} 从 {FAKE_GIT} 拉取代码，"
            f"制品推送到私服 {FAKE_HOST}，服务运行在 {FAKE_IP}；"
            f"开源组件上游见 https://{PUBLIC_HOST}/lodash/lodash。"
        )
        sanitizer = RequestSanitizer()
        sanitized = sanitizer.sanitize(text)

        # 零明文断言：4 类敏感原文全部消失
        assert FAKE_AKSK not in sanitized
        assert FAKE_GIT not in sanitized
        assert FAKE_HOST not in sanitized
        assert FAKE_IP not in sanitized
        # 连内嵌片段也不允许残留（host/IP 不带端口同样不得泄露）
        assert "git.corp.local" not in sanitized
        assert "nexus.internal.corp" not in sanitized
        assert "10.24.8.15" not in sanitized

        # 公开域名不被误杀
        assert PUBLIC_HOST in sanitized
        assert f"https://{PUBLIC_HOST}/lodash/lodash" in sanitized

        # 确定性占位符格式
        for placeholder in ("__AKSK_1__", "__GIT_1__", "__HOST_1__", "__IP_1__"):
            assert placeholder in sanitized

        # 审计记录：类型 / 占位符 / 原文一一对应
        records = sanitizer.get_audit_records()
        assert {r["type"] for r in records} == {"AKSK", "GIT", "HOST", "IP"}
        by_type = {r["type"]: r for r in records}
        assert by_type["AKSK"] == {
            "type": "AKSK", "placeholder": "__AKSK_1__", "original": FAKE_AKSK,
        }
        assert by_type["GIT"]["original"] == FAKE_GIT
        assert by_type["HOST"]["original"] == FAKE_HOST
        assert by_type["IP"]["original"] == FAKE_IP

        # 100% 无损还原
        assert sanitizer.desanitize(sanitized) == text

    def test_same_value_same_placeholder_across_calls(self):
        sanitizer = RequestSanitizer()
        first = sanitizer.sanitize(f"主机 {FAKE_IP} 与密钥 {FAKE_AKSK}")
        second = sanitizer.sanitize(f"再次访问 {FAKE_IP}，密钥仍为 {FAKE_AKSK}")
        assert first.count("__IP_1__") == 1 and second.count("__IP_1__") == 1
        assert first.count("__AKSK_1__") == 1 and second.count("__AKSK_1__") == 1
        assert "__IP_2__" not in second and "__AKSK_2__" not in second
        # 重复命中不产生新审计记录
        assert len(sanitizer.get_audit_records()) == 2

    def test_priority_git_url_not_shredded_by_host_ip(self):
        """Git URL 优先整体占位，内部 host/IP 不再被低优先级拆碎。"""
        text = (
            "仓库 git@git.corp.local:sec/billing.git 与 "
            "https://gitlab.internal.corp/sec/billing.git 与 "
            "ssh://git@10.24.8.15:2222/sec/billing.git"
        )
        sanitizer = RequestSanitizer()
        sanitized = sanitizer.sanitize(text)
        assert "git.corp.local" not in sanitized
        assert "gitlab.internal.corp" not in sanitized
        assert "10.24.8.15" not in sanitized
        assert sanitized.count("__GIT_") == 3
        assert sanitizer.desanitize(sanitized) == text

    def test_more_secret_patterns_and_rfc1918_coverage(self):
        secrets = [
            "LTAI5tFakeAliyunKey123456",
            "AKIA_MOCK_TEST_9876543210",       # 含下划线的非标准 mock Key（容错分支）
            "ASIAIOSFODNN7EXAMPLE",            # AWS STS 临时凭证前缀
            "sk-abcdefghijklmnopqrstuvwx",
            "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1",
            "glpat-" + "x9Y8z7W6v5U4t3S2r1Q0",
        ]
        ips = ["10.0.0.1", "172.16.3.4", "172.31.255.254", "192.168.1.100:443", "127.0.0.1:8080"]
        text = " ".join(secrets + ips)
        sanitizer = RequestSanitizer()
        sanitized = sanitizer.sanitize(text)
        for secret in secrets + ips:
            assert secret not in sanitized
        assert sanitizer.desanitize(sanitized) == text

    def test_public_domains_and_versions_not_false_positive(self):
        text = (
            "参考 github.com、nvd.nist.gov、pypi.org、registry.npmjs.org、"
            "docs.python.org；版本 1.2.3.4 与公网 IP 8.8.8.8、172.32.0.1 不脱敏。"
        )
        sanitizer = RequestSanitizer()
        assert sanitizer.sanitize(text) == text
        assert sanitizer.get_audit_records() == []

    def test_nonstandard_underscore_aksk_variants_redacted(self):
        """AKSK 容错分支：含下划线的非标准 AKIA/ASIA 变体同样整体脱敏，
        标准 20 位 Key 行为不回退，短前缀 / 尾随下划线不误吞。"""
        variants = [
            "AKIA_MOCK_TEST_9876543210",
            "ASIA_MOCK_TEST_9876543210",
            "AKIA_MOCKTEST9876543210",
        ]
        for key in variants:
            sanitizer = RequestSanitizer()
            sanitized = sanitizer.sanitize(f"排查用模拟 AK：{key}，请确认。")
            assert key not in sanitized
            assert "__AKSK_1__" in sanitized
            records = sanitizer.get_audit_records()
            assert records[0]["original"] == key
            assert sanitizer.desanitize(sanitized) == f"排查用模拟 AK：{key}，请确认。"
        # 标准 Key 严格分支优先：占位符与还原行为与既有完全一致
        sanitizer = RequestSanitizer()
        assert sanitizer.sanitize(FAKE_AKSK) == "__AKSK_1__"
        # 尾随下划线不被吞（还原后语境完整）；过短前缀不触发
        sanitizer = RequestSanitizer()
        text = "AKIA_MOCK_TEST_9876543210_ 与 AKIA_SHORT_1 与 AKIAMOCK"
        sanitized = sanitizer.sanitize(text)
        assert "AKIA_SHORT_1" in sanitized and "AKIAMOCK" in sanitized
        assert sanitizer.desanitize(sanitized) == text

    def test_markdown_escaped_git_url_redacted_whole(self):
        """GIT 容忍 Markdown 反斜杠转义 scheme：https\\:// 整链占位，
        仓库路径绝不明文外发；desanitize 无损还原（含反斜杠）。"""
        escaped = "https\\://git.mock-corp.internal/sec/demo-app.git"
        text = f"仓库 [{escaped}]({escaped}) 的依赖风险"
        sanitizer = RequestSanitizer()
        sanitized = sanitizer.sanitize(text)
        assert escaped not in sanitized
        assert "git.mock-corp.internal" not in sanitized
        assert "/sec/demo-app.git" not in sanitized
        assert sanitized.count("__GIT_1__") == 2
        assert "__HOST_" not in sanitized  # host 被 GIT 整体吞并，不拆碎
        assert sanitizer.desanitize(sanitized) == text


# ---------------------------------------------------------------------------
# 测试 2：刻意破坏——逐字符与跨边界截断流式还原
# ---------------------------------------------------------------------------
class TestStreamDesanitizerBreakage:
    @pytest.fixture()
    def answer_fixture(self):
        sanitizer = RequestSanitizer()
        source = (
            f"结论：组件部署于 {FAKE_IP}，制品仓库为 {FAKE_HOST}，"
            f"代码来自 {FAKE_GIT}，调用凭证 {FAKE_AKSK} 已轮换；"
            f"再次确认主机 {FAKE_IP} 与凭证 {FAKE_AKSK}。"
        )
        sanitized = sanitizer.sanitize(source)
        # LLM 模拟回答 = 脱敏后文本（含多个/重复占位符），预期输出 = 原明文
        return sanitizer.get_mapping(), sanitized, source

    @pytest.mark.parametrize("step", [1, 2, 3])
    def test_fixed_step_chunks_never_leak_partial(self, answer_fixture, step):
        mapping, llm_answer, expected = answer_fixture
        chunks = [llm_answer[i:i + step] for i in range(0, len(llm_answer), step)]
        _run_chunks(mapping, expected, chunks)

    def test_deliberate_cut_in_middle_of_ip_and_aksk(self, answer_fixture):
        mapping, llm_answer, expected = answer_fixture
        # 单趟扫描：每个 __IP_1__ / __AKSK_1__ 出现处都在正中间切一刀
        cut_points = sorted(
            m.start() + len(m.group(0)) // 2
            for m in re.finditer(r"__IP_1__|__AKSK_1__", llm_answer)
        )
        assert len(cut_points) >= 4  # IP x2 + AKSK x2 全部被切
        bounds = [0, *cut_points, len(llm_answer)]
        chunks = [llm_answer[a:b] for a, b in zip(bounds, bounds[1:]) if b > a]
        # 确认确实发生了截断（chunk 边界落在占位符正中间）
        # __IP_1__ 长度 8 -> 前半 "__IP"；__AKSK_1__ 长度 10 -> 前半 "__AKS"
        assert any(c.endswith("__IP") for c in chunks)
        assert any(c.endswith("__AKS") for c in chunks)
        _run_chunks(mapping, expected, chunks)

    def test_single_underscore_and_long_tail_window(self):
        """尾部 '_' / '__' / '__HOST_1_' 等潜在未闭合片段必须扣留，窗口不超上限。"""
        mapping = {"__HOST_1__": "nexus.internal.corp:8081", "__IP_1__": "10.24.8.15:9000"}
        desanitizer = StreamDesanitizer(mapping)
        assert desanitizer.feed("主机 __IP_1") == "主机 "
        # 扣留的 __IP_1 与本次 __ 拼成完整占位符 -> 还原
        assert desanitizer.feed("__ 部署在 __HOST_1__") == "10.24.8.15:9000 部署在 nexus.internal.corp:8081"
        assert desanitizer.feed("，端口见 __IP_1__") == "，端口见 10.24.8.15:9000"
        # 尾部单下划线：扣留到 flush，不丢尾字
        assert desanitizer.feed("。_") == "。"
        assert desanitizer.flush() == "_"

    def test_flush_does_not_drop_tail_characters(self):
        mapping = {"__IP_1__": "10.24.8.15:9000"}
        desanitizer = StreamDesanitizer(mapping)
        out1 = desanitizer.feed("地址 __IP_1__ 结尾_")
        out2 = desanitizer.flush()
        assert out1 + out2 == "地址 10.24.8.15:9000 结尾_"

    def test_empty_mapping_passthrough(self):
        desanitizer = StreamDesanitizer({})
        assert desanitizer.feed("普通文本 __IP_1__ 原样") == "普通文本 __IP_1__ 原样"
        assert desanitizer.flush() == ""

    def test_unknown_placeholder_kept_verbatim(self):
        mapping = {"__IP_1__": "10.24.8.15:9000"}
        desanitizer = StreamDesanitizer(mapping)
        text = "已知 __IP_1__ 未知 __IP_9__ 保留"
        out = "".join(desanitizer.feed(ch) for ch in text) + desanitizer.flush()
        assert out == "已知 10.24.8.15:9000 未知 __IP_9__ 保留"


# ---------------------------------------------------------------------------
# 测试 3：并发/多请求隔离
# ---------------------------------------------------------------------------
class TestRequestIsolation:
    def test_two_tenants_mappings_fully_isolated(self):
        tenant_a = RequestSanitizer()
        tenant_b = RequestSanitizer()
        ip_a, ip_b = "10.1.1.1:8080", "10.2.2.2:9090"
        sa = tenant_a.sanitize(f"tenant_a 主机 {ip_a}")
        sb = tenant_b.sanitize(f"tenant_b 主机 {ip_b}")
        # 各自从 1 编号，映射互不串台
        assert sa == "tenant_a 主机 __IP_1__"
        assert sb == "tenant_b 主机 __IP_1__"
        assert tenant_a.get_mapping() == {"__IP_1__": ip_a}
        assert tenant_b.get_mapping() == {"__IP_1__": ip_b}
        # 交叉还原绝不泄露对方租户资产：即使占位符同名，也只映射本实例的值
        assert ip_b not in tenant_a.desanitize(sb)
        assert ip_a not in tenant_b.desanitize(sa)
        assert tenant_a.desanitize(sa) == f"tenant_a 主机 {ip_a}"
        assert tenant_b.desanitize(sb) == f"tenant_b 主机 {ip_b}"
        # 未知占位符保持原样
        assert tenant_a.desanitize("__IP_9__") == "__IP_9__"
        # 审计记录同样隔离
        assert [r["original"] for r in tenant_a.get_audit_records()] == [ip_a]
        assert [r["original"] for r in tenant_b.get_audit_records()] == [ip_b]

    def test_concurrent_threads_no_cross_talk(self):
        results: dict[str, tuple[str, dict]] = {}
        barrier = threading.Barrier(8)

        def worker(tenant: str, ip: str) -> None:
            sanitizer = RequestSanitizer()
            barrier.wait()  # 强制并发同时进入
            sanitized = sanitizer.sanitize(f"{tenant} -> {ip} / {ip}")
            restored = sanitizer.desanitize(sanitized)
            results[tenant] = (restored, sanitizer.get_mapping())

        threads = [
            threading.Thread(target=worker, args=(f"tenant_{i}", f"10.0.{i}.1"))
            for i in range(8)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for i in range(8):
            tenant, ip = f"tenant_{i}", f"10.0.{i}.1"
            restored, mapping = results[tenant]
            assert restored == f"{tenant} -> {ip} / {ip}"
            assert mapping == {"__IP_1__": ip}


# ---------------------------------------------------------------------------
# 集成 1：free-text /stream —— 外发零明文 + 审计日志 + delta 本地还原
# ---------------------------------------------------------------------------
def _fake_embedding(monkeypatch):
    emb = MagicMock()
    emb.embed_query.return_value = [0.0] * 1024
    monkeypatch.setattr(triage_service, "get_embedding_client", lambda: emb)
    monkeypatch.setattr(triage_guardrail, "get_embedding_client", lambda: emb)
    return emb


def _citation_with_sensitive() -> dict:
    content = (
        f"高危漏洞须在 7 日内修复；制品私服 {FAKE_HOST}，"
        f"仓库 git@git.corp.local:sec/billing.git，节点 {FAKE_IP}。"
    )
    return {
        "parent_id": 1, "similarity": 0.9,
        "doc_name": "Day13模拟规范", "section_title": "3.2 处置规则",
        "page_num": 1, "bbox": [0.0, 0.0, 1.0, 1.0], "is_table": False,
        "content_md": content, "content_preview": content[:200], "index": 1,
    }


def _vuln_with_sensitive() -> dict:
    return {
        "id": 1, "scan_id": "scan-day13", "cve_id": "CVE-2025-40013",
        "pkg_name": "day13-mock-pkg", "installed_version": "1.0.0",
        "fixed_version": "2.0.0", "severity": "HIGH",
        "dep_scope": "runtime_direct",
        "pkg_path": f"/srv/{FAKE_IP}/app/package.json",
    }


class _FakeCompletions:
    def __init__(self, state: dict):
        self._state = state

    async def create(self, **kwargs):
        self._state["messages"] = kwargs["messages"]
        answer = self._state["answer"]

        async def gen():
            for i in range(0, len(answer), 3):
                yield SimpleNamespace(
                    choices=[SimpleNamespace(delta=SimpleNamespace(content=answer[i:i + 3]))]
                )

        return gen()


class _FakeAsyncOpenAI:
    state: dict = {}

    def __init__(self, **kwargs):
        self.chat = SimpleNamespace(completions=_FakeCompletions(type(self).state))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _parse_frames(frames: list[str]) -> list[tuple[str, dict]]:
    events = []
    for frame in frames:
        lines = frame.strip().splitlines()
        ev = lines[0].removeprefix("event: ")
        data = json.loads(lines[1].removeprefix("data: "))
        events.append((ev, data))
    return events


def test_free_text_stream_outbound_zero_plaintext_and_delta_restored(
    monkeypatch, caplog
):
    _fake_embedding(monkeypatch)
    monkeypatch.setattr(
        triage_service, "retrieve_citations",
        lambda vec, k, scope=None: [_citation_with_sensitive()],
    )
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    monkeypatch.setenv("LLM_MODEL", "test-model")

    # 先算出该请求的脱敏形态，模拟 LLM 回答中回显占位符
    probe = RequestSanitizer()
    question = f"请评估 {FAKE_IP} 上的风险，密钥 {FAKE_AKSK} 是否需轮换？"
    llm_answer = (
        f"建议：主机 {probe.sanitize(FAKE_IP)} 立即升级；"
        f"凭证 {probe.sanitize(FAKE_AKSK)} 需轮换，制品库 "
        f"{probe.sanitize(FAKE_HOST)} 同步加固。"
    )
    expected_plain = (
        f"建议：主机 {FAKE_IP} 立即升级；凭证 {FAKE_AKSK} 需轮换，"
        f"制品库 {FAKE_HOST} 同步加固。"
    )
    state = {"messages": None, "answer": llm_answer}
    _FakeAsyncOpenAI.state = state
    monkeypatch.setattr(triage_service, "AsyncOpenAI", _FakeAsyncOpenAI)

    async def collect():
        return [
            frame async for frame in triage_service.stream_triage(
                _vuln_with_sensitive(), 5, question=question
            )
        ]

    with caplog.at_level(logging.INFO, logger="app.core.sanitizer"):
        frames = asyncio.run(collect())
    events = _parse_frames(frames)
    names = [ev for ev, _ in events]

    # Day 3 帧名与顺序不变：meta -> citations -> delta* -> (redaction_audit) -> done
    assert names[0] == "meta" and names[1] == "citations" and names[-1] == "done"
    assert "error" not in names

    # 外发 messages 零明文命中
    assert state["messages"] is not None
    outbound = json.dumps(state["messages"], ensure_ascii=False)
    for secret in (FAKE_AKSK, FAKE_GIT, FAKE_HOST, FAKE_IP,
                   "git.corp.local", "nexus.internal.corp", "10.24.8.15"):
        assert secret not in outbound, f"外发请求体泄露明文：{secret}"
    assert "__AKSK_1__" in outbound and "__IP_1__" in outbound

    # [SANITIZER_OUTBOUND] 结构化日志：完整 messages + 命中条数
    outbound_logs = [r for r in caplog.records if "[SANITIZER_OUTBOUND]" in r.message]
    assert outbound_logs, "缺少 [SANITIZER_OUTBOUND] 外发审计日志"
    payload = json.loads(outbound_logs[-1].message.split("[SANITIZER_OUTBOUND] ", 1)[1])
    assert payload["messages"] == state["messages"]
    assert payload["redaction_count"] >= 4
    assert payload["redaction_counts_by_type"]["AKSK"] >= 1
    assert payload["redaction_counts_by_type"]["IP"] >= 1

    # delta 拼接 = 本地还原后的明文（占位符绝不漏到前端）
    answer = "".join(d["content"] for ev, d in events if ev == "delta")
    assert answer == expected_plain
    assert "__" not in answer

    # 审计帧存在且 done 收尾
    by_name = dict(events)
    assert "redaction_audit" in by_name
    assert by_name["redaction_audit"]["records"]


# ---------------------------------------------------------------------------
# 集成 2：结构化链路 —— 占位符回显还原 + 审计帧无原文 + Day 8 帧序不变
# ---------------------------------------------------------------------------
def test_structured_stream_redaction_end_to_end(monkeypatch, caplog):
    _fake_embedding(monkeypatch)
    citation = _citation_with_sensitive()
    monkeypatch.setattr(
        triage_guardrail, "retrieve_citations",
        lambda vec, k, scope=None: [dict(citation)],
    )
    monkeypatch.setattr(
        triage_guardrail, "ecosystem_for_vuln", lambda db, vuln, scope=None: "npm"
    )
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    monkeypatch.setenv("LLM_MODEL", "test-model")

    vuln = _vuln_with_sensitive()
    captured: dict = {}

    def fake_runner(vuln_context, compliance_context, max_retries=3,
                    validation_context=None, retry_hook=None):
        captured["vuln_context"] = vuln_context
        captured["compliance_context"] = compliance_context
        # LLM 在 rationale 中回显占位符（模拟真实模型行为）
        return VulnTriageResult.model_validate({
            "cve_id": vuln["cve_id"], "pkg_name": vuln["pkg_name"],
            "action": "manual_review", "recommended_version": None,
            "confidence": 0.8,
            "rationale": f"节点 __IP_1__ 上的组件需人工复核，私服 __HOST_1__ 待加固。",
            "source_parent_ids": [1],
        }, context=validation_context)

    monkeypatch.setattr(triage_guardrail, "run_structured_triage", fake_runner)
    # run_guarded_triage 内部 desanitize 由 structured_triage 完成；替身直接
    # 返回占位符文本时，SSE 层用 outcome.redaction_audit 校验审计元信息。
    # 闭环契约：manual_review 降级统一进人工门禁（仅 pending，绝不建单）；
    # 本用例聚焦脱敏，挂起入库用替身截获（零 DB）。
    monkeypatch.setattr(
        triage_sse, "_dispatch_sync",
        lambda *a, **k: {
            "outcome": "pending_approval",
            "approval_id": "approval-day13-mock",
            "trigger_reason": "manual_review_requires_approval",
        },
    )

    async def collect():
        return [
            frame async for frame in triage_sse.stream_structured_triage(
                vuln, 5, question=f"{FAKE_AKSK} 是否需要轮换？"
            )
        ]

    frames = asyncio.run(collect())
    events = _parse_frames(frames)
    names = [ev for ev, _ in events]
    by_name = dict(events)

    # Day 8 帧序不变：meta -> citations -> triage_result -> ... -> done
    assert names[0] == "meta"
    assert names.index("citations") < names.index("triage_result")
    assert names[-1] == "done"
    # 闭环契约：manual_review 降级进人工门禁（hitl_pending + hitl_required=True）
    assert by_name["done"]["hitl_required"] is True
    assert by_name["hitl_pending"]["approval_id"] == "approval-day13-mock"

    # 传给 runner 的上下文零明文
    for secret in (FAKE_AKSK, FAKE_HOST, FAKE_IP, "git.corp.local", "10.24.8.15"):
        assert secret not in captured["vuln_context"]
        assert secret not in captured["compliance_context"]

    # 审计帧只含 type/placeholder，绝不含原文
    audit = by_name["redaction_audit"]["records"]
    assert audit and all(set(r) == {"type", "placeholder"} for r in audit)
    audit_json = json.dumps(audit, ensure_ascii=False)
    for secret in (FAKE_AKSK, FAKE_HOST, FAKE_IP):
        assert secret not in audit_json


def test_structured_runner_restores_echoed_placeholders(monkeypatch):
    """真实 run_structured_triage：外发脱敏 + rationale 占位符本地还原。"""
    monkeypatch.setenv("LLM_MODEL", "test-model")
    captured: dict = {}

    class _FakeInstructorClient:
        def __init__(self):
            self.hooks = SimpleNamespace(on=lambda *a, **k: None)
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

        def _create(self, **kwargs):
            captured["messages"] = kwargs["messages"]
            return VulnTriageResult.model_validate({
                "cve_id": "CVE-2025-40013", "pkg_name": "day13-mock-pkg",
                "action": "manual_review", "recommended_version": None,
                "confidence": 0.8,
                "rationale": "节点 __IP_1__ 需人工复核，凭证 __AKSK_1__ 待轮换。",
                "source_parent_ids": [1],
            })

    monkeypatch.setattr(structured_triage, "_build_client", lambda: _FakeInstructorClient())
    sanitizer = RequestSanitizer()
    vuln_context = sanitizer.sanitize(f"节点 {FAKE_IP}，凭证 {FAKE_AKSK}")
    result = structured_triage.run_structured_triage(
        vuln_context, "parent_id=1 模拟条款。", sanitizer=sanitizer
    )
    outbound = json.dumps(captured["messages"], ensure_ascii=False)
    assert FAKE_IP not in outbound and FAKE_AKSK not in outbound
    assert result.rationale == f"节点 {FAKE_IP} 需人工复核，凭证 {FAKE_AKSK} 待轮换。"
