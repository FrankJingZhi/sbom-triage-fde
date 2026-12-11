"""Day 12：租户与密级硬隔离验收测试（真实 PG + mock Embedding/LLM，零真实额度）。

覆盖 4 个必测场景 + 补充破坏面：
  1. internal_0day 模拟记录（MOCK-0DAY-ALPHA）入库后，sec_auditor Token
     检索该关键词召回条数 > 0（真实 SQL 硬过滤链路）；
  2. dev_team_a Token 检索同一关键词：SQL 层严格召回 0 条，
     Day 7 护栏短路降级 manual_review，llm_called=False（LLM 绝不被调用）；
  3. dev_team_a 刻意伪造 classification="internal_0day" /
     tenant_id="sec_audit" 查询参数 -> 403（绝不放宽权限）；
  4. sbom_vulns 中 tenant_id='sec_audit', classification='internal_0day'
     的模拟漏洞：sec_auditor 可查到，dev_team_a 查不到（列表/详情/研判定位）。

补充：迁移幂等（重复执行两次）、dev 上传 internal_0day 403、
sec 上传成功且父/子表密级与 1024 维向量正确落库、
resolve_access_scope 纯函数不信任 Token 中的 allowed_classifications Claim。

运行方式（仓库根目录；需可访问本机 PostgreSQL，不可达时自动 skip）：
    uv --project backend run pytest backend/tests/test_day12_tenant_isolation.py -v
"""

from __future__ import annotations

import json
import logging
import uuid
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import numpy as np
import psycopg
import pytest
from dotenv import load_dotenv
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)

from app.access import (  # noqa: E402
    GLOBAL_AUDIT_SCOPE,
    VALID_CLASSIFICATIONS,
    resolve_access_scope,
)
from app.auth import CurrentUser  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.schemas.triage import VulnTriageResult  # noqa: E402
from app.services import compliance_ingest, triage_guardrail  # noqa: E402
from app.services import triage as triage_service  # noqa: E402

MOCK_KEYWORD = "MOCK-0DAY-ALPHA"
MOCK_CVE = "CVE-2099-99999"
SEC_TENANT = "sec_audit"
MOCK_DOC_PATH = REPO_ROOT / "data" / "mock_internal_0day.md"


def _dsn() -> str:
    return settings.database_url.replace("postgresql+psycopg://", "postgresql://")


# --- 确定性 mock Embedding：含 MOCK-0DAY-ALPHA 的文本共享主方向 --------------
# 查询 "MOCK-0DAY-ALPHA" 与 0day 子块相似度 ≈ 1，与无关公共子块相似度 ≈ 0，
# 保证「sec 召回 > 0 / dev SQL 层召回 = 0」由 SQL 硬过滤而非相似度巧合决定。
def _fake_embed(text: str) -> list[float]:
    rng = np.random.default_rng(zlib.crc32(text.encode("utf-8")))
    vec = rng.standard_normal(1024) * 0.01
    if MOCK_KEYWORD in text:
        vec[0] += 1.0
    vec = vec / np.linalg.norm(vec)
    return vec.tolist()


class _FakeEmbeddingClient:
    def embed_query(self, text: str) -> list[float]:
        return _fake_embed(text)

    def embed_texts(self, texts) -> list[list[float]]:
        return [_fake_embed(t) for t in texts]


@pytest.fixture(scope="module")
def db_conn():
    try:
        conn = psycopg.connect(_dsn(), connect_timeout=5, autocommit=True)
    except psycopg.OperationalError as exc:
        pytest.skip(f"PostgreSQL 不可达，跳过落库测试：{exc}")
    # 幂等验证：init.sql 与 002 迁移各执行两次，均不得报错
    init_sql = (BACKEND_DIR / "db" / "init.sql").read_text(encoding="utf-8")
    mig_sql = (
        BACKEND_DIR / "db" / "migrations" / "002_add_tenant_classification.sql"
    ).read_text(encoding="utf-8")
    for _ in range(2):
        conn.execute(init_sql)
        conn.execute(mig_sql)
    yield conn
    conn.close()


def test_migration_idempotent_and_columns_present(db_conn):
    """迁移重复执行后三张表均有隔离字段、复合索引与密级 CHECK 约束。"""
    for table in ("compliance_parents", "compliance_children", "sbom_vulns"):
        cols = {
            row[0]
            for row in db_conn.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_name = %s",
                (table,),
            ).fetchall()
        }
        assert {"tenant_id", "classification"} <= cols, table
        idx = db_conn.execute(
            "SELECT 1 FROM pg_indexes WHERE tablename = %s "
            "AND indexname = %s",
            (table, f"idx_{table}_tenant_classification"),
        ).fetchone()
        assert idx is not None, f"{table} 缺少 (tenant_id, classification) 索引"
    # 存量数据默认补齐 shared/public（NOT NULL DEFAULT 回填）
    null_cnt = db_conn.execute(
        "SELECT COUNT(*) FROM compliance_parents "
        "WHERE tenant_id IS NULL OR classification IS NULL"
    ).fetchone()[0]
    assert null_cnt == 0


@pytest.fixture()
def seeded_0day(db_conn):
    """入库 internal_0day 合规父子块 + sec_audit 租户模拟漏洞（真实 1024 维向量）。"""
    suffix = uuid.uuid4().hex[:8]
    doc_name = f"mock_internal_0day_{suffix}.md"
    scan_id = f"scan-day12-{suffix}"

    content = MOCK_DOC_PATH.read_text(encoding="utf-8")
    parent_id = db_conn.execute(
        "INSERT INTO compliance_parents (doc_name, section_title, content_md, "
        "is_table, page_num, bbox, tenant_id, classification) "
        "VALUES (%s,%s,%s,false,1,%s,%s,%s) RETURNING id",
        (doc_name, "MOCK-0DAY-ALPHA 预警说明", content,
         json.dumps([0.0, 0.0, 1.0, 1.0]), SEC_TENANT, "internal_0day"),
    ).fetchone()[0]
    child_text = (
        f"{MOCK_KEYWORD}（虚构编号 {MOCK_CVE}）internal_0day 模拟预警："
        "仅安全审计角色 sec_auditor 可检索与研判，研发角色必须严格召回 0 条。"
    )
    child_id = db_conn.execute(
        "INSERT INTO compliance_children (parent_id, chunk_text, page_num, bbox, "
        "embedding, tenant_id, classification) "
        "VALUES (%s,%s,1,%s,%s::vector,%s,%s) RETURNING id",
        (parent_id, child_text, json.dumps([0.0, 0.0, 1.0, 1.0]),
         "[" + ",".join(repr(v) for v in _fake_embed(child_text)) + "]",
         SEC_TENANT, "internal_0day"),
    ).fetchone()[0]
    # 一条 shared/public 干扰子块（不含关键词）：验证过滤不误伤公共数据
    pub_parent_id = db_conn.execute(
        "INSERT INTO compliance_parents (doc_name, section_title, content_md, "
        "is_table, page_num, bbox) VALUES (%s,%s,%s,false,1,%s) RETURNING id",
        (f"day12_public_{suffix}.md", "公共条款",
         "HIGH 及以上级别漏洞须在 7 个自然日内升级至官方修复版本（模拟公共条款）。",
         json.dumps([0.0, 0.0, 1.0, 1.0])),
    ).fetchone()[0]
    pub_text = "HIGH 及以上级别漏洞须在 7 个自然日内升级至官方修复版本（模拟公共条款）。"
    db_conn.execute(
        "INSERT INTO compliance_children (parent_id, chunk_text, page_num, bbox, embedding) "
        "VALUES (%s,%s,1,%s,%s::vector)",
        (pub_parent_id, pub_text, json.dumps([0.0, 0.0, 1.0, 1.0]),
         "[" + ",".join(repr(v) for v in _fake_embed(pub_text)) + "]"),
    )
    # sec_audit / internal_0day 模拟漏洞（场景 4）
    vuln_id = db_conn.execute(
        "INSERT INTO sbom_vulns (scan_id, cve_id, pkg_name, installed_version, "
        "fixed_version, severity, pkg_path, dep_scope, raw_json, tenant_id, classification) "
        "VALUES (%s,%s,%s,%s,NULL,%s,%s,%s,%s,%s,%s) RETURNING id",
        (scan_id, MOCK_CVE, f"mock-0day-pkg-{suffix}", "1.0.0", "CRITICAL",
         "package.json", "runtime_direct",
         json.dumps({"PkgIdentifier": {"PURL": "pkg:npm/mock@1.0.0"}}),
         SEC_TENANT, "internal_0day"),
    ).fetchone()[0]
    # dev 可见的 shared/public 漏洞：供 dev 研判链路定位（检索仍须 0 召回）
    dev_vuln_id = db_conn.execute(
        "INSERT INTO sbom_vulns (scan_id, cve_id, pkg_name, installed_version, "
        "fixed_version, severity, pkg_path, dep_scope, raw_json) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (scan_id, "CVE-2099-88888", f"mock-public-pkg-{suffix}", "1.0.0", "2.0.0",
         "HIGH", "package.json", "runtime_direct", json.dumps({})),
    ).fetchone()[0]

    yield SimpleNamespace(
        doc_name=doc_name, scan_id=scan_id, parent_id=parent_id, child_id=child_id,
        pub_parent_id=pub_parent_id, vuln_id=vuln_id, dev_vuln_id=dev_vuln_id,
    )
    db_conn.execute("DELETE FROM sbom_vulns WHERE scan_id = %s", (scan_id,))
    db_conn.execute("DELETE FROM compliance_parents WHERE doc_name = %s", (doc_name,))
    db_conn.execute(
        "DELETE FROM compliance_parents WHERE doc_name = %s", (f"day12_public_{suffix}.md",)
    )


@pytest.fixture()
def mock_embedding(monkeypatch):
    """全链路替换 Embedding 客户端（检索侧 + 护栏侧 + 入库侧），零网络调用。"""
    client = _FakeEmbeddingClient()
    monkeypatch.setattr(triage_service, "get_embedding_client", lambda: client)
    monkeypatch.setattr(triage_guardrail, "get_embedding_client", lambda: client)
    monkeypatch.setattr(compliance_ingest, "get_embedding_client", lambda: client)
    return client


@pytest.fixture()
def isolated_kb(db_conn):
    """临时摘除存量公共子块向量（embedding 置 NULL），事务结束自动还原。

    Day 7 低相似度护栏要求「召回 0 条」才短路；存量公共知识库与任意查询
    都有非零相似度，会稀释零召回断言。本 fixture 仅在测试期间隐藏公共
    向量（WHERE embedding IS NOT NULL 天然排除），teardown 原样恢复，
    不破坏任何既有数据。
    """
    rows = db_conn.execute(
        "SELECT id, embedding::text FROM compliance_children "
        "WHERE embedding IS NOT NULL AND classification <> 'internal_0day'"
    ).fetchall()
    db_conn.execute(
        "UPDATE compliance_children SET embedding = NULL "
        "WHERE embedding IS NOT NULL AND classification <> 'internal_0day'"
    )
    try:
        yield
    finally:
        for child_id, vec in rows:
            db_conn.execute(
                "UPDATE compliance_children SET embedding = %s::vector WHERE id = %s",
                (vec, child_id),
            )


@pytest.fixture()
def llm_spy(monkeypatch):
    """结构化 LLM runner 替身：一旦被调用即记录（场景 2 断言绝不调用）。"""
    spy = MagicMock()

    def fake_runner(vuln_context, compliance_context, max_retries=3,
                    validation_context=None, retry_hook=None):
        spy(vuln_context, compliance_context)
        return VulnTriageResult.model_validate(
            {
                "cve_id": MOCK_CVE, "pkg_name": "mock-0day-pkg",
                "action": "manual_review", "recommended_version": None,
                "confidence": 0.9,
                "rationale": "模拟研判：依据 internal_0day 条款转人工复核。",
                "source_parent_ids": [1],
            },
            context=validation_context,
        )

    monkeypatch.setattr(triage_guardrail, "run_structured_triage", fake_runner)
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    monkeypatch.setenv("LLM_MODEL", "test-model")
    return spy


def _parse_sse(body: str) -> list[tuple[str, dict]]:
    events = []
    for block in body.split("\n\n"):
        block = block.strip()
        if not block:
            continue
        ev, data = None, None
        for line in block.splitlines():
            if line.startswith("event: "):
                ev = line[len("event: "):]
            elif line.startswith("data: "):
                data = json.loads(line[len("data: "):])
        if ev is not None:
            events.append((ev, data))
    return events


def _structured_stream(token: str, payload: dict) -> list[tuple[str, dict]]:
    client = TestClient(app, headers={"Authorization": f"Bearer {token}"})
    with client.stream(
        "POST", "/api/v1/triage/structured-stream", json=payload
    ) as resp:
        assert resp.status_code == 200
        body = "".join(resp.iter_text())
    return _parse_sse(body)


# ---------------------------------------------------------------------------
# 场景 1：sec_auditor 检索 MOCK-0DAY-ALPHA -> 召回 > 0
# ---------------------------------------------------------------------------
def test_sec_auditor_recalls_internal_0day(
    db_conn, seeded_0day, mock_embedding, llm_spy, sec_token
):
    # SQL 层直查：sec 权限范围下关键词向量召回 > 0，且含 0day 父块
    sec_user = CurrentUser(
        username="sec_auditor", tenant_id="tenant_sec", role="sec_auditor",
        allowed_classifications=list(VALID_CLASSIFICATIONS),
    )
    citations = triage_service.retrieve_citations(
        _fake_embed(MOCK_KEYWORD), 5, resolve_access_scope(sec_user)
    )
    assert len(citations) > 0
    assert seeded_0day.parent_id in {c["parent_id"] for c in citations}

    # Token 链路：SSE 结构化研判 citations 帧召回 > 0，LLM 正常被调用
    events = _structured_stream(sec_token, {
        "scan_id": seeded_0day.scan_id, "vuln_id": seeded_0day.vuln_id,
        "question": MOCK_KEYWORD, "top_k": 5,
    })
    by_name = dict(events)
    assert len(by_name["citations"]["citations"]) > 0
    assert any(
        c["parent_id"] == seeded_0day.parent_id
        for c in by_name["citations"]["citations"]
    )
    assert by_name["done"]["citation_count"] > 0
    llm_spy.assert_called_once()


# ---------------------------------------------------------------------------
# 场景 2：dev_team_a 检索同一关键词 -> SQL 层 0 召回 + 不触发 LLM
# ---------------------------------------------------------------------------
def test_dev_team_zero_recall_and_no_llm(
    db_conn, seeded_0day, isolated_kb, mock_embedding, llm_spy, dev_token, caplog
):
    dev_user = CurrentUser(
        username="dev_team_a", tenant_id="tenant_a", role="dev_team_a",
        allowed_classifications=["public", "internal_dev"],
    )
    dev_scope = resolve_access_scope(dev_user)
    # SQL 层严格 0 召回（internal_0day 与 sec_audit 租户双重不可见）。
    # top_k 取 10000 覆盖全部子块：即使全库扫描，0day 关键词也绝不越权带出。
    assert triage_service.retrieve_citations(
        _fake_embed(MOCK_KEYWORD), 10000, dev_scope
    ) == []

    # Token 链路：dev 定位自己的 public 漏洞后追问 0day 关键词 ->
    # 检索 0 条，Day 7 护栏短路 manual_review，LLM 绝不被调用
    with caplog.at_level(logging.WARNING, logger="app.services.triage_guardrail"):
        events = _structured_stream(dev_token, {
            "scan_id": seeded_0day.scan_id, "vuln_id": seeded_0day.dev_vuln_id,
            "question": MOCK_KEYWORD, "top_k": 20,
        })
    by_name = dict(events)
    assert by_name["citations"]["citations"] == []
    assert by_name["done"]["citation_count"] == 0
    tr = by_name["triage_result"]
    assert tr["result"]["action"] == "manual_review"
    assert tr["degraded"] is True
    llm_spy.assert_not_called()
    assert "GUARDRAIL_LOW_SIMILARITY" in caplog.text
    assert '"llm_called": false' in caplog.text


def test_dev_free_text_stream_zero_recall_no_llm(
    db_conn, seeded_0day, isolated_kb, mock_embedding, dev_token, caplog, monkeypatch
):
    """free-text /stream 同样沿用护栏：0 召回直接拒答，AsyncOpenAI 绝不实例化。"""
    def _boom(*args, **kwargs):
        raise AssertionError("零召回绝不允许调用 LLM")

    monkeypatch.setattr(triage_service, "AsyncOpenAI", _boom)
    client = TestClient(app, headers={"Authorization": f"Bearer {dev_token}"})
    with caplog.at_level(logging.WARNING, logger="app.services.triage"):
        with client.stream("POST", "/api/v1/triage/stream", json={
            "scan_id": seeded_0day.scan_id, "vuln_id": seeded_0day.dev_vuln_id,
            "question": MOCK_KEYWORD, "top_k": 20,
        }) as resp:
            assert resp.status_code == 200
            events = _parse_sse("".join(resp.iter_text()))
    by_name = dict(events)
    assert by_name["citations"]["citations"] == []
    assert by_name["error"]["code"] == "GUARDRAIL_ZERO_RECALL"
    assert by_name["error"]["llm_called"] is False
    assert by_name["done"]["llm_called"] is False
    assert "GUARDRAIL_ZERO_RECALL_NO_LLM" in caplog.text
    assert '"llm_called": false' in caplog.text


# ---------------------------------------------------------------------------
# 场景 3：dev_team_a 刻意伪造 tenant_id / classification -> 403 / 仍 0 召回
# ---------------------------------------------------------------------------
def test_dev_forged_scope_params_rejected_403(seeded_0day, dev_token):
    client = TestClient(app, headers={"Authorization": f"Bearer {dev_token}"})
    # Query 伪造
    for qs in ("classification=internal_0day", "tenant_id=sec_audit",
               "tenant_id=sec_audit&classification=internal_0day"):
        resp = client.get(f"/api/vulns?{qs}")
        assert resp.status_code == 403, qs
    # 请求体伪造（研判接口）
    resp = client.post("/api/v1/triage/structured-stream", json={
        "scan_id": seeded_0day.scan_id, "vuln_id": seeded_0day.dev_vuln_id,
        "question": MOCK_KEYWORD,
        "classification": "internal_0day", "tenant_id": SEC_TENANT,
    })
    assert resp.status_code == 403
    resp = client.post("/api/v1/triage/stream", json={
        "scan_id": seeded_0day.scan_id, "cve_id": MOCK_CVE,
        "tenant_id": SEC_TENANT,
    })
    assert resp.status_code == 403


def test_resolve_scope_never_trusts_client_or_token_claim():
    """纯函数硬规则：即使 Token Claim 被篡改为全密级，dev 仍无 internal_0day。"""
    forged = CurrentUser(
        username="dev_team_a", tenant_id="tenant_a", role="dev_team_a",
        allowed_classifications=["public", "internal_dev", "internal_0day"],
    )
    scope = resolve_access_scope(forged)
    assert "internal_0day" not in scope.allowed_classifications
    assert scope.allowed_tenants == ("shared", "tenant_a")
    assert scope.is_global_auditor is False
    auditor = CurrentUser(
        username="sec_auditor", tenant_id="tenant_sec", role="sec_auditor",
        allowed_classifications=[],
    )
    audit_scope = resolve_access_scope(auditor)
    assert audit_scope.allowed_classifications == VALID_CLASSIFICATIONS
    assert audit_scope.allowed_tenants is None
    assert audit_scope.is_global_auditor is True


# ---------------------------------------------------------------------------
# 场景 4：sbom_vulns 隔离（sec_audit / internal_0day 模拟漏洞）
# ---------------------------------------------------------------------------
def test_vuln_list_isolated_by_role(db_conn, seeded_0day, sec_token, dev_token):
    sec_client = TestClient(app, headers={"Authorization": f"Bearer {sec_token}"})
    dev_client = TestClient(app, headers={"Authorization": f"Bearer {dev_token}"})

    sec_items = sec_client.get("/api/vulns").json()["items"]
    dev_resp = dev_client.get("/api/vulns")
    assert dev_resp.status_code == 200
    dev_items = dev_resp.json()["items"]

    assert seeded_0day.vuln_id in {i["id"] for i in sec_items}
    assert seeded_0day.vuln_id not in {i["id"] for i in dev_items}
    # dev 的公共漏洞双方都可见（过滤不误伤）
    assert seeded_0day.dev_vuln_id in {i["id"] for i in dev_items}
    assert seeded_0day.dev_vuln_id in {i["id"] for i in sec_items}


def test_vuln_triage_locator_isolated_by_role(seeded_0day, sec_token, dev_token):
    """按 CVE / vuln_id 研判定位同样硬过滤：dev 定位 0day 漏洞 -> 404。"""
    dev_client = TestClient(app, headers={"Authorization": f"Bearer {dev_token}"})
    sec_client = TestClient(app, headers={"Authorization": f"Bearer {sec_token}"})
    for path in ("/api/v1/triage/stream", "/api/v1/triage/structured-stream"):
        resp = dev_client.post(path, json={
            "scan_id": seeded_0day.scan_id, "cve_id": MOCK_CVE,
        })
        assert resp.status_code == 404, path
        resp = dev_client.post(path, json={
            "scan_id": seeded_0day.scan_id, "vuln_id": seeded_0day.vuln_id,
        })
        assert resp.status_code == 404, path
    # sec_auditor 可正常定位（返回 SSE 200；立即关闭流不消费 LLM）
    with sec_client.stream("POST", "/api/v1/triage/structured-stream", json={
        "scan_id": seeded_0day.scan_id, "vuln_id": seeded_0day.vuln_id,
    }) as resp:
        assert resp.status_code == 200


# ---------------------------------------------------------------------------
# 补充：按密级上传入库（internal_0day 仅 sec_auditor；父/子表 + 1024 维向量）
# ---------------------------------------------------------------------------
def test_dev_upload_internal_0day_forbidden(seeded_0day, dev_token, mock_embedding):
    client = TestClient(app, headers={"Authorization": f"Bearer {dev_token}"})
    content = MOCK_DOC_PATH.read_bytes()
    resp = client.post(
        "/api/compliance/ingest",
        files={"file": ("mock_internal_0day.md", content, "text/markdown")},
        data={"classification": "internal_0day", "tenant_id": SEC_TENANT},
    )
    assert resp.status_code == 403
    # 仅伪造租户（密级合法）同样 403
    resp = client.post(
        "/api/compliance/ingest",
        files={"file": ("mock_internal_0day.md", content, "text/markdown")},
        data={"classification": "internal_dev", "tenant_id": SEC_TENANT},
    )
    assert resp.status_code == 403


def test_sec_upload_internal_0day_persists_scope_and_vectors(
    db_conn, seeded_0day, sec_token, mock_embedding
):
    client = TestClient(app, headers={"Authorization": f"Bearer {sec_token}"})
    doc_name = f"mock_upload_{uuid.uuid4().hex[:8]}.md"
    content = MOCK_DOC_PATH.read_bytes()
    try:
        resp = client.post(
            "/api/compliance/ingest",
            files={"file": (doc_name, content, "text/markdown")},
            data={"classification": "internal_0day", "tenant_id": SEC_TENANT},
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["classification"] == "internal_0day"
        assert body["tenant_id"] == SEC_TENANT
        assert body["parents"] > 0 and body["children"] > 0

        parents = db_conn.execute(
            "SELECT tenant_id, classification FROM compliance_parents "
            "WHERE doc_name = %s", (doc_name,),
        ).fetchall()
        assert parents and all(
            r == (SEC_TENANT, "internal_0day") for r in parents
        )
        children = db_conn.execute(
            "SELECT c.tenant_id, c.classification, vector_dims(c.embedding) "
            "FROM compliance_children c "
            "JOIN compliance_parents p ON c.parent_id = p.id "
            "WHERE p.doc_name = %s", (doc_name,),
        ).fetchall()
        assert children and all(
            r == (SEC_TENANT, "internal_0day", 1024) for r in children
        )
        # 上传后 sec 检索关键词可召回新文档；dev 仍严格 0 召回
        sec_user = CurrentUser(
            username="sec_auditor", tenant_id="tenant_sec", role="sec_auditor",
            allowed_classifications=list(VALID_CLASSIFICATIONS),
        )
        citations = triage_service.retrieve_citations(
            _fake_embed(MOCK_KEYWORD), 20, resolve_access_scope(sec_user)
        )
        new_parent_ids = {
            r[0] for r in db_conn.execute(
                "SELECT id FROM compliance_parents WHERE doc_name = %s", (doc_name,)
            ).fetchall()
        }
        assert new_parent_ids & {c["parent_id"] for c in citations}
        dev_user = CurrentUser(
            username="dev_team_a", tenant_id="tenant_a", role="dev_team_a",
            allowed_classifications=["public", "internal_dev"],
        )
        dev_citations = triage_service.retrieve_citations(
            _fake_embed(MOCK_KEYWORD), 20, resolve_access_scope(dev_user)
        )
        assert not (new_parent_ids & {c["parent_id"] for c in dev_citations})
    finally:
        db_conn.execute("DELETE FROM compliance_parents WHERE doc_name = %s", (doc_name,))


def test_sec_upload_default_public_shared(db_conn, sec_token, mock_embedding):
    """默认 classification=public / tenant_id=shared（不影响前 11 天口径）。"""
    client = TestClient(app, headers={"Authorization": f"Bearer {sec_token}"})
    doc_name = f"day12_default_{uuid.uuid4().hex[:8]}.txt"
    try:
        resp = client.post(
            "/api/compliance/ingest",
            files={"file": (doc_name, "公共模拟条款：漏洞修复须遵循 SLA 时限。".encode("utf-8"), "text/plain")},
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["classification"] == "public" and body["tenant_id"] == "shared"
        row = db_conn.execute(
            "SELECT tenant_id, classification FROM compliance_parents WHERE doc_name = %s",
            (doc_name,),
        ).fetchone()
        assert row == ("shared", "public")
    finally:
        db_conn.execute("DELETE FROM compliance_parents WHERE doc_name = %s", (doc_name,))
