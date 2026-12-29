"""数据导入中心验收测试（bootstrap-demo + /api/vulns/ingest）。

安全红线（12-15 公共知识库向量事故教训）：
  - 上传落库用例：租户/scan_id 一律 pytest-di-<uuid> 前缀，finally 定点清理；
    pkg_registry_index 按「测试前后键集合差集」精确回收，绝不动既有行；
  - bootstrap 全链路用例：整体切换到一次性 scratch 数据库
    （CREATE DATABASE "pytest-di-<uuid>" + init.sql，用完 DROP），
    真实库的公共 KB 向量与业务数据零接触；
  - Embedding 一律 monkeypatch 确定性 Fake（1024 维），绝不真实外发。

运行方式（仓库根目录；PG 不可达时落库用例自动 skip）：
    uv --project backend run pytest backend/tests/test_data_import.py -q
"""

from __future__ import annotations

import json
import uuid
import zlib
from pathlib import Path

import numpy as np
import psycopg
import pytest
from dotenv import load_dotenv
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
load_dotenv(REPO_ROOT / ".env", encoding="utf-8", override=False)

from app.api import data_import as data_import_api  # noqa: E402
from app.api import vulns as vulns_api  # noqa: E402
from app.auth import CurrentUser, create_access_token  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.main import app  # noqa: E402
from app.services import compliance_ingest, data_import  # noqa: E402
from app.services.embedding import EmbeddingError  # noqa: E402

BOOTSTRAP_PATH = "/api/data-import/bootstrap-demo"
INGEST_PATH = "/api/vulns/ingest"


def _dsn() -> str:
    return settings.database_url.replace("postgresql+psycopg://", "postgresql://")


def _client(token: str) -> TestClient:
    return TestClient(app, headers={"Authorization": f"Bearer {token}"})


def _pytest_di_token(suffix: str) -> str:
    """独立 pytest-di 租户的研发角色 Token（上传落库不污染真实租户）。"""
    return create_access_token(CurrentUser(
        username="dev_team_a",
        tenant_id=f"pytest-di-{suffix}",
        role="dev_team_a",
        allowed_classifications=["public", "internal_dev"],
    ))


# --- 确定性 Fake Embedding（1024 维，绝不真实外发） --------------------------


def _fake_embed(text: str) -> list[float]:
    rng = np.random.default_rng(zlib.crc32(text.encode("utf-8")))
    vec = rng.standard_normal(1024)
    return (vec / np.linalg.norm(vec)).tolist()


class _FakeEmbeddingClient:
    def embed_texts(self, texts) -> list[list[float]]:
        return [_fake_embed(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return _fake_embed(text)


class _OfflineEmbeddingClient:
    """断网路径：任何向量化调用直接抛 EmbeddingError。"""

    def embed_texts(self, texts):
        raise EmbeddingError("模拟断网：Embedding 接口不可达")

    def embed_query(self, text: str):
        raise EmbeddingError("模拟断网：Embedding 接口不可达")


# --- Trivy 上传测试报告（公开模拟数据，CVE 保留演示段 2099） ------------------


def _trivy_report(suffix: str) -> dict:
    a, b, c = (f"pytest-di-{kind}-{suffix}" for kind in ("direct", "trans", "dev"))
    return {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "package-lock.json",
                "Class": "lang-pkgs",
                "Type": "npm",
                "Packages": [
                    {"ID": f"{a}@1.0.0", "Name": a, "Version": "1.0.0",
                     "Relationship": "direct",
                     "Identifier": {"PURL": f"pkg:npm/{a}@1.0.0"}},
                    {"ID": f"{b}@1.0.0", "Name": b, "Version": "1.0.0",
                     "Relationship": "indirect",
                     "Identifier": {"PURL": f"pkg:npm/{b}@1.0.0"}},
                    {"ID": f"{c}@1.0.0", "Name": c, "Version": "1.0.0",
                     "Dev": True,
                     "Identifier": {"PURL": f"pkg:npm/{c}@1.0.0"}},
                ],
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-2099-10001", "PkgID": f"{a}@1.0.0",
                     "PkgName": a, "InstalledVersion": "1.0.0",
                     "FixedVersion": "2.0.0", "Severity": "HIGH",
                     "PkgIdentifier": {"PURL": f"pkg:npm/{a}@1.0.0"}},
                    {"VulnerabilityID": "CVE-2099-10002", "PkgID": f"{b}@1.0.0",
                     "PkgName": b, "InstalledVersion": "1.0.0",
                     "FixedVersion": "1.5.0", "Severity": "MEDIUM",
                     "PkgIdentifier": {"PURL": f"pkg:npm/{b}@1.0.0"}},
                    {"VulnerabilityID": "CVE-2099-10003", "PkgID": f"{c}@1.0.0",
                     "PkgName": c, "InstalledVersion": "1.0.0",
                     "Severity": "LOW",
                     "PkgIdentifier": {"PURL": f"pkg:npm/{c}@1.0.0"}},
                    # 同扫描重复条目：去重丢弃
                    {"VulnerabilityID": "CVE-2099-10001", "PkgID": f"{a}@1.0.0",
                     "PkgName": a, "InstalledVersion": "1.0.0",
                     "FixedVersion": "2.0.0", "Severity": "HIGH"},
                    # 缺 Severity：无效条目跳过
                    {"VulnerabilityID": "CVE-2099-10004", "PkgName": a,
                     "InstalledVersion": "1.0.0"},
                ],
            }
        ],
    }


def _upload(client: TestClient, payload: bytes, filename: str = "report.json", **fields):
    return client.post(
        INGEST_PATH,
        files={"file": (filename, payload, "application/json")},
        data=fields,
    )


# ---------------------------------------------------------------------------
# 鉴权与防伪造（无落库，不需要 PG）
# ---------------------------------------------------------------------------


def test_bootstrap_requires_auth_401():
    resp = TestClient(app).post(BOOTSTRAP_PATH, json={})
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == "Bearer"


def test_ingest_requires_auth_401():
    resp = TestClient(app).post(
        INGEST_PATH, files={"file": ("r.json", b"{}", "application/json")}
    )
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == "Bearer"


def test_bootstrap_dev_forbidden_403(dev_token):
    resp = _client(dev_token).post(BOOTSTRAP_PATH, json={})
    assert resp.status_code == 403
    assert "安全审计员" in resp.json()["detail"]


@pytest.mark.parametrize("query", [
    "tenant_id=sec_audit",
    "classification=internal_0day",
    "role=sec_auditor",
    "override_filter=true",
])
def test_ingest_rejects_forged_scope_403(query: str, dev_token):
    resp = _client(dev_token).post(
        INGEST_PATH + "?" + query,
        files={"file": ("r.json", b"{}", "application/json")},
    )
    assert resp.status_code == 403, resp.text


def test_bootstrap_conflict_409_when_lock_held(sec_token):
    """单实例防重锁被占用时，并发触发直接 409（不执行任何导入）。"""
    lock = data_import_api._BOOTSTRAP_LOCK
    assert lock.acquire(blocking=False)
    try:
        resp = _client(sec_token).post(BOOTSTRAP_PATH, json={})
        assert resp.status_code == 409
        assert "正在执行" in resp.json()["detail"]
    finally:
        lock.release()


# ---------------------------------------------------------------------------
# 上传校验错误路径（解析失败在落库前，无 PG 依赖）
# ---------------------------------------------------------------------------


def test_ingest_broken_json_422(dev_token):
    resp = _upload(_client(dev_token), b'{"Results": [broken')
    assert resp.status_code == 422
    assert "JSON" in resp.json()["detail"]


def test_ingest_non_json_suffix_422(dev_token):
    resp = _upload(_client(dev_token), b"{}", filename="report.txt")
    assert resp.status_code == 422
    assert ".json" in resp.json()["detail"]


def test_ingest_empty_file_422(dev_token):
    resp = _upload(_client(dev_token), b"")
    assert resp.status_code == 422
    assert "为空" in resp.json()["detail"]


def test_ingest_oversize_413(dev_token, monkeypatch):
    """大小上限校验（缩小阈值验证 413 分支，避免真实传输 50MB）。"""
    monkeypatch.setattr(vulns_api, "_MAX_SBOM_UPLOAD_BYTES", 16)
    resp = _upload(_client(dev_token), b"x" * 64)
    assert resp.status_code == 413


def test_ingest_empty_results_422(dev_token):
    resp = _upload(_client(dev_token), json.dumps({"Results": []}).encode("utf-8"))
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# 上传落库：去噪统计 + registry 同步 + 幂等 + 跨租户保护（真实 PG）
# ---------------------------------------------------------------------------


@pytest.fixture()
def db_conn():
    try:
        conn = psycopg.connect(_dsn(), connect_timeout=5, autocommit=True)
    except psycopg.OperationalError as exc:
        pytest.skip(f"PostgreSQL 不可达，跳过落库测试：{exc}")
    conn.execute((BACKEND_DIR / "db" / "init.sql").read_text(encoding="utf-8"))
    yield conn
    conn.close()


def _registry_keys(conn) -> set[tuple]:
    return {
        tuple(row)
        for row in conn.execute(
            "SELECT ecosystem, pkg_name, version FROM pkg_registry_index"
        ).fetchall()
    }


def _cleanup_registry(conn, before: set[tuple]) -> None:
    """按差集精确回收测试新增行，绝不动既有行。"""
    for ecosystem, pkg_name, version in _registry_keys(conn) - before:
        conn.execute(
            "DELETE FROM pkg_registry_index "
            "WHERE ecosystem = %s AND pkg_name = %s AND version = %s",
            (ecosystem, pkg_name, version),
        )


def test_ingest_dev_denoise_registry_and_idempotent(db_conn):
    suffix = uuid.uuid4().hex[:10]
    scan_id = f"pytest-di-scan-{suffix}"
    other_tenant = f"pytest-di-other-{suffix}"
    token = _pytest_di_token(suffix)
    client = _client(token)
    report = json.dumps(_trivy_report(suffix), ensure_ascii=False).encode("utf-8")
    before = _registry_keys(db_conn)
    try:
        # 其他租户同名 scan_id 预置 1 行：重传绝不能误删
        db_conn.execute(
            "INSERT INTO sbom_vulns (scan_id, cve_id, pkg_name, installed_version, "
            "severity, dep_scope, raw_json, tenant_id, classification) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (scan_id, "CVE-2099-19999", f"pytest-di-guard-{suffix}", "1.0.0",
             "LOW", "runtime_direct", "{}", other_tenant, "public"),
        )
        other_ids_before = db_conn.execute(
            "SELECT id FROM sbom_vulns WHERE scan_id = %s AND tenant_id = %s",
            (scan_id, other_tenant),
        ).fetchall()

        resp = _upload(client, report, scan_id=scan_id)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        # 服务端裁决：普通研发 -> 本租户 / internal_dev
        assert body["scan_id"] == scan_id
        assert body["tenant_id"] == f"pytest-di-{suffix}"
        assert body["classification"] == "internal_dev"
        assert body["raw_count"] == 5
        assert body["deduped_count"] == 3
        assert body["dep_scope_counts"] == {
            "runtime_direct": 1, "runtime_transitive": 1, "dev_only": 1,
        }
        assert body["registry_synced_count"] > 0

        rows = db_conn.execute(
            "SELECT cve_id, dep_scope, classification FROM sbom_vulns "
            "WHERE scan_id = %s AND tenant_id = %s ORDER BY cve_id",
            (scan_id, f"pytest-di-{suffix}"),
        ).fetchall()
        assert len(rows) == 3
        assert all(r[2] == "internal_dev" for r in rows)
        # registry 同步：修复版本 2.0.0 以修复候选入库
        fixed = db_conn.execute(
            "SELECT is_fixed_candidate FROM pkg_registry_index "
            "WHERE ecosystem = 'npm' AND pkg_name = %s AND version = '2.0.0'",
            (f"pytest-di-direct-{suffix}",),
        ).fetchone()
        assert fixed is not None and fixed[0] is True

        # 同 (scan_id, tenant_id) 重传：行数不变（幂等），其他租户行原样保留
        resp2 = _upload(client, report, scan_id=scan_id)
        assert resp2.status_code == 200, resp2.text
        assert resp2.json()["deduped_count"] == 3
        count_after = db_conn.execute(
            "SELECT COUNT(*) FROM sbom_vulns WHERE scan_id = %s AND tenant_id = %s",
            (scan_id, f"pytest-di-{suffix}"),
        ).fetchone()[0]
        assert count_after == 3
        other_ids_after = db_conn.execute(
            "SELECT id FROM sbom_vulns WHERE scan_id = %s AND tenant_id = %s",
            (scan_id, other_tenant),
        ).fetchall()
        assert other_ids_after == other_ids_before
    finally:
        db_conn.execute("DELETE FROM sbom_vulns WHERE scan_id = %s", (scan_id,))
        _cleanup_registry(db_conn, before)


def test_ingest_auditor_scope_and_default_scan_id(db_conn, sec_token):
    suffix = uuid.uuid4().hex[:10]
    client = _client(sec_token)
    report = json.dumps(_trivy_report(suffix), ensure_ascii=False).encode("utf-8")
    before = _registry_keys(db_conn)
    scan_id = None
    try:
        # 缺省 scan_id：文件名 stem + UTC 时间戳；sync_registry=false 不同步
        resp = _upload(
            client, report, filename=f"pytest-di-{suffix}.json", sync_registry="false"
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        scan_id = body["scan_id"]
        assert scan_id.startswith(f"pytest-di-{suffix}-")
        # 服务端裁决：审计员 -> shared / public
        assert body["tenant_id"] == "shared"
        assert body["classification"] == "public"
        assert body["registry_synced_count"] == 0
        assert _registry_keys(db_conn) == before
    finally:
        if scan_id:
            db_conn.execute("DELETE FROM sbom_vulns WHERE scan_id = %s", (scan_id,))
        _cleanup_registry(db_conn, before)


# ---------------------------------------------------------------------------
# bootstrap-demo：一次性 scratch 数据库全隔离（真实库零接触）
# ---------------------------------------------------------------------------


def _write_demo_data_dir(root: Path, suffix: str) -> None:
    """构造 pytest-di 前缀的最小演示数据目录（COMPLIANCE_DATA_DIR 指过去）。"""
    (root / "sbom").mkdir(parents=True)
    (root / "compliance").mkdir()
    (root / "sbom" / "trivy_public_report.json").write_text(
        json.dumps(_trivy_report(suffix), ensure_ascii=False), encoding="utf-8"
    )
    (root / "mock_internal_0day.md").write_text(
        f"# pytest-di-{suffix} 机密演示文档\n\n"
        "internal_0day 模拟预警（公开模拟数据）：仅安全审计角色可检索，"
        "研发角色必须严格召回 0 条，用于演示租户硬隔离。\n",
        encoding="utf-8",
    )
    # 最小可解析文本 PDF（>30 有效字符/页，不触发 OCR）
    from reportlab.pdfgen import canvas

    pdf_path = root / "compliance" / f"pytest-di-policy-{suffix}.pdf"
    c = canvas.Canvas(str(pdf_path))
    c.drawString(72, 720, f"pytest-di-{suffix} compliance policy (public mock data).")
    c.drawString(72, 700, "HIGH severity vulnerabilities must be upgraded within 7 days.")
    c.showPage()
    c.save()


@pytest.fixture()
def scratch_db(monkeypatch, tmp_path):
    """CREATE DATABASE pytest-di-<uuid> + init.sql；service 层 SessionLocal 全部
     monkeypatch 到 scratch 库，teardown DROP。真实库的公共 KB / 业务数据零接触。"""
    suffix = uuid.uuid4().hex[:10]
    db_name = f"pytest-di-{suffix}"
    base_dsn = _dsn().rsplit("/", 1)[0]
    try:
        admin = psycopg.connect(base_dsn + "/postgres", connect_timeout=5, autocommit=True)
    except psycopg.OperationalError as exc:
        pytest.skip(f"PostgreSQL 不可达，跳过 bootstrap 落库测试：{exc}")
    engine = None
    try:
        admin.execute(f'CREATE DATABASE "{db_name}"')
        scratch_dsn = base_dsn + "/" + db_name
        with psycopg.connect(scratch_dsn, autocommit=True) as conn:
            conn.execute((BACKEND_DIR / "db" / "init.sql").read_text(encoding="utf-8"))
        engine = create_engine(
            "postgresql+psycopg://" + scratch_dsn.split("://", 1)[1]
        )
        factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
        monkeypatch.setattr(data_import, "SessionLocal", factory)
        monkeypatch.setattr(compliance_ingest, "SessionLocal", factory)

        data_dir = tmp_path / "data"
        _write_demo_data_dir(data_dir, suffix)
        monkeypatch.setenv("COMPLIANCE_DATA_DIR", str(data_dir))
        yield SimpleNamespaceLike(suffix=suffix, dsn=scratch_dsn)
    finally:
        if engine is not None:
            engine.dispose()
        admin.execute(f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE)')
        admin.close()


class SimpleNamespaceLike:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


@pytest.fixture()
def fake_embedding(monkeypatch):
    client = _FakeEmbeddingClient()
    monkeypatch.setattr(compliance_ingest, "get_embedding_client", lambda: client)
    return client


def _scratch_counts(dsn: str) -> dict[str, int]:
    with psycopg.connect(dsn) as conn:
        return {
            table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in (
                "sbom_vulns", "compliance_parents", "compliance_children",
                "pkg_registry_index", "hitl_approvals", "vuln_tickets",
            )
        }


def test_bootstrap_all_modules_ok_with_fake_embedding(
    scratch_db, fake_embedding, sec_token
):
    resp = _client(sec_token).post(BOOTSTRAP_PATH, json={"modules": {
        "sbom_baseline": True, "day18_tickets": True,
        "compliance_policies": True, "internal_0day": True,
    }})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    modules = body["modules"]
    assert set(modules) == {
        "sbom_baseline", "day18_tickets", "compliance_policies", "internal_0day",
    }
    for name, result in modules.items():
        assert result["status"] == "ok", (name, result)
        assert result["counts"]
        assert result["elapsed_ms"] >= 0
    assert modules["sbom_baseline"]["counts"]["deduped_count"] == 3
    assert modules["day18_tickets"]["counts"]["tickets_created"] == 8
    assert modules["compliance_policies"]["counts"]["policy_created"] == 1
    assert modules["internal_0day"]["counts"]["children"] >= 1
    assert body["total_elapsed_ms"] >= 0

    counts = _scratch_counts(scratch_db.dsn)
    assert counts["sbom_vulns"] == 3 + 8  # baseline 3 条 + day18 种子 8 条
    assert counts["vuln_tickets"] == 8
    assert counts["compliance_parents"] >= 3  # PDF + 处置规范 + 0day 文档
    # 子块向量全部 1024 维（Fake Embedding 落库校验）
    with psycopg.connect(scratch_db.dsn) as conn:
        dims = conn.execute(
            "SELECT DISTINCT vector_dims(embedding) FROM compliance_children"
        ).fetchall()
        assert dims == [(1024,)]
        # internal_0day 文档租户/密级正确
        row = conn.execute(
            "SELECT tenant_id, classification FROM compliance_parents "
            "WHERE doc_name = 'mock_internal_0day.md'"
        ).fetchone()
        assert row == ("sec_audit", "internal_0day")

    # 幂等重放：day18 新增 0，sbom 行数不变，处置规范跳过
    resp2 = _client(sec_token).post(BOOTSTRAP_PATH, json={"modules": {
        "sbom_baseline": True, "day18_tickets": True,
        "compliance_policies": True, "internal_0day": False,
    }})
    assert resp2.status_code == 200
    modules2 = resp2.json()["modules"]
    assert modules2["day18_tickets"]["counts"]["vulns_created"] == 0
    assert modules2["day18_tickets"]["counts"]["tickets_created"] == 0
    assert modules2["compliance_policies"]["counts"]["policy_created"] == 0
    assert modules2["internal_0day"]["status"] == "skipped"
    counts2 = _scratch_counts(scratch_db.dsn)
    assert counts2["sbom_vulns"] == counts["sbom_vulns"]
    assert counts2["vuln_tickets"] == counts["vuln_tickets"]


def test_bootstrap_unchecked_modules_skipped(scratch_db, fake_embedding, sec_token):
    resp = _client(sec_token).post(BOOTSTRAP_PATH, json={"modules": {
        "sbom_baseline": True, "day18_tickets": False,
        "compliance_policies": False, "internal_0day": False,
    }})
    assert resp.status_code == 200, resp.text
    modules = resp.json()["modules"]
    assert modules["sbom_baseline"]["status"] == "ok"
    for name in ("day18_tickets", "compliance_policies", "internal_0day"):
        assert modules[name]["status"] == "skipped"
        assert modules[name]["counts"] == {}
    counts = _scratch_counts(scratch_db.dsn)
    assert counts["vuln_tickets"] == 0
    assert counts["compliance_parents"] == 0


def test_bootstrap_default_modules_internal_0day_off(
    scratch_db, fake_embedding, sec_token
):
    """默认 body：前三 true、internal_0day false。"""
    resp = _client(sec_token).post(BOOTSTRAP_PATH, json={})
    assert resp.status_code == 200, resp.text
    modules = resp.json()["modules"]
    assert modules["sbom_baseline"]["status"] == "ok"
    assert modules["day18_tickets"]["status"] == "ok"
    assert modules["compliance_policies"]["status"] == "ok"
    assert modules["internal_0day"]["status"] == "skipped"


def test_bootstrap_offline_local_modules_still_ok(
    scratch_db, monkeypatch, sec_token
):
    """断网路径：Embedding 抛错仅令依赖项 error，纯本地两项照常 ok。"""
    offline = _OfflineEmbeddingClient()
    monkeypatch.setattr(compliance_ingest, "get_embedding_client", lambda: offline)
    resp = _client(sec_token).post(BOOTSTRAP_PATH, json={"modules": {
        "sbom_baseline": True, "day18_tickets": True,
        "compliance_policies": True, "internal_0day": True,
    }})
    assert resp.status_code == 200, resp.text
    modules = resp.json()["modules"]
    assert modules["sbom_baseline"]["status"] == "ok"
    assert modules["day18_tickets"]["status"] == "ok"
    for name in ("compliance_policies", "internal_0day"):
        assert modules[name]["status"] == "error"
        assert "EmbeddingError" in modules[name]["detail"]
        assert "断网" in modules[name]["detail"]
    counts = _scratch_counts(scratch_db.dsn)
    assert counts["compliance_parents"] == 0
    assert counts["sbom_vulns"] == 3 + 8
