"""Git 仓库 Trivy 在线扫描单元/API 测试。

所有 Git/Trivy/Redis/DB 边界均使用本地替身；仓库地址、CVE 与文件内容均为
公开模拟数据，不发起真实扫描，不接触业务数据库。
"""

from __future__ import annotations

import json
import stat
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote

import pytest
import yaml
from fastapi.testclient import TestClient

from app.api import repo_scans as scan_api
from app.main import app
from app.services import repo_scanner as scanner
from app.tasks import repo_scan as task_mod


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(scanner, "_resolve_host_ips", lambda _host: {"93.184.216.34"})


@pytest.fixture()
def client() -> TestClient:
    return TestClient(app)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _report(*, with_vulns: bool = True) -> dict[str, Any]:
    vulnerabilities = []
    if with_vulns:
        vulnerabilities = [
            {
                "VulnerabilityID": "CVE-2026-99999",
                "PkgID": "left-pad@1.0.0",
                "PkgName": "left-pad",
                "InstalledVersion": "1.0.0",
                "FixedVersion": "1.1.0",
                "Severity": "HIGH",
            }
        ]
    return {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "package-lock.json",
                "Packages": [
                    {
                        "ID": "left-pad@1.0.0",
                        "Name": "left-pad",
                        "Version": "1.0.0",
                        "Relationship": "direct",
                    },
                    {
                        "ID": "dev-mock@2.0.0",
                        "Name": "dev-mock",
                        "Version": "2.0.0",
                        "Dev": True,
                    },
                ],
                "Vulnerabilities": vulnerabilities,
            }
        ],
    }


# --- URL / ref / scan_id / 共享路径 -----------------------------------------


def test_validate_repo_url_https_and_optional_http(monkeypatch):
    url = "https://github.com/owner/repo"
    assert scanner.validate_repo_url(url) == url
    assert scanner.validate_repo_url("https://8.8.8.8/owner/repo")
    monkeypatch.delenv("TRIVY_ALLOW_HTTP_GIT", raising=False)
    with pytest.raises(scanner.ScannerValidationError):
        scanner.validate_repo_url("http://github.com/owner/repo")
    monkeypatch.setenv("TRIVY_ALLOW_HTTP_GIT", "yes")
    assert scanner.validate_repo_url("http://github.com/owner/repo")


@pytest.mark.parametrize(
    "url",
    [
        "",
        "file:///etc/passwd",
        "ssh://git@github.com/owner/repo",
        "git://github.com/owner/repo",
        "ext::sh -c whoami",
        "-https://github.com/owner/repo",
        "https://github.com/owner/repo with-space",
        "https://user:pass@github.com/owner/repo",
        "https://github.com",
        "https://localhost/owner/repo",
        "https://git.corp.local/owner/repo",
        "https://127.0.0.1/owner/repo",
        "https://10.24.18.99/owner/repo",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/owner/repo",
        "https://[fc00::1]/owner/repo",
    ],
)
def test_validate_repo_url_rejects_invalid_or_ssrf(url: str):
    with pytest.raises(scanner.ScannerValidationError):
        scanner.validate_repo_url(url)


def test_validate_repo_url_rejects_dns_rebinding_and_allows_explicit_internal(monkeypatch):
    monkeypatch.setattr(
        scanner, "_resolve_host_ips", lambda _host: {"8.8.8.8", "10.24.18.99"}
    )
    with pytest.raises(scanner.ScannerValidationError) as exc_info:
        scanner.validate_repo_url("https://public.example.com/owner/repo")
    assert "本机、内网或保留 IP" in str(exc_info.value)
    assert "非法 IP 地址" not in str(exc_info.value)
    monkeypatch.setenv("TRIVY_ALLOWED_INTERNAL_HOSTS", "git.corp.internal")
    assert scanner.validate_repo_url("https://git.corp.internal/owner/repo")


def test_fake_ip_dns_requires_opt_in_and_literal_ip_is_always_rejected(monkeypatch):
    monkeypatch.delenv("TRIVY_ALLOW_FAKE_IP_DNS", raising=False)
    monkeypatch.setattr(scanner, "_resolve_host_ips", lambda _host: {"198.18.0.40"})
    with pytest.raises(scanner.ScannerValidationError) as exc_info:
        scanner.validate_repo_url("https://github.com/owner/repo")
    assert "本机、内网或保留 IP" in str(exc_info.value)
    assert "TRIVY_ALLOW_FAKE_IP_DNS=true" in str(exc_info.value)

    monkeypatch.setenv("TRIVY_ALLOW_FAKE_IP_DNS", "true")
    assert scanner.validate_repo_url("https://github.com/owner/repo")
    with pytest.raises(scanner.ScannerValidationError):
        scanner.validate_repo_url("https://198.18.0.40/owner/repo")


@pytest.mark.parametrize("ip", ["10.24.18.99", "127.0.0.1", "169.254.169.254"])
def test_fake_ip_opt_in_never_allows_other_blocked_dns_ips(monkeypatch, ip):
    monkeypatch.setenv("TRIVY_ALLOW_FAKE_IP_DNS", "true")
    monkeypatch.setattr(scanner, "_resolve_host_ips", lambda _host: {ip})
    with pytest.raises(scanner.ScannerValidationError) as exc_info:
        scanner.validate_repo_url("https://github.com/owner/repo")
    assert "本机、内网或保留 IP" in str(exc_info.value)
    assert "非法 IP 地址" not in str(exc_info.value)


@pytest.mark.parametrize("ref", [None, "", "  ", "main", "release/v1.2", "v1.2.3"])
def test_validate_git_ref_accepts_normal_values(ref: str | None):
    expected = ref.strip() if ref and ref.strip() else None
    assert scanner.validate_git_ref(ref) == expected


@pytest.mark.parametrize(
    "ref",
    [
        "--upload-pack=x",
        "feature..bad",
        "main@{upstream}",
        "bad\\ref",
        "main/",
        "main.lock",
        "bad ref",
    ],
)
def test_validate_git_ref_rejects_invalid(ref: str):
    with pytest.raises(scanner.ScannerValidationError):
        scanner.validate_git_ref(ref)


def test_validate_git_credentials_defaults_and_trims():
    assert scanner.validate_git_credentials(None, None) == (None, None)
    assert scanner.validate_git_credentials("   ", "ignored") == (None, None)
    assert scanner.validate_git_credentials("  unit-test-token  ", None) == (
        "unit-test-token",
        "oauth2",
    )
    assert scanner.validate_git_credentials("unit-test-token", "  gitlab-ci  ") == (
        "unit-test-token",
        "gitlab-ci",
    )


@pytest.mark.parametrize(
    "token,username",
    [
        ("bad\ntoken", None),
        ("bad\rtoken", None),
        ("bad\x00token", None),
        ("bad\x01token", None),
        ("bad\x7ftoken", None),
        ("x" * 513, None),
        ("unit-test-token", "bad\nname"),
        ("unit-test-token", "x" * 129),
    ],
)
def test_validate_git_credentials_rejects_control_chars_and_overlength(
    token, username
):
    with pytest.raises(scanner.ScannerValidationError):
        scanner.validate_git_credentials(token, username)


def test_scan_id_and_report_path_contract(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("UPLOAD_TMP_DIR", str(tmp_path))
    first = scanner.derive_default_scan_id("https://github.com/owner/repo.git", "main")
    second = scanner.derive_default_scan_id("https://github.com/owner/repo.git", "dev")
    assert first != second
    assert len(first) <= 128
    assert scanner.sanitize_scan_token(first) == first
    path = scanner.resolve_scan_report_path("scan-task-000001")
    assert path == tmp_path.resolve() / "trivy_scans" / "scan-task-000001.json"
    assert path.is_relative_to(tmp_path.resolve())
    for invalid in ("short", "../outside", "x" * 65, "bad/task"):
        with pytest.raises(scanner.ScannerValidationError):
            scanner.resolve_scan_report_path(invalid)


# --- Git/Trivy 子进程与报告 --------------------------------------------------


def test_clone_repo_uses_argument_array_and_disables_prompts(monkeypatch, tmp_path: Path):
    captured: dict[str, Any] = {}

    def _run(command, **kwargs):
        captured.update(command=command, kwargs=kwargs)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(scanner.subprocess, "run", _run)
    scanner.clone_repo(
        "https://github.com/owner/repo",
        tmp_path / "repo",
        ref="main",
        git_bin="/usr/bin/git",
        timeout_seconds=7,
    )
    assert captured["command"] == [
        "/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c",
        "protocol.file.allow=never", "clone", "--depth", "1", "--single-branch",
        "--branch", "main", "--", "https://github.com/owner/repo", str(tmp_path / "repo"),
    ]
    assert captured["kwargs"]["shell"] is False
    assert captured["kwargs"]["timeout"] == 7
    assert captured["kwargs"]["env"]["GIT_TERMINAL_PROMPT"] == "0"


def test_clone_repo_with_token_askpass_permissions_and_cleanup(monkeypatch, tmp_path: Path):
    captured: dict[str, Any] = {}

    def _run(command, **kwargs):
        captured.update(command=command, kwargs=kwargs)
        askpass = next(
            item.split("=", 1)[1] for item in command if item.startswith("core.askPass=")
        )
        captured["askpass_path"] = Path(askpass)
        assert Path(askpass).is_file()
        assert stat.S_IMODE(Path(askpass).stat().st_mode) == 0o700
        captured["askpass_text"] = Path(askpass).read_text(encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(scanner.subprocess, "run", _run)
    scanner.clone_repo(
        "https://github.com/owner/repo",
        tmp_path / "repo",
        git_token="unit-test-token",
    )
    command_text = " ".join(captured["command"])
    assert "unit-test-token" not in command_text
    assert "credential.helper=" in captured["command"]
    assert any(item.startswith("core.askPass=") for item in captured["command"])
    env = captured["kwargs"]["env"]
    assert env["GIT_ASKPASS"] == str(captured["askpass_path"])
    assert env["SBOM_GIT_USERNAME"] == "oauth2"
    assert env["SBOM_GIT_TOKEN"] == "unit-test-token"
    assert "unit-test-token" not in captured["askpass_text"]
    assert not captured["askpass_path"].parent.exists()


def test_clone_repo_auth_failure_redacts_raw_and_encoded_token(monkeypatch, tmp_path: Path):
    token = "mock/token+%"
    captured: dict[str, Any] = {}

    def _run(command, **_kwargs):
        askpass = next(
            item.split("=", 1)[1] for item in command if item.startswith("core.askPass=")
        )
        captured["askpass_path"] = Path(askpass)
        return SimpleNamespace(
            returncode=128,
            stdout="",
            stderr=f"Authentication failed for {token} and {quote(token, safe='')}",
        )

    monkeypatch.setattr(scanner.subprocess, "run", _run)
    with pytest.raises(scanner.ScannerExecutionError) as exc_info:
        scanner.clone_repo(
            "https://github.com/owner/repo",
            tmp_path / "repo",
            git_username="oauth2",
            git_token=token,
        )
    message = str(exc_info.value)
    assert token not in message
    assert quote(token, safe="") not in message
    assert "***REDACTED***" in message
    assert "read_repository" in message
    assert not captured["askpass_path"].parent.exists()


def test_run_trivy_fs_atomic_json_and_optional_flags(monkeypatch, tmp_path: Path):
    captured: dict[str, Any] = {}
    monkeypatch.setenv("TRIVY_OFFLINE_SCAN", "true")
    monkeypatch.setenv("TRIVY_CACHE_DIR", "/mock/trivy-cache")

    def _run(command, **kwargs):
        captured.update(command=command, kwargs=kwargs)
        output = Path(command[command.index("--output") + 1])
        output.write_text(json.dumps(_report(with_vulns=False)), encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(scanner.subprocess, "run", _run)
    output = tmp_path / "report.json"
    size = scanner.run_trivy_fs(tmp_path / "repo", output, timeout_seconds=9)
    assert size > 0
    assert json.loads(output.read_text(encoding="utf-8"))["SchemaVersion"] == 2
    assert not (tmp_path / "report.json.tmp").exists()
    assert captured["command"][:9] == [
        "trivy", "fs", "--scanners", "vuln", "--list-all-pkgs",
        "--include-dev-deps", "--format", "json", "--output",
    ]
    assert "--skip-db-update" in captured["command"]
    assert "--offline-scan" in captured["command"]
    assert captured["command"][-2:] == ["--", str(tmp_path / "repo")]
    assert captured["kwargs"]["shell"] is False


def test_run_trivy_fs_invalid_json_cleans_tmp(monkeypatch, tmp_path: Path):
    def _run(command, **_kwargs):
        output = Path(command[command.index("--output") + 1])
        output.write_text("not-json", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(scanner.subprocess, "run", _run)
    output = tmp_path / "broken.json"
    with pytest.raises(scanner.ScannerExecutionError):
        scanner.run_trivy_fs(tmp_path, output)
    assert not output.exists()
    assert not (tmp_path / "broken.json.tmp").exists()


def test_inspect_report_counts_handles_zero_and_nonzero(tmp_path: Path):
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"SchemaVersion": 2, "Results": []}), encoding="utf-8")
    assert scanner.inspect_trivy_report_counts(empty) == {
        "target_count": 0,
        "package_count": 0,
        "raw_count": 0,
        "severity_counts": {},
    }
    populated = tmp_path / "populated.json"
    populated.write_text(json.dumps(_report()), encoding="utf-8")
    counts = scanner.inspect_trivy_report_counts(populated)
    assert counts == {
        "target_count": 1,
        "package_count": 2,
        "raw_count": 1,
        "severity_counts": {"HIGH": 1},
    }


# --- Redis 进度契约 ----------------------------------------------------------


class _StubRedis:
    def __init__(self):
        self.calls: list[dict[str, Any]] = []
        self.raw: str | None = None

    def setex(self, key, ttl, value):
        self.raw = value
        self.calls.append({"op": "setex", "key": key, "ttl": ttl, "value": json.loads(value)})

    def set(self, key, value, ex=None, nx=None):
        self.raw = value
        self.calls.append(
            {"op": "set", "key": key, "ttl": ex, "nx": nx, "value": json.loads(value)}
        )

    def get(self, key):
        return self.raw if key == scanner.scan_progress_key("scan-task-000001") else None


def test_scan_progress_fields_key_ttl_and_nx(monkeypatch):
    stub = _StubRedis()
    monkeypatch.setattr(scanner, "get_redis", lambda: stub)
    payload = scanner.write_scan_progress(
        "scan-task-000001",
        tenant_id="tenant_a",
        repo_url="https://github.com/owner/repo",
        ref="main",
        scan_id="repo-main",
        auto_ingest=True,
        sync_registry=False,
        status="QUEUED",
        stage="queued",
        percent=5,
        only_if_absent=True,
    )
    call = stub.calls[-1]
    assert call["key"] == "sbom:trivy-scan:scan-task-000001:progress"
    assert call["ttl"] == 86400 and call["nx"] is True
    assert set(call["value"]) == {
        "task_id", "tenant_id", "repo_url", "ref", "scan_id", "auto_ingest",
        "sync_registry", "status", "stage", "stage_label", "percent", "report_ready",
        "report_filename", "report_size_bytes", "vuln_summary", "error", "updated_at",
    }
    assert datetime.fromisoformat(payload["updated_at"]).utcoffset() is not None
    assert scanner.read_scan_progress("scan-task-000001")["scan_id"] == "repo-main"


class _CredentialRedis:
    def __init__(self):
        self.data: dict[str, str] = {}
        self.ttls: dict[str, int] = {}
        self.getdel_calls = 0

    def setex(self, key, ttl, value):
        self.data[key] = value
        self.ttls[key] = ttl

    def getdel(self, key):
        self.getdel_calls += 1
        return self.data.pop(key, None)

    def delete(self, key):
        return int(self.data.pop(key, None) is not None)


class _FallbackCredentialRedis(_CredentialRedis):
    getdel = None

    def get(self, key):
        return self.data.get(key)


def test_scan_credential_store_pop_delete_ttl_and_one_time_consumption(monkeypatch):
    stub = _CredentialRedis()
    monkeypatch.setattr(scanner, "get_redis", lambda: stub)
    scanner.store_scan_credential(
        "scan-cred-000001", username="oauth2", token="unit-test-token"
    )
    key = "sbom:trivy-scan:scan-cred-000001:cred"
    assert stub.ttls[key] == 300
    assert scanner.pop_scan_credential("scan-cred-000001") == (
        "oauth2",
        "unit-test-token",
    )
    assert stub.getdel_calls == 1
    assert scanner.pop_scan_credential("scan-cred-000001") is None
    scanner.store_scan_credential(
        "scan-cred-000001", username="oauth2", token="unit-test-token"
    )
    scanner.delete_scan_credential("scan-cred-000001")
    assert scanner.pop_scan_credential("scan-cred-000001") is None


def test_pop_scan_credential_test_double_fallback_get_delete(monkeypatch):
    stub = _FallbackCredentialRedis()
    monkeypatch.setattr(scanner, "get_redis", lambda: stub)
    scanner.store_scan_credential(
        "scan-cred-000002", username="oauth2", token="unit-test-token"
    )
    assert scanner.pop_scan_credential("scan-cred-000002") == (
        "oauth2",
        "unit-test-token",
    )
    assert stub.data == {}


# --- Celery 任务：成功、0 漏洞、失败清理 -------------------------------------


class _FakeSession:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def begin(self):
        return self


def _patch_scan_pipeline(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    report: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    writes: list[dict[str, Any]] = []
    captured: dict[str, Any] = {}
    monkeypatch.setenv("UPLOAD_TMP_DIR", str(tmp_path))
    monkeypatch.setattr(task_mod, "check_scanner_binaries", lambda: ("git", "trivy"))

    def _write(task_id, **kwargs):
        record = {"task_id": task_id, **kwargs}
        writes.append(record)
        return record

    def _clone(_url, dest_dir, **kwargs):
        captured["repo_dir"] = Path(dest_dir)
        captured["clone_kwargs"] = kwargs
        Path(dest_dir).mkdir(parents=True)

    def _scan(_target, output_path, **_kwargs):
        path = Path(output_path)
        path.write_text(json.dumps(report), encoding="utf-8")
        return path.stat().st_size

    monkeypatch.setattr(task_mod, "write_scan_progress", _write)
    monkeypatch.setattr(task_mod, "clone_repo", _clone)
    monkeypatch.setattr(task_mod, "run_trivy_fs", _scan)
    captured["credential_deletes"] = []
    monkeypatch.setattr(
        task_mod,
        "delete_scan_credential",
        lambda task_id: captured["credential_deletes"].append(task_id),
    )
    return writes, captured


def _task_kwargs(**overrides):
    kwargs = {
        "repo_url": "https://github.com/owner/repo",
        "ref": "main",
        "scan_id": "repo-main-test",
        "auto_ingest": True,
        "sync_registry": True,
        "tenant_id": "tenant_a",
        "role": "dev_team_a",
    }
    kwargs.update(overrides)
    return kwargs


def test_worker_scan_ingest_sync_and_temp_cleanup(monkeypatch, tmp_path: Path):
    writes, captured = _patch_scan_pipeline(monkeypatch, tmp_path, _report())
    ingested: dict[str, Any] = {}

    def _ingest(scan_id, parsed, **kwargs):
        ingested.update(scan_id=scan_id, parsed=parsed, kwargs=kwargs)
        return len(parsed.records)

    monkeypatch.setattr(task_mod, "ingest_sbom_scan", _ingest)
    monkeypatch.setattr(task_mod, "SessionLocal", _FakeSession)
    monkeypatch.setattr(task_mod, "sync_pkg_registry", lambda _session: 3)
    result = task_mod.scan_repo_trivy_task.apply(
        kwargs=_task_kwargs(), task_id="scan-task-000001"
    ).get()

    assert result["status"] == "COMPLETED"
    summary = result["vuln_summary"]
    assert summary["raw_count"] == summary["deduped_count"] == 1
    assert summary["package_count"] == 2
    assert summary["ingested"] is True
    assert summary["registry_synced_count"] == 3
    assert summary["tenant_id"] == "tenant_a"
    assert summary["classification"] == "internal_dev"
    assert ingested["kwargs"] == {"tenant_id": "tenant_a", "classification": "internal_dev"}
    assert [w["stage"] for w in writes] == ["cloning", "scanning", "ingesting", "completed"]
    assert writes[-1]["percent"] == 100 and writes[-1]["report_ready"] is True
    assert writes[-1]["report_size_bytes"] > 0
    assert not captured["repo_dir"].parent.exists()
    assert scanner.resolve_scan_report_path("scan-task-000001").is_file()


def test_worker_has_auth_consumes_one_time_credential_and_finally_deletes(
    monkeypatch, tmp_path: Path
):
    writes, captured = _patch_scan_pipeline(monkeypatch, tmp_path, _report())
    monkeypatch.setattr(
        task_mod,
        "pop_scan_credential",
        lambda _task_id: ("oauth2", "unit-test-token"),
    )
    result = task_mod.scan_repo_trivy_task.apply(
        kwargs=_task_kwargs(auto_ingest=False, has_auth=True),
        task_id="scan-task-000006",
    ).get()
    assert result["status"] == "COMPLETED"
    assert captured["clone_kwargs"]["git_username"] == "oauth2"
    assert captured["clone_kwargs"]["git_token"] == "unit-test-token"
    assert captured["credential_deletes"] == ["scan-task-000006"]
    assert "unit-test-token" not in json.dumps(writes)


def test_worker_has_auth_missing_credential_is_graceful_failure(
    monkeypatch, tmp_path: Path
):
    writes, captured = _patch_scan_pipeline(monkeypatch, tmp_path, _report())
    monkeypatch.setattr(task_mod, "pop_scan_credential", lambda _task_id: None)
    result = task_mod.scan_repo_trivy_task.apply(
        kwargs=_task_kwargs(auto_ingest=False, has_auth=True),
        task_id="scan-task-000007",
    ).get()
    assert result["status"] == "FAILED"
    assert "私有仓库临时认证凭据已过期或缺失，请重新提交扫描" in result["error"]
    assert writes[-1]["status"] == "FAILED"
    assert captured["credential_deletes"] == ["scan-task-000007"]


def test_worker_auditor_scope_and_no_auto_ingest(monkeypatch, tmp_path: Path):
    writes, _ = _patch_scan_pipeline(monkeypatch, tmp_path, _report())
    monkeypatch.setattr(
        task_mod, "ingest_sbom_scan", lambda *_a, **_k: pytest.fail("不应自动入库")
    )
    result = task_mod.scan_repo_trivy_task.apply(
        kwargs=_task_kwargs(
            role="sec_auditor", tenant_id="tenant_sec", auto_ingest=False
        ),
        task_id="scan-task-000002",
    ).get()
    summary = result["vuln_summary"]
    assert summary["deduped_count"] == 1
    assert summary["ingested"] is False
    assert "未开启自动入库" in summary["ingest_note"]
    assert summary["tenant_id"] == "shared" and summary["classification"] == "public"
    assert writes[-1]["tenant_id"] == "tenant_sec"


def test_worker_zero_vulns_completes_without_ingest(monkeypatch, tmp_path: Path):
    writes, _ = _patch_scan_pipeline(monkeypatch, tmp_path, _report(with_vulns=False))
    monkeypatch.setattr(
        task_mod, "ingest_sbom_scan", lambda *_a, **_k: pytest.fail("0 漏洞不应入库")
    )
    result = task_mod.scan_repo_trivy_task.apply(
        kwargs=_task_kwargs(), task_id="scan-task-000003"
    ).get()
    summary = result["vuln_summary"]
    assert result["status"] == "COMPLETED"
    assert summary["raw_count"] == summary["deduped_count"] == 0
    assert summary["dep_scope_counts"] == {
        "runtime_direct": 0, "runtime_transitive": 0, "dev_only": 0,
    }
    assert summary["ingested"] is False and "0 条" in summary["ingest_note"]
    assert writes[-1]["report_ready"] is True


def test_worker_clone_failure_is_failed_and_cleans_temp(monkeypatch, tmp_path: Path):
    writes, captured = _patch_scan_pipeline(monkeypatch, tmp_path, _report())

    def _clone_failure(_url, dest_dir, **_kwargs):
        captured["repo_dir"] = Path(dest_dir)
        Path(dest_dir).mkdir(parents=True)
        raise scanner.ScannerExecutionError("模拟克隆失败")

    monkeypatch.setattr(task_mod, "clone_repo", _clone_failure)
    result = task_mod.scan_repo_trivy_task.apply(
        kwargs=_task_kwargs(), task_id="scan-task-000004"
    ).get()
    assert result["status"] == "FAILED" and "模拟克隆失败" in result["error"]
    assert writes[-1]["status"] == "FAILED"
    assert writes[-1]["report_ready"] is False
    assert not captured["repo_dir"].parent.exists()


def test_worker_missing_trivy_is_readable_failure(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("UPLOAD_TMP_DIR", str(tmp_path))
    monkeypatch.setattr(
        task_mod,
        "check_scanner_binaries",
        lambda: (_ for _ in ()).throw(
            scanner.ScannerUnavailableError("缺少 trivy，请通过 Docker Compose 启动")
        ),
    )
    writes: list[dict[str, Any]] = []
    monkeypatch.setattr(
        task_mod, "write_scan_progress", lambda _task_id, **kw: writes.append(kw)
    )
    monkeypatch.setattr(task_mod, "delete_scan_credential", lambda _task_id: None)
    result = task_mod.scan_repo_trivy_task.apply(
        kwargs=_task_kwargs(), task_id="scan-task-000005"
    ).get()
    assert result["status"] == "FAILED"
    assert "Docker Compose" in result["error"]
    assert writes[-1]["status"] == "FAILED"


# --- API：202 / 422 / 403 / 404 / 409 与报告下载 ------------------------------


def test_submit_repo_scan_202_and_identity_forwarding(client, dev_token, monkeypatch):
    captured: dict[str, Any] = {}

    def _apply_async(*, kwargs, task_id):
        captured["delay"] = kwargs
        captured["task_id"] = task_id
        return SimpleNamespace(id=task_id)

    monkeypatch.setattr(task_mod.scan_repo_trivy_task, "apply_async", _apply_async)
    monkeypatch.setattr(
        scan_api,
        "write_scan_progress",
        lambda task_id, **kwargs: captured.update(progress={"task_id": task_id, **kwargs}),
    )
    resp = client.post(
        "/api/scans/repo",
        json={"repo_url": "https://github.com/owner/repo", "ref": "main"},
        headers=_auth(dev_token),
    )
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["task_id"] == captured["task_id"]
    assert body["status"] == "QUEUED" and body["stage"] == "queued"
    assert body["poll_url"] == f"/api/scans/{captured['task_id']}"
    assert body["report_url"] == f"/api/scans/{captured['task_id']}/report"
    assert captured["delay"]["tenant_id"] == "tenant_a"
    assert captured["delay"]["role"] == "dev_team_a"
    assert captured["delay"]["auto_ingest"] is True
    assert captured["delay"]["has_auth"] is False
    assert captured["progress"]["percent"] == 5
    assert captured["progress"]["only_if_absent"] is True


@pytest.mark.parametrize("blank_scan_id", ["", "   "])
def test_submit_repo_scan_blank_scan_id_uses_default(
    client, dev_token, monkeypatch, blank_scan_id
):
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        task_mod.scan_repo_trivy_task,
        "apply_async",
        lambda *, kwargs, task_id: captured.update(kwargs) or SimpleNamespace(id=task_id),
    )
    monkeypatch.setattr(scan_api, "write_scan_progress", lambda *_a, **_k: None)
    resp = client.post(
        "/api/scans/repo",
        json={
            "repo_url": "https://github.com/owner/repo",
            "ref": "main",
            "scan_id": blank_scan_id,
        },
        headers=_auth(dev_token),
    )
    assert resp.status_code == 202, resp.text
    expected = scanner.derive_default_scan_id("https://github.com/owner/repo", "main")
    assert resp.json()["scan_id"] == expected
    assert captured["scan_id"] == expected


def test_submit_repo_scan_nonblank_scan_id_sanitized_empty_422(
    client, dev_token, monkeypatch
):
    monkeypatch.setattr(
        task_mod.scan_repo_trivy_task,
        "apply_async",
        lambda **_kwargs: pytest.fail("非法 scan_id 不得投递"),
    )
    resp = client.post(
        "/api/scans/repo",
        json={"repo_url": "https://github.com/owner/repo", "scan_id": "///"},
        headers=_auth(dev_token),
    )
    assert resp.status_code == 422


@pytest.mark.parametrize(
    "payload",
    [
        {"repo_url": "file:///etc/passwd"},
        {"repo_url": "ssh://git@github.com/owner/repo"},
        {"repo_url": "https://127.0.0.1/owner/repo"},
        {"repo_url": "https://10.24.18.99/owner/repo"},
        {"repo_url": "https://169.254.169.254/owner/repo"},
        {"repo_url": "https://github.com/owner/repo", "ref": "--upload-pack=x"},
        {"repo_url": "https://github.com/owner/repo", "ref": "feature..bad"},
        {"repo_url": "https://github.com/owner/repo", "git_token": "bad\ntoken"},
    ],
)
def test_submit_repo_scan_validation_422(client, dev_token, monkeypatch, payload):
    monkeypatch.setattr(
        task_mod.scan_repo_trivy_task,
        "apply_async",
        lambda **_kwargs: pytest.fail("非法请求不得投递"),
    )
    resp = client.post("/api/scans/repo", json=payload, headers=_auth(dev_token))
    assert resp.status_code == 422, resp.text


@pytest.mark.parametrize("scope", [{"tenant_id": "shared"}, {"classification": "public"}])
def test_submit_repo_scan_forged_scope_403(client, dev_token, scope):
    payload = {"repo_url": "https://github.com/owner/repo", **scope}
    resp = client.post("/api/scans/repo", json=payload, headers=_auth(dev_token))
    assert resp.status_code == 403


def test_submit_repo_scan_broker_failure_503(client, dev_token, monkeypatch):
    monkeypatch.setattr(
        task_mod.scan_repo_trivy_task,
        "apply_async",
        lambda **_kwargs: (_ for _ in ()).throw(ConnectionError("broker down")),
    )
    resp = client.post(
        "/api/scans/repo",
        json={"repo_url": "https://github.com/owner/repo"},
        headers=_auth(dev_token),
    )
    assert resp.status_code == 503


def test_submit_repo_scan_token_uses_short_lived_channel_not_celery_kwargs(
    client, dev_token, monkeypatch
):
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        scan_api,
        "store_scan_credential",
        lambda task_id, **kwargs: captured.update(
            credential={"task_id": task_id, **kwargs}
        ),
    )
    monkeypatch.setattr(scan_api, "write_scan_progress", lambda *_a, **_k: None)

    def _apply_async(*, kwargs, task_id):
        captured.update(celery_kwargs=kwargs, task_id=task_id)
        return SimpleNamespace(id=task_id)

    monkeypatch.setattr(task_mod.scan_repo_trivy_task, "apply_async", _apply_async)
    resp = client.post(
        "/api/scans/repo",
        json={
            "repo_url": "https://github.com/owner/repo",
            "git_token": "unit-test-token",
            "git_username": "oauth2",
        },
        headers=_auth(dev_token),
    )
    assert resp.status_code == 202, resp.text
    assert "unit-test-token" not in resp.text
    assert captured["credential"] == {
        "task_id": captured["task_id"],
        "username": "oauth2",
        "token": "unit-test-token",
    }
    assert captured["celery_kwargs"]["has_auth"] is True
    assert "git_token" not in captured["celery_kwargs"]
    assert "git_username" not in captured["celery_kwargs"]
    assert "unit-test-token" not in json.dumps(captured["celery_kwargs"])


def test_submit_repo_scan_broker_failure_deletes_stored_credential(
    client, dev_token, monkeypatch
):
    deleted: list[str] = []
    monkeypatch.setattr(scan_api, "store_scan_credential", lambda *_a, **_k: None)
    monkeypatch.setattr(scan_api, "delete_scan_credential", deleted.append)
    monkeypatch.setattr(
        task_mod.scan_repo_trivy_task,
        "apply_async",
        lambda **_kwargs: (_ for _ in ()).throw(ConnectionError("broker down")),
    )
    resp = client.post(
        "/api/scans/repo",
        json={
            "repo_url": "https://github.com/owner/repo",
            "git_token": "unit-test-token",
        },
        headers=_auth(dev_token),
    )
    assert resp.status_code == 503
    assert len(deleted) == 1


def _progress(owner="tenant_a", **overrides):
    data = {
        "task_id": "scan-task-000001",
        "tenant_id": owner,
        "repo_url": "https://github.com/owner/repo",
        "ref": "main",
        "scan_id": "repo-main-test",
        "auto_ingest": True,
        "sync_registry": True,
        "status": "RUNNING",
        "stage": "scanning",
        "stage_label": "正在扫描",
        "percent": 55,
        "report_ready": False,
        "report_filename": None,
        "report_size_bytes": None,
        "vuln_summary": None,
        "error": None,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    data.update(overrides)
    return data


def test_status_cross_tenant_403_and_auditor_200(client, dev_token, sec_token, monkeypatch):
    monkeypatch.setattr(scan_api, "read_scan_progress", lambda _tid: _progress("tenant_other"))
    monkeypatch.setattr(scan_api, "_get_task_meta", lambda _tid: {"status": "STARTED"})
    assert client.get("/api/scans/scan-task-000001", headers=_auth(dev_token)).status_code == 403
    assert client.get("/api/scans/scan-task-000001", headers=_auth(sec_token)).status_code == 200


def test_status_kwargs_fallback_and_unknown_fail_closed(client, dev_token, monkeypatch):
    monkeypatch.setattr(scan_api, "read_scan_progress", lambda _tid: None)
    fallback_result = {
        "status": "FAILED",
        "error": "模拟扫描失败",
        "scan_id": "repo-main-test",
        "report_filename": "repo-main-test.json",
        "vuln_summary": {"raw_count": 1, "deduped_count": 1},
    }
    monkeypatch.setattr(
        scan_api,
        "_get_task_meta",
        lambda _tid: {
            "status": "SUCCESS",
            "kwargs": {"tenant_id": "tenant_a"},
            "result": fallback_result,
        },
    )
    resp = client.get("/api/scans/scan-task-000001", headers=_auth(dev_token))
    assert resp.status_code == 200
    assert resp.json()["status"] == "FAILED"
    assert resp.json()["error"] == "模拟扫描失败"
    assert resp.json()["result"] == fallback_result
    monkeypatch.setattr(scan_api, "_get_task_meta", lambda _tid: {"status": "PENDING"})
    assert client.get("/api/scans/scan-task-000001", headers=_auth(dev_token)).status_code == 404


def test_status_stale_and_report_url(client, dev_token, monkeypatch):
    monkeypatch.setenv("TRIVY_SCAN_STALE_SECONDS", "300")
    monkeypatch.setattr(
        scan_api,
        "read_scan_progress",
        lambda _tid: _progress(updated_at="2020-01-01T00:00:00+00:00"),
    )
    monkeypatch.setattr(scan_api, "_get_task_meta", lambda _tid: {"status": "STARTED"})
    stale = client.get("/api/scans/scan-task-000001", headers=_auth(dev_token)).json()
    assert stale["is_stale"] is True and stale["report_download_url"] is None
    monkeypatch.setattr(
        scan_api,
        "read_scan_progress",
        lambda _tid: _progress(status="COMPLETED", stage="completed", report_ready=True),
    )
    monkeypatch.setattr(scan_api, "_get_task_meta", lambda _tid: {"status": "SUCCESS"})
    complete = client.get("/api/scans/scan-task-000001", headers=_auth(dev_token)).json()
    assert complete["is_stale"] is False
    assert complete["report_download_url"] == "/api/scans/scan-task-000001/report"


def test_report_download_auth_ready_and_file(client, dev_token, monkeypatch, tmp_path: Path):
    monkeypatch.setenv("UPLOAD_TMP_DIR", str(tmp_path))
    path = scanner.resolve_scan_report_path("scan-task-000001")
    path.write_text(json.dumps(_report()), encoding="utf-8")
    monkeypatch.setattr(
        scan_api,
        "read_scan_progress",
        lambda _tid: _progress(
            status="COMPLETED",
            stage="completed",
            report_ready=True,
            report_filename="repo-main-test.json",
        ),
    )
    monkeypatch.setattr(scan_api, "_get_task_meta", lambda _tid: {"status": "SUCCESS"})
    resp = client.get("/api/scans/scan-task-000001/report", headers=_auth(dev_token))
    assert resp.status_code == 200, resp.text
    assert resp.json()["SchemaVersion"] == 2
    assert "repo-main-test.json" in resp.headers["content-disposition"]

    monkeypatch.setattr(scan_api, "read_scan_progress", lambda _tid: _progress("tenant_other"))
    resp = client.get("/api/scans/scan-task-000001/report", headers=_auth(dev_token))
    assert resp.status_code == 403


def test_report_not_ready_409_failed_or_missing_404(client, dev_token, monkeypatch, tmp_path: Path):
    monkeypatch.setenv("UPLOAD_TMP_DIR", str(tmp_path))
    monkeypatch.setattr(scan_api, "_get_task_meta", lambda _tid: {"status": "STARTED"})
    monkeypatch.setattr(scan_api, "read_scan_progress", lambda _tid: _progress())
    resp = client.get("/api/scans/scan-task-000001/report", headers=_auth(dev_token))
    assert resp.status_code == 409
    monkeypatch.setattr(
        scan_api,
        "read_scan_progress",
        lambda _tid: _progress(status="FAILED", stage="failed", error="模拟失败"),
    )
    resp = client.get("/api/scans/scan-task-000001/report", headers=_auth(dev_token))
    assert resp.status_code == 404
    monkeypatch.setattr(
        scan_api,
        "read_scan_progress",
        lambda _tid: _progress(status="COMPLETED", report_ready=True),
    )
    resp = client.get("/api/scans/scan-task-000001/report", headers=_auth(dev_token))
    assert resp.status_code == 404


def test_submit_and_status_require_auth(client):
    resp = client.post("/api/scans/repo", json={"repo_url": "https://github.com/o/r"})
    assert resp.status_code == 401
    assert client.get("/api/scans/scan-task-000001").status_code == 401
    assert client.get("/api/scans/scan-task-000001/report").status_code == 401


def test_docker_and_celery_wiring():
    root = Path(__file__).resolve().parents[2]
    dockerfile = (root / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert "git ca-certificates" in dockerfile
    assert "aquasec/trivy:0.58.2" in dockerfile
    compose = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    env_example = (root / ".env.example").read_text(encoding="utf-8")
    assert "trivy_cache" in compose["volumes"]
    for name in ("TRIVY_ALLOWED_INTERNAL_HOSTS", "TRIVY_ALLOW_HTTP_GIT"):
        assert f"{name}=" in env_example
    for service in ("backend", "celery-worker"):
        env = compose["services"][service]["environment"]
        assert env["TRIVY_CACHE_DIR"] == "/root/.cache/trivy"
        assert env["TRIVY_ALLOWED_INTERNAL_HOSTS"] == "${TRIVY_ALLOWED_INTERNAL_HOSTS:-}"
        assert env["TRIVY_ALLOW_HTTP_GIT"] == "${TRIVY_ALLOW_HTTP_GIT:-false}"
        assert env["TRIVY_ALLOW_FAKE_IP_DNS"] == "${TRIVY_ALLOW_FAKE_IP_DNS:-true}"
        assert env["TRIVY_SKIP_DB_UPDATE"] == "${TRIVY_SKIP_DB_UPDATE:-false}"
        assert env["TRIVY_OFFLINE_SCAN"] == "${TRIVY_OFFLINE_SCAN:-false}"
        assert "trivy_cache:/root/.cache/trivy" in compose["services"][service]["volumes"]
    assert "app.tasks.repo_scan" in task_mod.celery_app.conf.include
