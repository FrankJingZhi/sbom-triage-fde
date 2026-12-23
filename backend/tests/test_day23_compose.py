"""Day 23: static delivery checks and configurable runtime path tests."""

from __future__ import annotations

import importlib
import os
from pathlib import Path

import pytest
import yaml
from fastapi import HTTPException

from app.api import batch_triage, documents


REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module", autouse=True)
def _restore_path_modules():
    """Reload path-dependent modules after these tests.

    importlib.reload mutates the shared module object in place, so without this
    finalizer the tmp_path overrides would leak into other tests.
    """
    names = ("UPLOAD_TMP_DIR", "COMPLIANCE_DATA_DIR")
    original = {name: os.environ.get(name) for name in names}
    yield
    for name, value in original.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
    importlib.reload(batch_triage)
    importlib.reload(documents)


@pytest.fixture(scope="module")
def compose() -> dict:
    return yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text("utf-8"))


def test_compose_contains_full_stack_and_observability_profile(compose: dict) -> None:
    services = compose["services"]
    assert {
        "db",
        "redis",
        "backend",
        "celery-worker",
        "nginx",
        "langfuse-db",
        "langfuse",
    } <= services.keys()
    assert services["langfuse-db"]["profiles"] == ["observability"]
    assert services["langfuse"]["profiles"] == ["observability"]
    assert services["langfuse"]["environment"]["HOSTNAME"] == "0.0.0.0"
    assert services["nginx"]["ports"] == ["${NGINX_PORT:-80}:80"]


def test_backend_and_worker_share_upload_volume_and_network_environment(
    compose: dict,
) -> None:
    services = compose["services"]
    backend = services["backend"]
    worker = services["celery-worker"]

    def upload_target(service: dict) -> str:
        for mount in service["volumes"]:
            if isinstance(mount, str):
                parts = mount.split(":")
                if parts[0] == "sbom_uploads":
                    return parts[1]
            elif mount.get("source") == "sbom_uploads":
                return mount["target"]
        raise AssertionError("sbom_uploads mount is missing")

    assert upload_target(backend) == upload_target(worker) == "/shared/uploads"
    assert backend["env_file"] == worker["env_file"] == [".env"]
    for name in (
        "DATABASE_URL",
        "REDIS_URL",
        "LANGFUSE_HOST",
        "UPLOAD_TMP_DIR",
        "COMPLIANCE_DATA_DIR",
    ):
        assert backend["environment"][name] == worker["environment"][name]
    assert backend["environment"]["LANGFUSE_HOST"] == "http://langfuse:3000"


def test_compose_langfuse_secrets_are_environment_injected(compose: dict) -> None:
    services = compose["services"]
    sensitive_values = (
        services["langfuse-db"]["environment"]["POSTGRES_PASSWORD"],
        services["langfuse"]["environment"]["DATABASE_URL"],
        services["langfuse"]["environment"]["NEXTAUTH_SECRET"],
        services["langfuse"]["environment"]["SALT"],
        services["langfuse"]["environment"]["LANGFUSE_INIT_USER_PASSWORD"],
        services["langfuse"]["environment"]["LANGFUSE_INIT_PROJECT_PUBLIC_KEY"],
        services["langfuse"]["environment"]["LANGFUSE_INIT_PROJECT_SECRET_KEY"],
    )
    assert all("${LANGFUSE_" in str(value) for value in sensitive_values)

    env_example = (REPO_ROOT / ".env.example").read_text("utf-8")
    for name in (
        "LANGFUSE_DB_PASSWORD",
        "LANGFUSE_NEXTAUTH_SECRET",
        "LANGFUSE_SALT",
        "LANGFUSE_INIT_USER_PASSWORD",
        "LANGFUSE_PUBLIC_KEY",
        "LANGFUSE_SECRET_KEY",
    ):
        assert f"{name}=" in env_example


def test_nginx_gateway_sse_upload_health_and_mjs_configuration() -> None:
    config = (REPO_ROOT / "deploy" / "nginx" / "default.conf").read_text("utf-8")
    for directive in (
        "proxy_buffering off;",
        "proxy_cache off;",
        "gzip off;",
        "chunked_transfer_encoding on;",
        "proxy_read_timeout 3600s;",
        "client_max_body_size 60m;",
        "location = /health",
        "location = /api/health",
        "application/javascript mjs;",
        "try_files $uri $uri/ /index.html;",
    ):
        assert directive in config


def test_dockerignore_excludes_all_local_secrets_and_build_artifacts() -> None:
    patterns = {
        line.strip()
        for line in (REPO_ROOT / ".dockerignore").read_text("utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }
    assert {
        ".env",
        ".env.*",
        "!.env.example",
        ".secrets",
        ".git",
        "backend/.venv",
        "backend/tmp",
        "backend/.pytest_cache",
        ".pytest_cache",
        "frontend/node_modules",
        "frontend/dist",
        ".DS_Store",
        "*.log",
        "chrome-extension",
        "mock-legacy-vuln-portal",
        "whistle",
        ".whistle",
    } <= patterns


def test_upload_tmp_dir_default_and_environment_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        batch_triage, "UPLOAD_TMP_DIR", batch_triage.UPLOAD_TMP_DIR
    )
    monkeypatch.delenv("UPLOAD_TMP_DIR", raising=False)
    module = importlib.reload(batch_triage)
    assert module.UPLOAD_TMP_DIR == REPO_ROOT / "backend" / "tmp" / "uploads"

    override = tmp_path / "shared-uploads"
    monkeypatch.setenv("UPLOAD_TMP_DIR", str(override))
    module = importlib.reload(batch_triage)
    assert module.UPLOAD_TMP_DIR == override


def test_compliance_data_dir_default_override_and_traversal_guard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for name in ("_DATA_DIR", "_COMPLIANCE_DIR"):
        monkeypatch.setattr(documents, name, getattr(documents, name))

    monkeypatch.delenv("COMPLIANCE_DATA_DIR", raising=False)
    module = importlib.reload(documents)
    assert module._DATA_DIR == (REPO_ROOT / "data").resolve()
    assert module._COMPLIANCE_DIR == (REPO_ROOT / "data" / "compliance").resolve()

    override = tmp_path / "documents"
    compliance = override / "compliance"
    compliance.mkdir(parents=True)
    pdf = compliance / "policy.pdf"
    pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")
    monkeypatch.setenv("COMPLIANCE_DATA_DIR", str(override))
    module = importlib.reload(documents)
    assert module._DATA_DIR == override.resolve()
    assert module._COMPLIANCE_DIR == compliance.resolve()
    assert module._resolve_document(pdf.name) == pdf.resolve()

    with pytest.raises(HTTPException) as exc_info:
        module._resolve_document("../outside.pdf")
    assert exc_info.value.status_code == 404
