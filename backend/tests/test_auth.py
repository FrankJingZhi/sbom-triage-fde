"""Day 11：JWT 双角色登录 + 鉴权拦截测试（含刻意破坏验证）。

覆盖 5 个必测场景：
  1. dev_team_a / sec_auditor 登录成功拿 Token（HS256，Claim 齐全）；
  2. 无 Token 访问 /api/auth/me 及全部核心业务接口 -> 401（绝不 422/500）；
  3. 篡改 JWT Payload 中间段（签名失效）-> 401；
  4. 已过期 Token（exp 在过去）-> 401；
  5. 有效 Token 访问 /api/auth/me -> 200，tenant_id/role 与登录角色严格一致。

补充破坏面：非 Bearer 前缀 / 账号密码错误 / 缺 Claim / alg=none / 错误密钥签名，
以及免鉴权白名单（/docs、/openapi.json、/api/auth/login）放行验证。
业务接口用 mock 隔离 DB/LLM，纯本地可跑。

运行方式（仓库根目录）：
    uv --project backend run pytest backend/tests/test_auth.py -v
"""

from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient

from app.auth import JWT_ALGORITHM, _jwt_secret
from app.main import app

# 核心业务接口清单（method, path, json body）：全部要求 401 拦截
_CORE_ENDPOINTS = [
    ("POST", "/api/v1/triage/stream", {"scan_id": "scan-x", "cve_id": "CVE-2026-99999"}),
    ("POST", "/api/v1/triage/structured-stream", {"scan_id": "scan-x", "cve_id": "CVE-2026-99999"}),
    ("GET", "/api/vulns", None),
    ("GET", "/api/hitl/pending", None),
    ("GET", "/api/hitl/tickets", None),
    ("POST", "/api/hitl/approve", {"approval_id": "nonexistent", "decision": "approved"}),
    ("GET", "/api/documents/demo.pdf", None),
]

_EXPECTED_USERS = {
    "dev_team_a": {
        "username": "dev_team_a",
        "tenant_id": "tenant_a",
        "role": "dev_team_a",
        "allowed_classifications": ["public", "internal"],
    },
    "sec_auditor": {
        "username": "sec_auditor",
        "tenant_id": "tenant_sec",
        "role": "sec_auditor",
        "allowed_classifications": ["public", "internal", "internal_0day"],
    },
}

_PASSWORDS = {"dev_team_a": "dev123456", "sec_auditor": "sec123456"}


@pytest.fixture()
def client():
    return TestClient(app)


def _login(client, username):
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": _PASSWORDS[username]},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _tamper_payload(token: str) -> str:
    """保留原签名，替换 Payload 中间段（提权篡改：role/tenant/密级全改）。"""
    header, _payload, signature = token.split(".")
    evil = {
        "sub": "dev_team_a",
        "tenant_id": "tenant_sec",
        "role": "sec_auditor",
        "allowed_classifications": ["public", "internal", "internal_0day"],
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600,
    }
    middle = _b64url(json.dumps(evil).encode("utf-8"))
    return f"{header}.{middle}.{signature}"


# ---------------------------------------------------------------------------
# 场景 1：双角色登录成功
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("username", ["dev_team_a", "sec_auditor"])
def test_login_success_both_roles(client, username):
    body = _login(client, username)
    assert body["token_type"] == "bearer"
    assert body["user"] == _EXPECTED_USERS[username]
    token = body["access_token"]
    assert token.count(".") == 2

    # 头部算法锁定 HS256
    header = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))
    assert header["alg"] == "HS256"

    payload = jwt.decode(
        token, _jwt_secret(), algorithms=[JWT_ALGORITHM],
        options={"require": ["sub", "tenant_id", "role", "allowed_classifications", "iat", "exp"]},
    )
    assert payload["sub"] == username
    assert payload["tenant_id"] == _EXPECTED_USERS[username]["tenant_id"]
    assert payload["role"] == username
    assert payload["allowed_classifications"] == _EXPECTED_USERS[username]["allowed_classifications"]
    # 默认 8 小时过期
    assert payload["exp"] - payload["iat"] == 8 * 3600
    # 密码绝不出现在响应中
    assert _PASSWORDS[username] not in json.dumps(body)


@pytest.mark.parametrize(
    "username,password",
    [("dev_team_a", "wrong-pass"), ("sec_auditor", "dev123456"), ("ghost", "whatever")],
)
def test_login_bad_credentials_uniform_401(client, username, password):
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 401
    assert resp.json()["detail"] == "账号或密码错误"


# ---------------------------------------------------------------------------
# 场景 2：无 Token -> me + 全部核心业务接口 401（绝不 422/500）
# ---------------------------------------------------------------------------
def test_me_without_token_401(client):
    resp = client.get("/api/auth/me")
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("method,path,body", _CORE_ENDPOINTS,
                         ids=[p for _, p, _ in _CORE_ENDPOINTS])
def test_core_endpoints_without_token_401(client, method, path, body):
    resp = client.request(method, path, json=body)
    assert resp.status_code == 401, f"{method} {path} -> {resp.status_code}"
    assert resp.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("header", ["Basic abc123", "bearer", "Bearer ", "Token xyz", "Bearercat x.y.z"])
def test_non_bearer_scheme_401(client, header):
    resp = client.get("/api/auth/me", headers={"Authorization": header})
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == "Bearer"


# ---------------------------------------------------------------------------
# 场景 3：篡改 Payload 中间段（签名失效）-> 401
# ---------------------------------------------------------------------------
def test_tampered_payload_401(client):
    token = _login(client, "dev_team_a")["access_token"]
    tampered = _tamper_payload(token)
    assert tampered != token
    resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {tampered}"})
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == "Bearer"


# ---------------------------------------------------------------------------
# 场景 4：exp 在过去 -> 401
# ---------------------------------------------------------------------------
def test_expired_token_401(client):
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "dev_team_a", "tenant_id": "tenant_a", "role": "dev_team_a",
        "allowed_classifications": ["public", "internal"],
        "iat": now - timedelta(hours=9),
        "exp": now - timedelta(hours=1),
    }
    expired = jwt.encode(payload, _jwt_secret(), algorithm=JWT_ALGORITHM)
    resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired}"})
    assert resp.status_code == 401
    assert "过期" in resp.json()["detail"]
    assert resp.headers["www-authenticate"] == "Bearer"


# ---------------------------------------------------------------------------
# 场景 5：有效 Token -> /me 200，tenant_id/role 与登录角色严格一致
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("username", ["dev_team_a", "sec_auditor"])
def test_me_with_valid_token_matches_login_role(client, username, caplog):
    body = _login(client, username)
    with caplog.at_level("INFO", logger="app.auth"):
        resp = client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {body['access_token']}"},
        )
    assert resp.status_code == 200
    assert resp.json() == _EXPECTED_USERS[username]
    expected_log = (
        f"[AUTH] username={username} "
        f"tenant_id={_EXPECTED_USERS[username]['tenant_id']} role={username}"
    )
    assert expected_log in caplog.text


# ---------------------------------------------------------------------------
# 补充破坏面：缺 Claim / alg=none / 错误密钥 / 结构损坏
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("missing", ["sub", "tenant_id", "role", "allowed_classifications", "exp", "iat"])
def test_missing_claim_401(client, missing):
    now = datetime.now(timezone.utc)
    payload = {
        "sub": "dev_team_a", "tenant_id": "tenant_a", "role": "dev_team_a",
        "allowed_classifications": ["public", "internal"],
        "iat": now, "exp": now + timedelta(hours=1),
    }
    payload.pop(missing)
    token = jwt.encode(payload, _jwt_secret(), algorithm=JWT_ALGORITHM)
    resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401


def test_alg_none_401(client):
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url(json.dumps({
        "sub": "sec_auditor", "tenant_id": "tenant_sec", "role": "sec_auditor",
        "allowed_classifications": ["public", "internal", "internal_0day"],
        "iat": int(time.time()), "exp": int(time.time()) + 3600,
    }).encode("utf-8"))
    resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {header}.{payload}."})
    assert resp.status_code == 401


def test_wrong_secret_signature_401(client):
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {"sub": "sec_auditor", "tenant_id": "tenant_sec", "role": "sec_auditor",
         "allowed_classifications": ["public"], "iat": now, "exp": now + timedelta(hours=1)},
        "attacker-secret-0123456789abcdef0123456789abcdef", algorithm=JWT_ALGORITHM,
    )
    resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401


def test_garbage_token_401(client):
    resp = client.get("/api/auth/me", headers={"Authorization": "Bearer not-a-jwt"})
    assert resp.status_code == 401


def test_illegal_role_claim_401(client):
    """签名合法但 role 不在双角色枚举内 -> 401（而非 500）。"""
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {"sub": "dev_team_a", "tenant_id": "tenant_a", "role": "super_admin",
         "allowed_classifications": ["public"], "iat": now, "exp": now + timedelta(hours=1)},
        _jwt_secret(), algorithm=JWT_ALGORITHM,
    )
    resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# 白名单放行 + 合法 Token 走通业务链路（mock DB，验证鉴权日志）
# ---------------------------------------------------------------------------
def test_public_endpoints_bypass_auth(client):
    assert client.get("/openapi.json").status_code == 200
    assert client.get("/docs").status_code == 200
    # login 本身免鉴权：错误凭据是 401（业务拒绝），而非缺 Token 拦截
    resp = client.post("/api/auth/login", json={"username": "x", "password": "y"})
    assert resp.status_code == 401
    assert resp.json()["detail"] == "账号或密码错误"


def test_vulns_with_valid_token_passes_auth(client, dev_token, monkeypatch, caplog):
    """合法 Token 通过鉴权抵达业务层（mock DB 查询），且日志含 tenant_id/role。"""
    from app.api import vulns as vulns_api
    from app.db.session import get_db

    class _Result:
        def mappings(self):
            return self

        def all(self):
            return []

    class _FakeDB:
        def execute(self, *a, **k):
            return _Result()

    app.dependency_overrides[get_db] = lambda: _FakeDB()
    try:
        with caplog.at_level("INFO", logger="app.auth"):
            resp = client.get("/api/vulns", headers={"Authorization": f"Bearer {dev_token}"})
        assert resp.status_code == 200
        assert resp.json() == {"items": [], "total": 0,
                               "scope_counts": {"runtime_direct": 0, "runtime_transitive": 0, "dev_only": 0}}
        assert "tenant_id=tenant_a role=dev_team_a" in caplog.text
    finally:
        app.dependency_overrides.pop(get_db, None)
