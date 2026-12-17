"""Day 18：Chrome 扩展 CORS 精确白名单收紧测试。

背景：main.py 移除宽泛的 allow_origin_regex=r"^chrome-extension://.*$"，
改为从环境变量 CHROME_EXTENSION_ORIGIN 读取（逗号分隔多个扩展源，空项忽略），
仅将精确源追加到 allow_origins。

Starlette（当前 1.10）语义说明：
  - 预检 OPTIONS 非白名单源 -> 400 "Disallowed CORS origin"；
  - 简单请求非白名单源 -> 请求本体照常处理，但绝不回显
    Access-Control-Allow-Origin，浏览器端 CORS 校验失败、脚本读不到响应，
    即"被拒绝"的判定标准为无 ACAO 头（而非 HTTP 状态码）。

本文件覆盖：
  1. 白名单扩展源简单请求 -> 200 且 Access-Control-Allow-Origin 精确回显；
  2. 未授权随机恶意扩展源 -> 不返回 ACAO（含合法 ID 加后缀/大小写伪装等
     旧宽泛正则会误放行的破坏面）；
  3. 白名单扩展源预检 OPTIONS -> 200 + 正确 ACAO；恶意源预检 -> 400 无 ACAO；
  4. 逗号分隔多源 + 空项忽略；变量为空/未设置时不放行任何扩展源；
  5. 既有前端开发源（Vite 5173）不受影响；
  6. manifest.json 顶层 key 派生的扩展 ID 与 .env 白名单源一致（防配置漂移）。

环境隔离：reload 会重新执行 main 的 `from dotenv import load_dotenv` 与
load_dotenv(.env)，故在 reload 期间将 dotenv.load_dotenv 整体替换为 no-op，
让 monkeypatch 设置的环境变量成为唯一输入，不改动真实 .env；模块结束后
再以真实环境 reload 一次，恢复 app.main.app 的正式配置。

运行方式（仓库根目录）：
    uv --project backend run pytest backend/tests/test_day18_extension_cors.py -v
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parents[2]

# manifest key 锁定的正式扩展源（与根目录 .env 的 CHROME_EXTENSION_ORIGIN 一致）
ALLOWED_ORIGIN = "chrome-extension://lindkohcppiibiobegfgfacnafejhpnd"
# 未授权的随机恶意扩展源（32 位 a，不在白名单内）
MALICIOUS_ORIGIN = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
# 第二个合法扩展源（多源逗号分隔场景）
SECOND_ORIGIN = "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def _build_client(monkeypatch: pytest.MonkeyPatch, env_value: str | None) -> TestClient:
    """按指定环境变量重建 app，确保 CORS 白名单在导入期按新配置装配。

    reload 会重新执行 `from dotenv import load_dotenv` 并加载真实 .env，
    仅 patch main 命名空间内的引用无效；因此直接 patch dotenv.load_dotenv
    为 no-op，让 monkeypatch 的值（含空串/删除）成为唯一输入。
    """
    if env_value is None:
        monkeypatch.delenv("CHROME_EXTENSION_ORIGIN", raising=False)
    else:
        monkeypatch.setenv("CHROME_EXTENSION_ORIGIN", env_value)
    import app.main as main_module

    with patch("dotenv.load_dotenv", lambda *args, **kwargs: False):
        main_module = importlib.reload(main_module)
    return TestClient(main_module.app)


@pytest.fixture(autouse=True, scope="module")
def _restore_real_app():
    """模块结束后以真实环境重建 app，避免测试配置泄漏给后续测试模块。"""
    yield
    import app.main as main_module

    importlib.reload(main_module)


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    """默认白名单：仅正式扩展源（模拟 .env 单源配置）。"""
    return _build_client(monkeypatch, ALLOWED_ORIGIN)


# --- 1. 合法白名单扩展源：200 + 精确 ACAO 回显 -------------------------------

def test_whitelisted_extension_simple_request_allowed(client: TestClient):
    resp = client.get("/health", headers={"Origin": ALLOWED_ORIGIN})
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
    assert resp.headers["access-control-allow-origin"] == ALLOWED_ORIGIN


# --- 2. 未授权随机恶意扩展源：拒绝且不回显 ACAO ------------------------------

@pytest.mark.parametrize(
    "evil_origin",
    [
        MALICIOUS_ORIGIN,
        # 合法 ID 加后缀：旧宽泛正则会放行，精确白名单必须拒绝
        ALLOWED_ORIGIN + "evil",
        # 大小写/前后缀伪装
        "chrome-extension://LINDKOHCPPIIBIOBEGFGFACNAFEJHPND",
        "null",
    ],
)
def test_unauthorized_extension_rejected_without_acao(
    client: TestClient, evil_origin: str
):
    resp = client.get("/health", headers={"Origin": evil_origin})
    # 简单请求：非白名单源绝不回显 ACAO，浏览器端 CORS 校验失败即被拒绝
    assert "access-control-allow-origin" not in resp.headers


# --- 3. 预检 OPTIONS：白名单放行 / 恶意源拒绝 --------------------------------

def test_whitelisted_extension_preflight_allowed(client: TestClient):
    resp = client.options(
        "/api/auth/login",
        headers={
            "Origin": ALLOWED_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,authorization",
        },
    )
    assert resp.status_code == 200
    assert resp.headers["access-control-allow-origin"] == ALLOWED_ORIGIN
    assert "POST" in resp.headers["access-control-allow-methods"]


def test_unauthorized_extension_preflight_rejected(client: TestClient):
    resp = client.options(
        "/api/auth/login",
        headers={
            "Origin": MALICIOUS_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,authorization",
        },
    )
    assert resp.status_code == 400
    assert "access-control-allow-origin" not in resp.headers


# --- 4. 逗号分隔多源 + 空项忽略；空值/未设置不放行任何扩展源 ------------------

def test_comma_separated_origins_with_empty_items(monkeypatch: pytest.MonkeyPatch):
    client = _build_client(
        monkeypatch, f" {ALLOWED_ORIGIN} ,, {SECOND_ORIGIN} , "
    )
    for origin in (ALLOWED_ORIGIN, SECOND_ORIGIN):
        resp = client.get("/health", headers={"Origin": origin})
        assert resp.status_code == 200
        assert resp.headers["access-control-allow-origin"] == origin
    resp = client.get("/health", headers={"Origin": MALICIOUS_ORIGIN})
    assert "access-control-allow-origin" not in resp.headers


@pytest.mark.parametrize("env_value", ["", " , , "])
def test_blank_env_disallows_all_extensions(
    monkeypatch: pytest.MonkeyPatch, env_value: str
):
    client = _build_client(monkeypatch, env_value)
    resp = client.get("/health", headers={"Origin": ALLOWED_ORIGIN})
    assert "access-control-allow-origin" not in resp.headers


def test_unset_env_disallows_all_extensions(monkeypatch: pytest.MonkeyPatch):
    client = _build_client(monkeypatch, None)
    resp = client.get("/health", headers={"Origin": MALICIOUS_ORIGIN})
    assert "access-control-allow-origin" not in resp.headers
    # 预检层面同样拒绝
    preflight = client.options(
        "/health",
        headers={
            "Origin": MALICIOUS_ORIGIN,
            "Access-Control-Request-Method": "GET",
        },
    )
    assert preflight.status_code == 400
    assert "access-control-allow-origin" not in preflight.headers


# --- 5. 既有前端开发源不受影响 ----------------------------------------------

@pytest.mark.parametrize(
    "frontend_origin", ["http://localhost:5173", "http://127.0.0.1:5173"]
)
def test_frontend_dev_origins_still_allowed(
    client: TestClient, frontend_origin: str
):
    resp = client.get("/health", headers={"Origin": frontend_origin})
    assert resp.status_code == 200
    assert resp.headers["access-control-allow-origin"] == frontend_origin


# --- 6. manifest key 派生 ID 与白名单源一致（防漂移） -------------------------

def test_manifest_key_derives_whitelisted_extension_id():
    manifest = json.loads(
        (_REPO_ROOT / "chrome-extension" / "manifest.json").read_text(
            encoding="utf-8"
        )
    )
    assert "key" in manifest, "manifest.json 缺少顶层 key，扩展 ID 将随加载路径漂移"
    der = base64.b64decode(manifest["key"])
    digest = hashlib.sha256(der).hexdigest()[:32]
    ext_id = "".join(chr(ord("a") + int(c, 16)) for c in digest)
    assert f"chrome-extension://{ext_id}" == ALLOWED_ORIGIN
