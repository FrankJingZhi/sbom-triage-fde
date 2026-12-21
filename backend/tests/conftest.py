"""pytest 路径引导：保证从仓库根目录运行时可导入 backend 下的 app 包。"""

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


# --- Day 11：JWT 鉴权测试夹具 ------------------------------------------------
# 核心业务接口已统一接入 Depends(get_current_user)，旧测试须携带合法 Token。
import os  # noqa: E402

import pytest  # noqa: E402
from dotenv import load_dotenv  # noqa: E402

_REPO_ROOT = BACKEND_DIR.parent
load_dotenv(_REPO_ROOT / ".env", encoding="utf-8", override=False)
# .env 未配置密钥时（如 CI 裸环境）注入测试专用密钥，保证夹具可签发
os.environ.setdefault("JWT_SECRET_KEY", "pytest-only-day11-test-secret")

# Day 21：单测环境默认关闭 Langfuse 上报（Fail-Open NoOp）。
# 注意：app.main 导入期会执行 load_dotenv(..., override=True)，在 pytest
# 收集阶段导入 app.main 时会把 .env 里的 LANGFUSE_ENABLED=true 覆盖回来；
# 因此除模块级预设外，还通过 autouse 夹具在每个用例前后强制复位，彻底杜绝
# 单测向本地真实 Langfuse 后台写入测试脏数据。
os.environ["LANGFUSE_ENABLED"] = "false"

from app.auth import CurrentUser, create_access_token  # noqa: E402
from app.observability.langfuse_client import reset_langfuse  # noqa: E402


@pytest.fixture(autouse=True)
def _disable_langfuse_in_tests(monkeypatch):
    """隔离 Langfuse：防 app.main 的 override=True 让单测污染真实 Langfuse。"""
    monkeypatch.setenv("LANGFUSE_ENABLED", "false")
    reset_langfuse()
    yield
    reset_langfuse()

_TEST_USERS = {
    "dev_team_a": CurrentUser(
        username="dev_team_a",
        tenant_id="tenant_a",
        role="dev_team_a",
        allowed_classifications=["public", "internal"],
    ),
    "sec_auditor": CurrentUser(
        username="sec_auditor",
        tenant_id="tenant_sec",
        role="sec_auditor",
        allowed_classifications=["public", "internal", "internal_0day"],
    ),
}


@pytest.fixture()
def dev_token() -> str:
    """dev_team_a 合法 JWT（走真实签发链路）。"""
    return create_access_token(_TEST_USERS["dev_team_a"])


@pytest.fixture()
def sec_token() -> str:
    """sec_auditor 合法 JWT（走真实签发链路）。"""
    return create_access_token(_TEST_USERS["sec_auditor"])


@pytest.fixture()
def auth_headers(sec_token) -> dict[str, str]:
    """默认以 sec_auditor（最高密级演示角色）访问业务接口的 Header。"""
    return {"Authorization": f"Bearer {sec_token}"}
