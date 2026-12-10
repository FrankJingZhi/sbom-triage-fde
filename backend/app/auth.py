"""Day 11：JWT 双角色认证与 FastAPI 鉴权依赖（唯一身份事实源）。

- 算法锁定 HS256；密钥/过期时间从根目录 .env 读取
  （JWT_SECRET_KEY 必填、无代码默认值；JWT_EXPIRE_HOURS 默认 8 小时）。
- CurrentUser 携带 tenant_id / role / allowed_classifications 完整字段，
  为 Day 12 SQL 租户/密级硬过滤预留（Day 11 只认证，不做数据过滤）。
- 所有鉴权失败（缺失 Header、非 Bearer、签名篡改、过期、缺 Claim 等）
  统一 401 + WWW-Authenticate: Bearer，绝不逃逸 500/422。
- 内置账号仅为本地演示数据，禁止替换为真实敏感凭据。
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

import jwt
from dotenv import load_dotenv
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security.utils import get_authorization_scheme_param
from pydantic import BaseModel, Field, ValidationError

logger = logging.getLogger(__name__)

# --- 环境引导：与 app.main 一致，兼容从仓库根或 backend 目录导入 -------------
_REPO_ROOT = Path(__file__).resolve().parents[2]
for _env_path in (_REPO_ROOT / ".env", _REPO_ROOT / "backend" / ".env"):
    if _env_path.is_file():
        load_dotenv(_env_path, encoding="utf-8", override=False)

# 算法锁死 HS256：解码端同样只接受 HS256，杜绝 alg=none / RS256 混淆攻击
JWT_ALGORITHM = "HS256"
_DEFAULT_EXPIRE_HOURS = 8.0


class CurrentUser(BaseModel):
    """已认证用户上下文（Day 12 租户/密级硬过滤的输入）。"""

    username: str
    tenant_id: str
    role: Literal["dev_team_a", "sec_auditor"]
    allowed_classifications: list[str]


class LoginRequest(BaseModel):
    """POST /api/auth/login 入参。"""

    username: str
    password: str


# 本地演示账号（非真实敏感数据）：密码仅存在于进程内，绝不出现在响应/日志中
_DEMO_USERS: dict[str, dict] = {
    "dev_team_a": {
        "password": "dev123456",
        "user": CurrentUser(
            username="dev_team_a",
            tenant_id="tenant_a",
            role="dev_team_a",
            allowed_classifications=["public", "internal"],
        ),
    },
    "sec_auditor": {
        "password": "sec123456",
        "user": CurrentUser(
            username="sec_auditor",
            tenant_id="tenant_sec",
            role="sec_auditor",
            allowed_classifications=["public", "internal", "internal_0day"],
        ),
    },
}


def _jwt_secret() -> str:
    """密钥仅来自环境变量/.env，不设代码默认值（防弱密钥悄悄上线）。"""
    secret = os.getenv("JWT_SECRET_KEY", "").strip()
    if not secret:
        # 配置缺失属部署错误而非请求错误：这里抛 RuntimeError 由启动方兜底
        raise RuntimeError("JWT_SECRET_KEY 未配置：请在仓库根目录 .env 中设置")
    return secret


def _expire_hours() -> float:
    """过期时间（小时），默认 8；非法值回退默认并 WARNING。"""
    raw = os.getenv("JWT_EXPIRE_HOURS", "").strip()
    if not raw:
        return _DEFAULT_EXPIRE_HOURS
    try:
        hours = float(raw)
    except ValueError:
        hours = -1.0
    if hours <= 0:
        logger.warning(
            "[AUTH] JWT_EXPIRE_HOURS=%r 非法，回退默认 %s 小时", raw, _DEFAULT_EXPIRE_HOURS
        )
        return _DEFAULT_EXPIRE_HOURS
    return hours


def create_access_token(user: CurrentUser) -> str:
    """签发 JWT：Payload 含 sub/tenant_id/role/allowed_classifications/iat/exp。"""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "tenant_id": user.tenant_id,
        "role": user.role,
        "allowed_classifications": list(user.allowed_classifications),
        "iat": now,
        "exp": now + timedelta(hours=_expire_hours()),
    }
    return jwt.encode(payload, _jwt_secret(), algorithm=JWT_ALGORITHM)


def _unauthorized(detail: str) -> HTTPException:
    """统一 401：必须携带 WWW-Authenticate: Bearer。"""
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(request: Request) -> CurrentUser:
    """FastAPI 鉴权依赖：Authorization: Bearer <token> 提取 + 验签 + Claim 校验。

    不使用 HTTPBearer(auto_error=True)（其对非 Bearer 前缀抛 403），
    这里手工解析 Header，保证一切失败形态都是 401，且绝不 500/422。
    """
    authorization = request.headers.get("Authorization")
    scheme, token = get_authorization_scheme_param(authorization)
    if not authorization or scheme.lower() != "bearer" or not token:
        raise _unauthorized("缺少有效的 Bearer Token")

    try:
        payload = jwt.decode(
            token,
            _jwt_secret(),
            algorithms=[JWT_ALGORITHM],
            options={"require": ["sub", "tenant_id", "role", "allowed_classifications", "exp", "iat"]},
        )
    except jwt.ExpiredSignatureError:
        raise _unauthorized("Token 已过期") from None
    except jwt.InvalidTokenError:
        # 覆盖签名不符 / 结构损坏 / 缺必要 Claim / alg 不匹配等一切非法 Token
        raise _unauthorized("Token 无效") from None
    except RuntimeError:
        # JWT_SECRET_KEY 未配置：视为服务端无法完成验签，同样按 401 拒绝
        logger.error("[AUTH] JWT_SECRET_KEY 未配置，拒绝所有鉴权请求")
        raise _unauthorized("服务端鉴权配置缺失") from None

    try:
        user = CurrentUser(
            username=payload["sub"],
            tenant_id=payload["tenant_id"],
            role=payload["role"],
            allowed_classifications=payload["allowed_classifications"],
        )
    except (ValidationError, KeyError, TypeError):
        raise _unauthorized("Token 缺少必要 Claim 或 Claim 非法") from None
    return user


def log_auth_context(user: CurrentUser, *, path: str) -> None:
    """业务路由统一鉴权日志：tenant_id / role 清晰可见（Day 12 审计基础）。"""
    logger.info(
        "[AUTH] username=%s tenant_id=%s role=%s path=%s",
        user.username,
        user.tenant_id,
        user.role,
        path,
    )


router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login")
def login(req: LoginRequest) -> dict:
    """双角色登录：账号或密码错误统一 401（不区分具体原因，防枚举）。"""
    record = _DEMO_USERS.get(req.username)
    if record is None or record["password"] != req.password:
        raise _unauthorized("账号或密码错误")
    user: CurrentUser = record["user"]
    token = create_access_token(user)
    logger.info(
        "[AUTH] login ok username=%s tenant_id=%s role=%s",
        user.username, user.tenant_id, user.role,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user.model_dump(),
    }


@router.get("/me")
def me(current_user: CurrentUser = Depends(get_current_user)) -> dict:
    """当前用户上下文（Day 12 前端按 role/密级渲染的输入）。"""
    logger.info(
        "[AUTH] username=%s tenant_id=%s role=%s",
        current_user.username, current_user.tenant_id, current_user.role,
    )
    return current_user.model_dump()
