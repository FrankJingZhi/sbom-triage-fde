"""Day 12：统一权限边界映射（租户/密级硬过滤的唯一可信源）。

红线：
  - 权限范围只由 JWT 中的 role / tenant_id 推导（resolve_access_scope 纯函数），
    绝不信任客户端请求体/Query 传入的 tenant_id / classification，
    也不信任 Token 中 Day 11 遗留的 allowed_classifications Claim（仅展示用途）；
  - sec_auditor：全密级 + 跨租户全局审计视角（SQL 不限制 tenant_id）；
  - dev_team_a（及其他普通研发角色）：仅 public / internal_dev，
    租户仅 ("shared", current_user.tenant_id)，严格禁止 internal_0day；
  - 检索/研判/漏洞查询路由挂载 reject_forged_scope_params 依赖：
    客户端恶意传入 tenant_id / classification 一律 403（上传入库接口除外，
    其传入值仍需通过 resolve_access_scope 校验，越权同样 403）。
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from fastapi import HTTPException, Request, status

from app.auth import CurrentUser

logger = logging.getLogger(__name__)

# 合法密级枚举（与 backend/db/init.sql 的 CHECK 约束严格一致）
CLASSIFICATION_PUBLIC = "public"
CLASSIFICATION_INTERNAL_DEV = "internal_dev"
CLASSIFICATION_INTERNAL_0DAY = "internal_0day"
VALID_CLASSIFICATIONS: tuple[str, ...] = (
    CLASSIFICATION_PUBLIC,
    CLASSIFICATION_INTERNAL_DEV,
    CLASSIFICATION_INTERNAL_0DAY,
)

# 普通研发角色可见密级：严格禁止 internal_0day
DEV_CLASSIFICATIONS: tuple[str, ...] = (
    CLASSIFICATION_PUBLIC,
    CLASSIFICATION_INTERNAL_DEV,
)

SHARED_TENANT = "shared"
SEC_AUDITOR_ROLE = "sec_auditor"

# 客户端绝不允许在检索/查询请求中携带的越权参数名
_FORBIDDEN_SCOPE_KEYS = frozenset({"tenant_id", "classification"})


@dataclass(frozen=True)
class AccessScope:
    """一次请求的权限范围（SQL 硬过滤的唯一输入）。

    allowed_tenants 为 None 表示全局审计视角（不限制 tenant_id）；
    否则 SQL 必须拼接 tenant_id = ANY(:allowed_tenants)。
    """

    allowed_classifications: tuple[str, ...]
    allowed_tenants: tuple[str, ...] | None
    is_global_auditor: bool

    def sql_params(self) -> dict:
        """展开为 SQL 绑定参数（list 由 psycopg 适配为 PG 数组）。"""
        return {
            "allowed_classifications": list(self.allowed_classifications),
            "allowed_tenants": (
                None if self.allowed_tenants is None else list(self.allowed_tenants)
            ),
        }


# 全局审计视角：全密级、跨租户（仅供 sec_auditor 与离线运维脚本默认使用；
# HTTP 业务路由必须显式传入 resolve_access_scope(current_user) 的结果）
GLOBAL_AUDIT_SCOPE = AccessScope(
    allowed_classifications=VALID_CLASSIFICATIONS,
    allowed_tenants=None,
    is_global_auditor=True,
)


def resolve_access_scope(current_user: CurrentUser) -> AccessScope:
    """纯函数：由已认证用户推导权限范围（唯一可信源，严禁信任前端传入）。"""
    if current_user.role == SEC_AUDITOR_ROLE:
        return GLOBAL_AUDIT_SCOPE
    # 普通研发角色（dev_team_a 及其他）：shared + 本租户，严禁 internal_0day
    if current_user.tenant_id == SHARED_TENANT:
        tenants: tuple[str, ...] = (SHARED_TENANT,)
    else:
        tenants = (SHARED_TENANT, current_user.tenant_id)
    return AccessScope(
        allowed_classifications=DEV_CLASSIFICATIONS,
        allowed_tenants=tenants,
        is_global_auditor=False,
    )


async def reject_forged_scope_params(request: Request) -> None:
    """FastAPI 依赖：检索/研判/漏洞查询接口拒绝客户端伪造租户/密级参数。

    Query 或 JSON 请求体中出现 tenant_id / classification 一律 403，
    绝不用于放宽权限（防越权硬规则）。上传入库接口不挂本依赖，
    其 classification / tenant_id 由 resolve_access_scope 校验。
    """
    forged = _FORBIDDEN_SCOPE_KEYS & set(request.query_params.keys())
    if not forged and request.method in ("POST", "PUT", "PATCH"):
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type.lower():
            try:
                body = await request.json()
            except Exception:
                body = None
            if isinstance(body, dict):
                forged = _FORBIDDEN_SCOPE_KEYS & set(body.keys())
    if forged:
        logger.warning(
            "[ACCESS] 拒绝客户端伪造权限参数 path=%s keys=%s",
            request.url.path,
            sorted(forged),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "tenant_id / classification 由服务端按角色统一裁决，"
                "不接受客户端传入（防越权硬规则）"
            ),
        )
