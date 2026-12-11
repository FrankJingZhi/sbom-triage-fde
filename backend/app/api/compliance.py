"""Day 12：受鉴权保护的合规文档入库路由 POST /api/compliance/ingest。

- multipart 上传：file（.md/.txt/.pdf）+ classification（默认 public）
  + tenant_id（默认 shared）；
- classification / tenant_id 虽由客户端传入，但必须通过
  resolve_access_scope(current_user) 的服务端裁决：
    * classification 不在角色允许密级内 -> 403（dev_team_a 上传
      internal_0day 一律拒绝）；
    * 非全局审计员写入 allowed_tenants 之外的租户 -> 403；
- 入库时父表 compliance_parents 与子表 compliance_children 同值写入
  tenant_id / classification 及 1024 维向量。
"""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile

from app.access import VALID_CLASSIFICATIONS, resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.services.compliance_ingest import embed_and_ingest, parse_text_document
from app.services.parser import parse_compliance_pdf

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/compliance", tags=["compliance"])

_ALLOWED_SUFFIXES = {".md", ".txt", ".pdf"}
_TEXT_SUFFIXES = {".md", ".txt"}
# 上传大小上限：10 MB（演示知识库文档远小于该值）
_MAX_UPLOAD_BYTES = 10 * 1024 * 1024


@router.post("/ingest")
async def ingest_compliance(
    request: Request,
    file: UploadFile = File(..., description="合规文档（.md/.txt/.pdf）"),
    classification: str = Form(default="public"),
    tenant_id: str = Form(default="shared"),
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """按密级/租户入库合规文档（internal_0day 仅 sec_auditor 可上传）。"""
    log_auth_context(current_user, path=request.url.path)
    scope = resolve_access_scope(current_user)

    # 服务端裁决：密级/租户越权一律 403，绝不信任前端传入值放宽权限
    if classification not in VALID_CLASSIFICATIONS:
        raise HTTPException(
            status_code=422,
            detail=f"classification 仅支持 {'/'.join(VALID_CLASSIFICATIONS)}",
        )
    if classification not in scope.allowed_classifications:
        raise HTTPException(
            status_code=403,
            detail=f"角色 {current_user.role} 无权上传密级 {classification} 的文档",
        )
    if scope.allowed_tenants is not None and tenant_id not in scope.allowed_tenants:
        raise HTTPException(
            status_code=403,
            detail=f"角色 {current_user.role} 无权向租户 {tenant_id} 写入文档",
        )

    doc_name = Path(file.filename or "").name
    suffix = Path(doc_name).suffix.lower()
    if not doc_name or suffix not in _ALLOWED_SUFFIXES:
        raise HTTPException(
            status_code=422,
            detail=f"仅支持 {'/'.join(sorted(_ALLOWED_SUFFIXES))} 文件",
        )
    payload = await file.read()
    if not payload:
        raise HTTPException(status_code=422, detail="上传文件为空")
    if len(payload) > _MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="文件超过 10 MB 上限")

    if suffix in _TEXT_SUFFIXES:
        try:
            content = payload.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(
                status_code=422, detail="文本文件必须为 UTF-8 编码"
            ) from None
        try:
            parsed = parse_text_document(doc_name, content)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        # PDF：写入临时文件后复用既有解析链路（含 OCR 兜底）
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir) / doc_name
            tmp_path.write_bytes(payload)
            parsed = parse_compliance_pdf(str(tmp_path))
        if not parsed.parents or not parsed.children:
            raise HTTPException(status_code=422, detail=f"{doc_name}: PDF 解析结果为空")

    try:
        n_parents, n_children = embed_and_ingest(
            parsed, tenant_id=tenant_id, classification=classification
        )
    except Exception as exc:
        logger.exception("合规文档入库失败 doc=%s", doc_name)
        raise HTTPException(
            status_code=502, detail=f"文档向量化/入库失败：{type(exc).__name__}"
        ) from exc

    return {
        "doc_name": doc_name,
        "tenant_id": tenant_id,
        "classification": classification,
        "parents": n_parents,
        "children": n_children,
    }
