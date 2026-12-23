"""只读合规 PDF 获取路由：GET /api/documents/{doc_name}。

文件来源与 scripts/ingest_compliance.py 保持一致：
  - 主目录 data/compliance/（默认入库扫描目录）；
  - 兜底 data/ 根目录（--pdf 单独入库的文档，如 license_matrix_cross_page.pdf）。

安全：doc_name 仅允许单一文件名，禁止路径分隔符 / .. / 绝对路径注入；
解析后的真实路径必须严格位于 data/ 目录内，否则一律 404。
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.access import resolve_access_scope
from app.auth import CurrentUser, get_current_user, log_auth_context
from app.db.session import get_db

router = APIRouter(prefix="/api/documents", tags=["documents"])

_REPO_ROOT = Path(__file__).resolve().parents[3]
_DATA_DIR = Path(os.getenv("COMPLIANCE_DATA_DIR", _REPO_ROOT / "data")).resolve()
_COMPLIANCE_DIR = (_DATA_DIR / "compliance").resolve()


def _resolve_document(doc_name: str) -> Path:
    """把 doc_name 解析为 data/ 目录内的真实 PDF 路径，越界或不存在抛 404。"""
    # 第一道防线：拒绝任何路径注入形态（分隔符、父目录、盘符/绝对路径、空字节）
    if (
        not doc_name
        or doc_name in {".", ".."}
        or ".." in doc_name
        or "/" in doc_name
        or "\\" in doc_name
        or "\x00" in doc_name
        or Path(doc_name).is_absolute()
    ):
        raise HTTPException(status_code=404, detail=f"文档不存在：{doc_name}")

    # 第二道防线：resolve 后严格校验落在 data/ 目录内（防符号链接逃逸）
    for base in (_COMPLIANCE_DIR, _DATA_DIR):
        candidate = (base / doc_name).resolve()
        if not candidate.is_relative_to(_DATA_DIR):
            continue
        if candidate.is_file() and candidate.suffix.lower() == ".pdf":
            return candidate
    raise HTTPException(status_code=404, detail=f"文档不存在：{doc_name}")


# Day 14：文档密级可见性核查——同名文档在 compliance_parents 中登记的
# 全部 (tenant_id, classification) 均超出当前用户可见范围时一律 404
# （不泄露 internal_0day 文档存在性）；未入库的公共演示 PDF 保持 Day 5 行为。
_DOC_SCOPE_SQL = text(
    """
    SELECT 1
    FROM compliance_parents
    WHERE doc_name = :doc_name
      AND classification = ANY(:allowed_classifications)
      AND (CAST(:allowed_tenants AS varchar[]) IS NULL
           OR tenant_id = ANY(:allowed_tenants))
    LIMIT 1
    """
)

_DOC_REGISTERED_SQL = text(
    "SELECT 1 FROM compliance_parents WHERE doc_name = :doc_name LIMIT 1"
)


@router.get("/{doc_name}")
@router.head("/{doc_name}")
def get_document(
    doc_name: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: CurrentUser = Depends(get_current_user),
) -> FileResponse:
    """按文件名返回合规 PDF（只读；Day 14：按 JWT 范围核查文档密级）。"""
    log_auth_context(current_user, path=request.url.path)
    path = _resolve_document(doc_name)
    scope = resolve_access_scope(current_user)
    registered = db.execute(_DOC_REGISTERED_SQL, {"doc_name": doc_name}).first()
    if registered is not None:
        visible = db.execute(
            _DOC_SCOPE_SQL, {"doc_name": doc_name, **scope.sql_params()}
        ).first()
        if visible is None:
            raise HTTPException(status_code=404, detail=f"文档不存在：{doc_name}")
    return FileResponse(path, media_type="application/pdf", filename=path.name)
