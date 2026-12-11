"""Day 12：合规文档按租户/密级入库服务（父表 + 子表同值写入隔离字段）。

- 文本（.md/.txt）按空行分段聚合为父块，子块复用 parser 的切分规则；
- PDF 复用既有 parse_compliance_pdf 解析链路；
- 子块向量走 app.services.embedding.EmbeddingClient（BAAI/bge-m3，
  请求体不传 dimensions，本地校验 1024 维）；
- 幂等：同 (doc_name, tenant_id, classification) 先清理旧父子记录再写入，
  绝不误删其他租户/密级下的同名文档；
- 权限校验（classification/tenant_id 是否越权）由路由层 resolve_access_scope
  完成，本服务只负责按传入的合法值写入。
"""

from __future__ import annotations

import json
import logging
import re

from sqlalchemy import text

from app.db.session import SessionLocal
from app.services.embedding import get_embedding_client
from app.services.parser import (
    ChildChunk,
    ParentBlock,
    ParsedDocument,
    _split_children,
)

logger = logging.getLogger(__name__)

# 单个父块的目标聚合上限（字符）：避免整份长文档挤成一个父块
_PARENT_TARGET_CHARS = 1000

# --- SQL：字段名与 backend/db/init.sql 的 DDL 严格一致 ---------------------
DELETE_DOC_SQL = text(
    """
    DELETE FROM compliance_parents
    WHERE doc_name = :doc_name
      AND tenant_id = :tenant_id
      AND classification = :classification
    """
)

INSERT_PARENT_SQL = text(
    """
    INSERT INTO compliance_parents
        (doc_name, section_title, content_md, is_table, page_num, bbox,
         tenant_id, classification)
    VALUES
        (:doc_name, :section_title, :content_md, :is_table, :page_num,
         CAST(:bbox AS jsonb), :tenant_id, :classification)
    RETURNING id
    """
)

INSERT_CHILD_SQL = text(
    """
    INSERT INTO compliance_children
        (parent_id, chunk_text, page_num, bbox, embedding,
         tenant_id, classification)
    VALUES
        (:parent_id, :chunk_text, :page_num, CAST(:bbox AS jsonb),
         CAST(:embedding AS vector), :tenant_id, :classification)
    """
)


def _vector_literal(vector: list[float]) -> str:
    """1024 维向量 -> pgvector 文本字面量 '[v0,v1,...]'（保留完整精度）。"""
    return "[" + ",".join(repr(float(v)) for v in vector) + "]"


def parse_text_document(doc_name: str, content: str) -> ParsedDocument:
    """Markdown/纯文本 -> 父子块结构（页码恒为 1，bbox 取整页归一化值）。"""
    stripped = content.strip()
    if not stripped:
        raise ValueError("文档内容为空，无法入库")
    blocks = [b.strip() for b in re.split(r"\n\s*\n", stripped) if b.strip()]
    parents: list[ParentBlock] = []
    buf: list[str] = []
    buf_len = 0

    def flush() -> None:
        if not buf:
            return
        md = "\n\n".join(buf)
        title = next(
            (
                line.lstrip("#").strip()
                for line in buf[0].splitlines()
                if line.startswith("#")
            ),
            None,
        )
        parents.append(
            ParentBlock(
                content_md=md,
                page_num=1,
                bbox=[0.0, 0.0, 1.0, 1.0],
                is_table=False,
                section_title=title,
            )
        )

    for block in blocks:
        if buf and buf_len + len(block) > _PARENT_TARGET_CHARS:
            flush()
            buf = []
            buf_len = 0
        buf.append(block)
        buf_len += len(block)
    flush()

    children: list[ChildChunk] = []
    for index, parent in enumerate(parents):
        for chunk_text in _split_children(parent):
            children.append(
                ChildChunk(chunk_text, parent.page_num, list(parent.bbox), index)
            )
    if not parents or not children:
        raise ValueError(f"{doc_name}: 解析出父/子块为空，拒绝入库")
    return ParsedDocument(doc_name, 1, [], parents, children)


def ingest_parsed_document(
    parsed: ParsedDocument,
    vectors: list[list[float]],
    *,
    tenant_id: str = "shared",
    classification: str = "public",
) -> tuple[int, int]:
    """单文档事务入库：父表与子表同值写入 tenant_id / classification。

    Returns:
        (父块数, 子块数)
    """
    if len(vectors) != len(parsed.children):
        raise RuntimeError(
            f"{parsed.doc_name}: 向量数 {len(vectors)} 与子块数 "
            f"{len(parsed.children)} 不一致，拒绝入库"
        )
    with SessionLocal() as session, session.begin():
        session.execute(
            DELETE_DOC_SQL,
            {
                "doc_name": parsed.doc_name,
                "tenant_id": tenant_id,
                "classification": classification,
            },
        )
        parent_ids: list[int] = []
        for parent in parsed.parents:
            parent_id = session.execute(
                INSERT_PARENT_SQL,
                {
                    "doc_name": parsed.doc_name,
                    "section_title": parent.section_title,
                    "content_md": parent.content_md,
                    "is_table": parent.is_table,
                    "page_num": parent.page_num,
                    "bbox": json.dumps(parent.bbox),
                    "tenant_id": tenant_id,
                    "classification": classification,
                },
            ).scalar_one()
            parent_ids.append(parent_id)
        for child, vector in zip(parsed.children, vectors):
            session.execute(
                INSERT_CHILD_SQL,
                {
                    "parent_id": parent_ids[child.parent_index],
                    "chunk_text": child.chunk_text,
                    "page_num": child.page_num,
                    "bbox": json.dumps(child.bbox),
                    "embedding": _vector_literal(vector),
                    "tenant_id": tenant_id,
                    "classification": classification,
                },
            )
    logger.info(
        "[INGEST] doc=%s tenant_id=%s classification=%s parents=%d children=%d",
        parsed.doc_name, tenant_id, classification,
        len(parent_ids), len(vectors),
    )
    return len(parent_ids), len(vectors)


def embed_and_ingest(
    parsed: ParsedDocument,
    *,
    tenant_id: str = "shared",
    classification: str = "public",
) -> tuple[int, int]:
    """向量化（事务之外）+ 单事务入库，返回 (父块数, 子块数)。"""
    client = get_embedding_client()
    vectors = client.embed_texts([c.chunk_text for c in parsed.children])
    return ingest_parsed_document(
        parsed, vectors, tenant_id=tenant_id, classification=classification
    )
