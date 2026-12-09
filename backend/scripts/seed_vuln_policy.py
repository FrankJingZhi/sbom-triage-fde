#!/usr/bin/env python3
"""Day 8：漏洞处置规范种子脚本（幂等，单文档事务）。

向 compliance_parents / compliance_children 写入 doc_name='vuln_triage_policy_v1.md'
的漏洞处置规范父块与子块（真实 1024 维 Embedding，复用 get_embedding_client）。
已存在则跳过（不重建、不改动既有 parent_id），保证可重入。

内容覆盖：
  a. HIGH/CRITICAL 高危开源组件漏洞（npm/Maven/PyPI 依赖）原则上升级至官方
     已验证 fixed_version，且高危升级必须进入人工安全审批（HITL）；
  b. dev_only 且生产构建产物不可达的组件可申请 VEX 豁免（exempt_vex），
     所有 VEX 豁免同样须安全审计员人工审批后方可生效。

运行方式（仓库根目录）：
    uv --project backend run python backend/scripts/seed_vuln_policy.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

from dotenv import load_dotenv  # noqa: E402

for _env_path in (REPO_ROOT / ".env", BACKEND_DIR / ".env"):
    if _env_path.is_file():
        load_dotenv(_env_path, encoding="utf-8", override=False)

from sqlalchemy import text  # noqa: E402

from app.db.session import SessionLocal  # noqa: E402
from app.services.embedding import (  # noqa: E402
    EMBEDDING_DIMENSIONS,
    get_embedding_client,
)

DOC_NAME = "vuln_triage_policy_v1.md"

_CLAUSE_HIGH_RISK = (
    "3.1 高危漏洞升级与人工审批（HITL）：HIGH / CRITICAL 级别高危开源组件漏洞"
    "（含 npm / Maven / PyPI 等生态依赖），原则上应升级至官方已验证的 fixed_version；"
    "无官方修复版本时给出缓解措施并人工复核。所有高危（HIGH / CRITICAL）升级动作"
    "必须进入人工安全审批（HITL），经安全审计员批准后方可生成正式处置工单，严禁自动放行。"
)
_CLAUSE_VEX = (
    "3.2 非运行态依赖 VEX 豁免与人工审批：若漏洞组件属于非运行态依赖（dev_only）"
    "且在生产构建产物中不可达，可申请 VEX 豁免（exempt_vex）。所有 VEX 豁免同样必须"
    "提交安全审计员人工审批后方可生效，未经审批的豁免一律不生效。"
)

PARENT_MD = (
    "# 开源组件漏洞处置规范（vuln_triage_policy_v1）\n\n"
    + _CLAUSE_HIGH_RISK
    + "\n\n"
    + _CLAUSE_VEX
)
CHUNKS = [_CLAUSE_HIGH_RISK, _CLAUSE_VEX]

SELECT_PARENT_SQL = text(
    "SELECT id FROM compliance_parents WHERE doc_name = :doc_name LIMIT 1"
)
INSERT_PARENT_SQL = text(
    """
    INSERT INTO compliance_parents
        (doc_name, section_title, content_md, is_table, page_num, bbox)
    VALUES
        (:doc_name, :section_title, :content_md, :is_table, :page_num, CAST(:bbox AS jsonb))
    RETURNING id
    """
)
INSERT_CHILD_SQL = text(
    """
    INSERT INTO compliance_children
        (parent_id, chunk_text, page_num, bbox, embedding)
    VALUES
        (:parent_id, :chunk_text, :page_num, CAST(:bbox AS jsonb), CAST(:embedding AS vector))
    """
)
SELECT_DIMS_SQL = text(
    "SELECT id, vector_dims(embedding) FROM compliance_children WHERE parent_id = :parent_id ORDER BY id"
)


def _vector_literal(vector: list[float]) -> str:
    return "[" + ",".join(repr(float(v)) for v in vector) + "]"


def main() -> None:
    bbox = json.dumps([0.0, 0.0, 1.0, 1.0])
    with SessionLocal() as session:
        existing = session.execute(SELECT_PARENT_SQL, {"doc_name": DOC_NAME}).first()
    if existing is not None:
        parent_id = int(existing[0])
        with SessionLocal() as session:
            dims = session.execute(SELECT_DIMS_SQL, {"parent_id": parent_id}).fetchall()
        print(f"[skip] 已存在 doc_name={DOC_NAME}，parent_id={parent_id}（幂等，不重建）")
        print(f"[dims] 子块向量维度：{[int(r[1]) for r in dims]}（期望 {EMBEDDING_DIMENSIONS}）")
        return

    client = get_embedding_client()
    vectors = client.embed_texts(CHUNKS)
    if len(vectors) != len(CHUNKS):
        raise RuntimeError("向量数与子块数不一致，拒绝入库")
    for i, vec in enumerate(vectors):
        if len(vec) != EMBEDDING_DIMENSIONS:
            raise RuntimeError(f"第 {i} 条向量维度 {len(vec)} != {EMBEDDING_DIMENSIONS}")

    with SessionLocal() as session, session.begin():
        again = session.execute(SELECT_PARENT_SQL, {"doc_name": DOC_NAME}).first()
        if again is not None:
            parent_id = int(again[0])
        else:
            parent_id = int(
                session.execute(
                    INSERT_PARENT_SQL,
                    {
                        "doc_name": DOC_NAME,
                        "section_title": "开源组件漏洞处置规范",
                        "content_md": PARENT_MD,
                        "is_table": False,
                        "page_num": 1,
                        "bbox": bbox,
                    },
                ).scalar_one()
            )
            for chunk, vec in zip(CHUNKS, vectors):
                session.execute(
                    INSERT_CHILD_SQL,
                    {
                        "parent_id": parent_id,
                        "chunk_text": chunk,
                        "page_num": 1,
                        "bbox": bbox,
                        "embedding": _vector_literal(vec),
                    },
                )

    with SessionLocal() as session:
        dims = session.execute(SELECT_DIMS_SQL, {"parent_id": parent_id}).fetchall()
    print(f"[ok] 写入 doc_name={DOC_NAME}，parent_id={parent_id}，子块数={len(CHUNKS)}")
    print(f"[dims] 本地向量维度={EMBEDDING_DIMENSIONS}；DB vector_dims={[int(r[1]) for r in dims]}")


if __name__ == "__main__":
    main()
