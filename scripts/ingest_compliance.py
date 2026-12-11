#!/usr/bin/env python3
"""合规 PDF 解析 + 父子块向量入库脚本（幂等，单文档事务）。

扫描 data/compliance/ 下所有 .pdf，解析为父块/子块，子块经 1024 维
Embedding 后写入 compliance_parents / compliance_children。

运行方式（仓库根目录）：
    uv --project backend run python scripts/ingest_compliance.py
或直接使用 backend 虚拟环境：
    backend/.venv/Scripts/python.exe scripts/ingest_compliance.py   (Windows)
    backend/.venv/bin/python scripts/ingest_compliance.py          (Linux/macOS)

可选参数：
    --pdf PATH             仅入库指定 PDF（默认扫描 data/compliance/*.pdf）
    --no-header-inherit    关闭跨页续表表头自动继承（Before 复现丢表头故障用）
    --tenant-id ID         Day 12：入库租户（默认 shared）
    --classification CLS   Day 12：入库密级 public/internal_dev/internal_0day（默认 public）

环境变量：
    EMBEDDING_API_KEY / EMBEDDING_BASE_URL / EMBEDDING_MODEL  向量化接口配置
    DATABASE_URL  可选，覆盖默认数据库连接串（见 app/core/config.py）

Sanity Check：PDF 数量为 0、任一文档父/子块为 0、总父/子块为 0 时
抛出异常并以非零状态码退出；成功时逐文件打印页数 / OCR 页 / 父子块数。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# --- 路径引导：保证从仓库根目录以 uv --project backend 方式运行时可导入 app 包 ---
REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# 显式 UTF-8：标准输出/错误统一 UTF-8，避免 Windows 控制台 GBK 编码报错
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass


def _load_env_files() -> None:
    """加载仓库根目录与 backend 下的 .env（若存在），不覆盖已导出的环境变量。"""
    try:
        from dotenv import load_dotenv
    except ImportError:
        return
    for env_path in (REPO_ROOT / ".env", BACKEND_DIR / ".env"):
        if env_path.is_file():
            load_dotenv(env_path, encoding="utf-8", override=False)


_load_env_files()

from sqlalchemy import text  # noqa: E402

from app.access import VALID_CLASSIFICATIONS  # noqa: E402
from app.db.session import SessionLocal  # noqa: E402
from app.services.embedding import EmbeddingClient  # noqa: E402
from app.services.parser import ParsedDocument, parse_compliance_pdf  # noqa: E402

DATA_DIR = REPO_ROOT / "data" / "compliance"

# --- SQL：字段名与 backend/db/init.sql 的 DDL 严格一致 ---------------------
# 幂等清理：compliance_children.parent_id 带 ON DELETE CASCADE，删父块即联动清理子块
# Day 12：按 (doc_name, tenant_id, classification) 清理，绝不误删其他租户/密级同名文档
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


def ingest_document(
    parsed: ParsedDocument,
    vectors: list[list[float]],
    *,
    tenant_id: str = "shared",
    classification: str = "public",
) -> tuple[int, int]:
    """单文档事务入库：先清理旧父子记录，再写入新记录；失败自动回滚。

    Day 12：父表与子表同值写入 tenant_id / classification。

    Returns:
        (父块数, 子块数)
    """
    if len(vectors) != len(parsed.children):
        raise RuntimeError(
            f"{parsed.doc_name}: 向量数 {len(vectors)} 与子块数 "
            f"{len(parsed.children)} 不一致，拒绝入库"
        )
    # session.begin() 上下文：正常退出提交，异常自动回滚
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
    return len(parent_ids), len(vectors)


def main() -> None:
    ap = argparse.ArgumentParser(description="合规 PDF 解析 + 父子块向量入库（幂等）")
    ap.add_argument(
        "--pdf",
        type=Path,
        default=None,
        help="仅入库指定 PDF 文件（默认扫描 data/compliance/ 下所有 .pdf）",
    )
    ap.add_argument(
        "--no-header-inherit",
        action="store_true",
        help="关闭跨页续表表头自动继承（Before 复现版）；缺省开启继承（After 修复版）",
    )
    ap.add_argument(
        "--tenant-id",
        default="shared",
        help="Day 12：入库租户（默认 shared）",
    )
    ap.add_argument(
        "--classification",
        default="public",
        choices=list(VALID_CLASSIFICATIONS),
        help="Day 12：入库密级（默认 public）",
    )
    args = ap.parse_args()

    # 入口 Sanity Check：目录内必须存在 PDF
    if args.pdf is not None:
        single = args.pdf if args.pdf.is_absolute() else REPO_ROOT / args.pdf
        if not single.is_file():
            raise SystemExit(f"[FATAL] 指定的 PDF 不存在：{single}")
        pdf_files = [single]
    else:
        pdf_files = sorted(DATA_DIR.glob("*.pdf"))
    if not pdf_files:
        raise SystemExit(f"[FATAL] {DATA_DIR} 下未找到任何 .pdf 文件，终止入库")

    # 提前构造客户端：缺少 EMBEDDING_API_KEY 时快速失败，不做无谓解析
    client = EmbeddingClient()

    total_parents = 0
    total_children = 0
    print(
        f"发现 {len(pdf_files)} 份合规 PDF，模型={client.model}，维度={client.dimensions}，"
        f"tenant_id={args.tenant_id}，classification={args.classification}"
    )

    for pdf_path in pdf_files:
        parsed = parse_compliance_pdf(
            str(pdf_path),
            inherit_cross_page_header=not args.no_header_inherit,
        )
        # 单文档 Sanity Check：父/子块任一为 0 视为解析失败
        if not parsed.parents or not parsed.children:
            raise RuntimeError(
                f"{pdf_path.name}: 解析出父块 {len(parsed.parents)} / "
                f"子块 {len(parsed.children)}，存在空结果，终止入库"
            )
        # 向量化放在数据库事务之外，避免长事务占用连接
        vectors = client.embed_texts([c.chunk_text for c in parsed.children])
        n_parents, n_children = ingest_document(
            parsed, vectors,
            tenant_id=args.tenant_id, classification=args.classification,
        )
        total_parents += n_parents
        total_children += n_children
        ocr_desc = (
            ",".join(str(p) for p in parsed.ocr_pages) if parsed.ocr_pages else "无"
        )
        print(
            f"[OK] {parsed.doc_name} | 总页数={parsed.total_pages} | "
            f"OCR兜底页={ocr_desc} | 父块={n_parents} | 子块={n_children}"
        )

    # 出口 Sanity Check：总量为 0 视为整体失败
    if total_parents == 0 or total_children == 0:
        raise RuntimeError(
            f"[FATAL] 入库总量异常：父块={total_parents}，子块={total_children}"
        )
    print(
        f"入库完成：{len(pdf_files)} 份文档，父块合计={total_parents}，"
        f"子块合计={total_children}"
    )


if __name__ == "__main__":
    main()
