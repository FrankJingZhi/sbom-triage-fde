"""混合合规 PDF 解析器：pdfplumber 文本/表格提取 + 扫描件 OCR 兜底。

职责：
  1. 逐页提取完整表格（转标准 Markdown，跨页续表自动补全表头语义）与普通段落；
  2. 所有内容块 bbox 统一为左上角原点归一化坐标 [x0, y0, x1, y1]
     （除以页面宽高，保留 4 位小数，范围 [0, 1]），供前端 PDF 高亮去重；
  3. 单页有效字符数 < 30 时判定为扫描件，用 PyMuPDF 以 200 DPI 渲染该页，
     调用 rapidocr_onnxruntime 识别文字与四点坐标并归一化；
  4. 产出父块（完整表格 / 完整语义段落，绝不从表格中间切断）与
     子块（250~400 字符、overlap 50；短表格整体保留，长表格按行组切分并附带表头）。

字段语义与 backend/db/init.sql 的 compliance_parents / compliance_children 对齐：
  父块 -> doc_name / section_title / content_md / is_table / page_num / bbox
  子块 -> parent_id / chunk_text / page_num / bbox / embedding(1024)
"""

from __future__ import annotations

import re
import statistics
from dataclasses import dataclass, field
from pathlib import Path

import pdfplumber

# --- 可调常量 -----------------------------------------------------------
MIN_PAGE_CHARS = 30           # 扫描件判定：单页有效（非空白）字符数阈值
OCR_DPI = 200                 # OCR 兜底渲染 DPI
CHILD_MIN_CHARS = 250         # 子块字符数下限
CHILD_MAX_CHARS = 400         # 子块字符数上限（不超过则整体保留）
CHILD_TARGET_CHARS = 350      # 文本子块目标窗口（落在 250~400 区间中部）
CHILD_OVERLAP_CHARS = 50      # 相邻文本子块重叠字符数
_HEADER_INHERIT_PREV_BOTTOM_RATIO = 0.72  # 上一页表格底边贴底判定（归一化）
_HEADER_INHERIT_CURR_TOP_RATIO = 0.28     # 当前页表格顶边贴顶判定（归一化）
_HEADER_DUP_OVERLAP_RATIO = 0.8           # 表头重合率 >=80% 判定为 PDF 自带重复表头

# 编号式标题（如 "1. Purpose" / "2.1 Clock semantics"）
_HEADING_RE = re.compile(r"^\d{1,2}(?:\.\d{1,2})*[\.、]?\s+\S")
# CJK 字符（含全角标点），用于中文行无缝拼接
_CJK_RE = re.compile(r"[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]")
# 句子/行边界：句号、问号、叹号、分号（后随空白或结尾）以及换行
_SENTENCE_END_RE = re.compile(r"[。！？!?；;](?=\s|$)|\.(?=\s|$)|\n")
# 纯页码行（页脚噪声）
_PAGE_NUM_RE = re.compile(r"Page\s+\d+\s*(?:of\s+\d+)?", re.IGNORECASE)


@dataclass
class ParentBlock:
    """父块：对应 compliance_parents 的一行（doc_name 由入库脚本补充）。"""

    content_md: str                  # 完整 Markdown 内容 -> content_md
    page_num: int                    # 页码（1 起）-> page_num
    bbox: list[float]                # 归一化 [x0, y0, x1, y1] -> bbox(JSONB)
    is_table: bool = False           # 是否表格块 -> is_table
    section_title: str | None = None  # 所属章节标题 -> section_title


@dataclass
class ChildChunk:
    """子块：对应 compliance_children 的一行（embedding 由入库脚本补充）。"""

    chunk_text: str      # 子块文本 -> chunk_text
    page_num: int        # 页码 -> page_num
    bbox: list[float]    # 沿用父块归一化 bbox -> bbox(JSONB)
    parent_index: int    # 父块在 ParsedDocument.parents 中的下标，入库时换成真实 parent_id


@dataclass
class ParsedDocument:
    """一份 PDF 的完整解析结果。"""

    doc_name: str
    total_pages: int
    ocr_pages: list[int] = field(default_factory=list)  # 触发 OCR 兜底的页码
    parents: list[ParentBlock] = field(default_factory=list)
    children: list[ChildChunk] = field(default_factory=list)


@dataclass
class _TableState:
    """上一页末尾表格的状态（prev_table_state），用于跨页表头自动继承。"""

    page_num: int        # 表格所在页码（1 起）
    headers: list[str]   # 清洗后的语义表头单元格（续表时透传真实表头）
    col_count: int       # 列数
    bottom_ratio: float  # 表格底边 / 页高，归一化 [0, 1]
    interrupted: bool = False  # 表格之后出现新的大标题，视为续表被打断


# --- 坐标与文本工具 ------------------------------------------------------

def normalize_bbox(
    x0: float, y0: float, x1: float, y1: float, width: float, height: float
) -> list[float]:
    """左上角原点包围盒 -> 归一化坐标，截断到 [0, 1] 并保留 4 位小数。"""
    if width <= 0 or height <= 0:
        raise ValueError(f"非法页面尺寸：{width}x{height}")
    values = (x0 / width, y0 / height, x1 / width, y1 / height)
    return [round(min(1.0, max(0.0, v)), 4) for v in values]


def _clean_cell(value: object) -> str:
    """表格单元格清洗：压缩空白、转义竖线，避免破坏 Markdown 表格结构。"""
    text = "" if value is None else str(value)
    return re.sub(r"\s+", " ", text).replace("|", "\\|").strip()


def _header_overlap_ratio(curr_header: list[str], prev_headers: list[str]) -> float:
    """当前页首行与上一页表头清洗去空格后的逐位重合率（表头幂等防重）。"""
    if not prev_headers:
        return 0.0
    curr = [re.sub(r"\s+", "", c) for c in curr_header]
    prev = [re.sub(r"\s+", "", h) for h in prev_headers]
    matches = sum(1 for a, b in zip(curr, prev) if a and a == b)
    return matches / len(prev)


def _table_to_markdown(rows: list[list]) -> str:
    """二维单元格数组 -> 标准 Markdown 表格（首行为表头）。"""
    cleaned = [[_clean_cell(c) for c in row] for row in rows if row]
    if not cleaned:
        return ""
    ncols = max(len(r) for r in cleaned)
    cleaned = [r + [""] * (ncols - len(r)) for r in cleaned]
    lines = [
        "| " + " | ".join(cleaned[0]) + " |",
        "| " + " | ".join(["---"] * ncols) + " |",
    ]
    lines.extend("| " + " | ".join(r) + " |" for r in cleaned[1:])
    return "\n".join(lines)


def _join_lines(parts: list[str]) -> str:
    """行拼接：中文相邻行无缝连接，其余以空格连接。"""
    out = ""
    for part in parts:
        part = part.strip()
        if not part:
            continue
        if not out:
            out = part
        elif _CJK_RE.match(out[-1]) and _CJK_RE.match(part[0]):
            out += part
        else:
            out += " " + part
    return out


def _line_sizes(line: dict) -> list[float]:
    return [float(c["size"]) for c in line.get("chars", []) if c.get("size")]


def _is_heading(line: dict, median_size: float) -> bool:
    """标题判定：优先按字号（显著大于正文中位字号），无字号信息时退化为编号正则。"""
    text = (line.get("text") or "").strip()
    if not text or len(text) > 100:
        return False
    sizes = _line_sizes(line)
    if sizes and median_size > 0:
        return statistics.median(sizes) >= median_size * 1.18
    return bool(_HEADING_RE.match(text))


def _is_page_furniture(line: dict, page_height: float) -> bool:
    """过滤页眉页脚噪声：纯页码行、贴近页面上下边缘的装饰行。"""
    text = (line.get("text") or "").strip()
    if _PAGE_NUM_RE.fullmatch(text):
        return True
    return line["top"] > page_height * 0.95 or line["bottom"] < page_height * 0.04


# --- 文本页解析 ----------------------------------------------------------

def _parse_text_page(
    page: pdfplumber.page.Page,
    page_num: int,
    prev_state: _TableState | None,
    inherit_cross_page_header: bool = True,
    doc_name: str = "",
) -> tuple[list[ParentBlock], _TableState | None]:
    """解析原生文本页：表格转 Markdown（跨页补表头），其余按语义段落聚合。"""
    width, height = float(page.width), float(page.height)
    tables = sorted(page.find_tables(), key=lambda t: t.bbox[1])

    # 文本提取区域剔除所有表格包围盒，避免表格内容被重复提取为段落
    text_page = page
    for t in tables:
        text_page = text_page.outside_bbox(t.bbox)
    lines = [
        ln
        for ln in text_page.extract_text_lines()
        if not _is_page_furniture(ln, height)
    ]

    # 正文中位字号/行高：仅统计表格外的文本行，避免小号表格单元格拉低中位数
    sizes = [s for ln in lines for s in _line_sizes(ln)]
    median_size = statistics.median(sizes) if sizes else 0.0
    heights = [ln["bottom"] - ln["top"] for ln in lines]
    median_height = statistics.median(heights) if heights else 12.0
    gap_threshold = max(4.0, median_height * 0.55)

    # 文本行与表格按纵坐标混排，保证阅读顺序
    events: list[tuple[float, int, object]] = [(ln["top"], 0, ln) for ln in lines]
    events += [(t.bbox[1], 1, t) for t in tables]
    events.sort(key=lambda e: (e[0], e[1]))

    parents: list[ParentBlock] = []
    section: str | None = None
    para_lines: list[dict] = []
    first_table_seen = False
    heading_before_table = False
    new_state: _TableState | None = None

    def flush_paragraph() -> None:
        nonlocal para_lines
        if not para_lines:
            return
        text = _join_lines([ln["text"] for ln in para_lines])
        if text:
            bbox = normalize_bbox(
                min(ln["x0"] for ln in para_lines),
                min(ln["top"] for ln in para_lines),
                max(ln["x1"] for ln in para_lines),
                max(ln["bottom"] for ln in para_lines),
                width,
                height,
            )
            parents.append(ParentBlock(text, page_num, bbox, False, section))
        para_lines = []

    for _top, kind, obj in events:
        if kind == 0:
            line = obj
            if _is_heading(line, median_size):
                # 标题不单独成块，作为后续段落/表格的 section_title
                flush_paragraph()
                section = line["text"].strip()
                if not first_table_seen:
                    # 当前页首个表格之前出现新大标题：不满足续表条件 a
                    heading_before_table = True
                elif new_state is not None:
                    # 本页表格之后出现新大标题：打断后续页的续表继承
                    new_state.interrupted = True
                continue
            if para_lines and line["top"] - para_lines[-1]["bottom"] > gap_threshold:
                flush_paragraph()
            para_lines.append(line)
        else:
            flush_paragraph()
            table = obj
            rows = table.extract() or []
            rows = [r for r in rows if r and any(_clean_cell(c) for c in r)]
            if not rows:
                continue
            header = [_clean_cell(c) for c in rows[0]]
            # 跨页表头自动继承：仅在 a/b/c 三条件同时满足时触发
            is_continuation = False
            if (
                inherit_cross_page_header
                and prev_state is not None
                and not first_table_seen
            ):
                # a) 页码连续 + 当前页第一个表格 + 未被新大标题打断 +
                #    上一页表格贴底（bottom_ratio>=0.72）或当前页表格贴顶（top_ratio<=0.28）
                position_ok = (
                    prev_state.page_num == page_num - 1
                    and not prev_state.interrupted
                    and not heading_before_table
                    and (
                        prev_state.bottom_ratio >= _HEADER_INHERIT_PREV_BOTTOM_RATIO
                        or table.bbox[1] / height <= _HEADER_INHERIT_CURR_TOP_RATIO
                    )
                )
                # b) 列数严格相等
                if position_ok and len(header) == prev_state.col_count:
                    # c) 表头幂等防重：重合率 >=80% 判定为 PDF 自带重复表头，跳过拼接
                    overlap = _header_overlap_ratio(header, prev_state.headers)
                    if overlap < _HEADER_DUP_OVERLAP_RATIO:
                        is_continuation = True
                        print(
                            f"[HeaderInherited] doc={doc_name} "
                            f"page={page_num} cols={len(header)}"
                        )
            first_table_seen = True
            md_rows = [prev_state.headers] + rows if is_continuation else rows
            md = _table_to_markdown(md_rows)
            if md:
                parents.append(
                    ParentBlock(
                        md,
                        page_num,
                        normalize_bbox(*table.bbox, width, height),
                        True,
                        section,
                    )
                )
            # 续表本页无真实表头时，语义表头沿用上一页，保证多级跨页连续传递
            state_headers = prev_state.headers if is_continuation else header
            new_state = _TableState(
                page_num,
                state_headers,
                len(header),
                float(table.bbox[3]) / height,
            )

    flush_paragraph()
    return parents, new_state


# --- 扫描件 OCR 兜底 -----------------------------------------------------

_OCR_ENGINE = None


def _get_ocr_engine():
    """懒加载 RapidOCR 单例，避免每页重复初始化 ONNX 模型。"""
    global _OCR_ENGINE
    if _OCR_ENGINE is None:
        from rapidocr_onnxruntime import RapidOCR

        _OCR_ENGINE = RapidOCR()
    return _OCR_ENGINE


def _parse_ocr_page(fitz_doc, page_index: int, page_num: int) -> list[ParentBlock]:
    """扫描件页：PyMuPDF 200 DPI 渲染 -> RapidOCR 文字 + 四点坐标 -> 段落聚合。"""
    import numpy as np

    page = fitz_doc[page_index]
    pix = page.get_pixmap(dpi=OCR_DPI, alpha=False)
    img = np.frombuffer(pix.samples, dtype=np.uint8).reshape(
        pix.height, pix.width, pix.n
    )
    result, _elapse = _get_ocr_engine()(img)
    if not result:
        return []

    # 四点坐标 -> 轴对齐包围盒（像素坐标，左上角原点）
    lines: list[dict] = []
    for box, text, _score in result:
        text = (text or "").strip()
        if not text:
            continue
        xs = [float(p[0]) for p in box]
        ys = [float(p[1]) for p in box]
        lines.append(
            {
                "text": text,
                "x0": min(xs),
                "top": min(ys),
                "x1": max(xs),
                "bottom": max(ys),
            }
        )
    lines.sort(key=lambda ln: (ln["top"], ln["x0"]))
    lines = [
        ln
        for ln in lines
        if ln["top"] <= pix.height * 0.95
        and ln["bottom"] >= pix.height * 0.04
        and not _PAGE_NUM_RE.fullmatch(ln["text"])
    ]
    if not lines:
        return []

    heights = [ln["bottom"] - ln["top"] for ln in lines]
    median_height = statistics.median(heights)
    gap_threshold = max(6.0, median_height * 0.8)

    parents: list[ParentBlock] = []
    section: str | None = None
    group: list[dict] = []

    def flush() -> None:
        nonlocal group
        if not group:
            return
        text = _join_lines([ln["text"] for ln in group])
        if text:
            bbox = normalize_bbox(
                min(ln["x0"] for ln in group),
                min(ln["top"] for ln in group),
                max(ln["x1"] for ln in group),
                max(ln["bottom"] for ln in group),
                float(pix.width),
                float(pix.height),
            )
            parents.append(ParentBlock(text, page_num, bbox, False, section))
        group = []

    for ln in lines:
        if len(ln["text"]) <= 100 and _HEADING_RE.match(ln["text"]):
            flush()
            section = ln["text"]
            continue
        if group and ln["top"] - group[-1]["bottom"] > gap_threshold:
            flush()
        group.append(ln)
    flush()
    return parents


# --- 父子切片 ------------------------------------------------------------

def _split_table_text(md: str) -> list[str]:
    """长表格按行组切分：每个子块都附带表头，绝不从单行中间切断。"""
    lines = md.splitlines()
    if len(lines) <= 2:
        return [md]
    header, rows = lines[:2], lines[2:]
    header_len = len("\n".join(header))
    chunks: list[str] = []
    group: list[str] = []
    group_len = header_len

    for row in rows:
        extra = len(row) + 1
        # 行组尽量填满到上限，减少过短子块（单行永不切断）
        if group and group_len + extra > CHILD_MAX_CHARS:
            chunks.append("\n".join(header + group))
            # 行组重叠：携带上一组末行进入下一组，保留跨组上下文
            carry = group[-1]
            if header_len + len(carry) + 1 + extra <= CHILD_MAX_CHARS:
                group = [carry]
                group_len = header_len + len(carry) + 1
            else:
                group = []
                group_len = header_len
        group.append(row)
        group_len += extra

    if group:
        tail = "\n".join(header + group)
        if chunks and len(tail) < CHILD_MIN_CHARS:
            # 过短尾组并入上一子块（去掉重复表头后仍须满足上限）
            merged = chunks[-1] + "\n" + "\n".join(group)
            if len(merged) <= CHILD_MAX_CHARS:
                chunks[-1] = merged
            else:
                chunks.append(tail)
        else:
            chunks.append(tail)
    return chunks or [md]


def _split_plain_text(text: str) -> list[str]:
    """文本滑窗切分：目标 350 字符、重叠 50，优先回退到句子/换行边界。"""
    chunks: list[str] = []
    start = 0
    n = len(text)
    while start < n:
        end = min(start + CHILD_TARGET_CHARS, n)
        if end < n:
            # 在 [start+250, end) 内寻找最后一个句子边界，避免句中硬切
            window = text[start + CHILD_MIN_CHARS - 1 : end]
            last = None
            for m in _SENTENCE_END_RE.finditer(window):
                last = m
            if last is not None:
                end = start + CHILD_MIN_CHARS - 1 + last.end()
        chunk = text[start:end].strip()
        remaining = n - end
        if chunks and 0 < remaining < CHILD_MIN_CHARS:
            # 过短尾部优先并入上一子块，保证子块尽量落在 250~400 区间
            merged = chunks[-1] + " " + text[end:].strip()
            if len(merged) <= CHILD_MAX_CHARS:
                chunks[-1] = merged
                break
            # 并入会超上限时，调整当前窗口终点，使末块（含 50 重叠）落在 250~400：
            # 当前块长 end-start ∈ [250,400]，末块长 n-end+50 ∈ [250,400]
            lo = max(start + CHILD_MIN_CHARS, n - (CHILD_MAX_CHARS - CHILD_OVERLAP_CHARS))
            hi = min(start + CHILD_MAX_CHARS, n - (CHILD_MIN_CHARS - CHILD_OVERLAP_CHARS))
            if lo <= hi:
                # 可行区间内优先取句子边界，否则取区间上限
                boundary = None
                for m in _SENTENCE_END_RE.finditer(text[lo:hi]):
                    boundary = m
                end = lo + boundary.end() if boundary is not None else hi
                chunk = text[start:end].strip()
        if chunk:
            chunks.append(chunk)
        if end >= n:
            break
        # 重叠 50 字符，同时保证窗口严格前进，避免死循环
        start = max(end - CHILD_OVERLAP_CHARS, start + 1)
    return chunks


def _split_children(parent: ParentBlock) -> list[str]:
    """父块 -> 子块文本列表：短内容整体保留，表格按行组、文本按滑窗切分。"""
    text = parent.content_md.strip()
    if not text:
        return []
    if len(text) <= CHILD_MAX_CHARS:
        return [text]
    if parent.is_table:
        return _split_table_text(text)
    return _split_plain_text(text)


# --- 对外入口 ------------------------------------------------------------

def parse_compliance_pdf(
    file_path: str, inherit_cross_page_header: bool = True
) -> ParsedDocument:
    """解析合规 PDF：逐页提取表格/段落，扫描件自动 OCR 兜底，产出父子块。

    Args:
        file_path: PDF 文件路径。
        inherit_cross_page_header: 跨页续表是否自动继承上一页表头
            （默认 True；传 False 可复现"跨页丢表头"故障，用于 Before/After 对比）。

    Returns:
        ParsedDocument：父块保留完整表格/语义段落；子块已按 250~400 字符
        （overlap 50）切分并通过 parent_index 绑定父块下标。
    """
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"PDF 文件不存在：{path}")

    parents: list[ParentBlock] = []
    ocr_pages: list[int] = []
    fitz_doc = None
    prev_state: _TableState | None = None

    with pdfplumber.open(str(path)) as pdf:
        total_pages = len(pdf.pages)
        for idx, page in enumerate(pdf.pages):
            page_num = idx + 1
            raw_text = page.extract_text() or ""
            effective_chars = len(re.sub(r"\s+", "", raw_text))
            if effective_chars < MIN_PAGE_CHARS:
                # 扫描件兜底：整页渲染 + OCR；OCR 页无法可靠跟踪表格状态
                if fitz_doc is None:
                    import pymupdf

                    fitz_doc = pymupdf.open(str(path))
                page_parents = _parse_ocr_page(fitz_doc, idx, page_num)
                ocr_pages.append(page_num)
                prev_state = None
            else:
                page_parents, prev_state = _parse_text_page(
                    page,
                    page_num,
                    prev_state,
                    inherit_cross_page_header=inherit_cross_page_header,
                    doc_name=path.name,
                )
            parents.extend(page_parents)

    if fitz_doc is not None:
        fitz_doc.close()

    children: list[ChildChunk] = []
    for parent_index, parent in enumerate(parents):
        for chunk_text in _split_children(parent):
            children.append(
                ChildChunk(chunk_text, parent.page_num, list(parent.bbox), parent_index)
            )

    return ParsedDocument(path.name, total_pages, ocr_pages, parents, children)
