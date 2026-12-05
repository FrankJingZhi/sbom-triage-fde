"""Day 4 防回归单元测试：跨页许可证矩阵表头自动继承。

四个用例（合成 PDF，纯公开 ASCII 许可证数据，reportlab 生成）：
  1. 跨页丢表头：第 2 页无表头、列数一致 -> 成功拼上第 1 页表头，分隔行合法；
  2. 第 2 页自带重复表头 -> 幂等防重，不重复拼接；
  3. 第 2 页是列数不同的新表 -> 防污染，不错误继承；
  4. 连续跨 3 页 -> 第 3 页依然正确继承第 1 页的真实表头。

运行（仓库根目录）：
    uv --project backend run pytest backend/tests/test_cross_page_table.py -v
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Table, TableStyle

from app.services.parser import parse_compliance_pdf

# 6 列公开许可证矩阵表头（ASCII，规避测试环境中文字体依赖）
HEADERS = ["License", "Static", "Dynamic", "SaaS", "Patent", "Commercial"]

# 21 行公开 SPDX 许可证简化数据
ROWS = [
    ["MIT", "none", "none", "no", "none", "ok"],
    ["Apache-2.0", "none", "none", "no", "grant", "ok"],
    ["BSD-3-Clause", "none", "none", "no", "none", "ok"],
    ["BSD-2-Clause", "none", "none", "no", "none", "ok"],
    ["ISC", "none", "none", "no", "none", "ok"],
    ["Zlib", "none", "none", "no", "none", "ok"],
    ["BSL-1.0", "none", "none", "no", "none", "ok"],
    ["Unlicense", "none", "none", "no", "none", "ok"],
    ["CC0-1.0", "none", "none", "no", "no-grant", "ok"],
    ["WTFPL", "none", "none", "no", "none", "ok"],
    ["PostgreSQL", "none", "none", "no", "none", "ok"],
    ["MPL-2.0", "file", "file", "no", "grant", "ok"],
    ["LGPL-2.1", "relink", "none", "no", "none", "ok"],
    ["LGPL-3.0", "relink", "none", "no", "grant", "ok"],
    ["GPL-2.0", "strong", "strong", "no", "implicit", "careful"],
    ["GPL-3.0", "strong", "strong", "no", "grant", "careful"],
    ["AGPL-3.0", "strong", "strong", "yes", "grant", "high-risk"],
    ["SSPL-1.0", "strong", "strong", "yes", "none", "high-risk"],
    ["EPL-2.0", "module", "module", "no", "grant", "ok"],
    ["CDDL-1.0", "file", "file", "no", "grant", "ok"],
    ["OSL-3.0", "strong", "strong", "yes", "grant", "careful"],
]


def _make_table(rows: list[list[str]]) -> Table:
    ncols = len(rows[0])
    t = Table(
        rows,
        colWidths=[523 / ncols] * ncols,
        rowHeights=[26] + [48] * (len(rows) - 1),
        repeatRows=0,
    )
    t.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#888888")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334455")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    return t


def _build_pdf(path: Path, pages: list[list[list[str]]], title: str = "1. License Matrix") -> None:
    """每页一个独立表格，PageBreak 分隔；第 1 页带编号标题。"""
    style = ParagraphStyle("T", fontName="Helvetica-Bold", fontSize=14, leading=18, spaceAfter=6)
    story: list = []
    for i, rows in enumerate(pages):
        if i > 0:
            story.append(PageBreak())
        else:
            story.append(Paragraph(title, style))
        story.append(_make_table(rows))
    SimpleDocTemplate(
        str(path), pagesize=A4,
        leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36,
    ).build(story)


def _table_parents(parsed):
    return [p for p in parsed.parents if p.is_table]


def _header_line(headers: list[str]) -> str:
    return "| " + " | ".join(headers) + " |"


def _separator_line(ncols: int) -> str:
    return "| " + " | ".join(["---"] * ncols) + " |"


def test_case1_cross_page_missing_header(tmp_path, capsys):
    """用例 1：第 2 页无表头、列数一致 -> 继承第 1 页表头，分隔行合法。"""
    pdf = tmp_path / "cross_missing.pdf"
    _build_pdf(pdf, [[HEADERS] + ROWS[:11], ROWS[11:17]])

    parsed = parse_compliance_pdf(str(pdf), inherit_cross_page_header=True)
    tables = _table_parents(parsed)
    assert len(tables) == 2
    p2 = tables[1]
    assert p2.page_num == 2
    lines = p2.content_md.splitlines()
    # 首行是继承来的真实表头，第二行是合法 Markdown 分隔行
    assert lines[0] == _header_line(HEADERS)
    assert lines[1] == _separator_line(6)
    assert re.fullmatch(r"\|( --- \|){6}", lines[1])
    # 第 2 页数据行完整保留
    assert "AGPL-3.0" in p2.content_md
    assert "MPL-2.0" in p2.content_md
    # 明确日志
    out = capsys.readouterr().out
    assert "[HeaderInherited]" in out
    assert "page=2" in out and "cols=6" in out
    # bbox 仍为归一化 [0,1]
    assert all(0.0 <= v <= 1.0 for v in p2.bbox)

    # 关闭开关（Before）：第 2 页首行是数据而非表头
    before = parse_compliance_pdf(str(pdf), inherit_cross_page_header=False)
    b2 = _table_parents(before)[1]
    assert b2.content_md.splitlines()[0] != _header_line(HEADERS)
    assert "MPL-2.0" in b2.content_md.splitlines()[0]


def test_case2_repeated_header_idempotent(tmp_path):
    """用例 2：第 2 页自带重复表头 -> 防重，不重复拼接。"""
    pdf = tmp_path / "cross_repeated.pdf"
    _build_pdf(pdf, [[HEADERS] + ROWS[:11], [HEADERS] + ROWS[11:17]])

    parsed = parse_compliance_pdf(str(pdf), inherit_cross_page_header=True)
    p2 = _table_parents(parsed)[1]
    lines = p2.content_md.splitlines()
    assert lines[0] == _header_line(HEADERS)
    assert lines[1] == _separator_line(6)
    # 表头行只出现一次（未重复拼接）
    assert p2.content_md.count(_header_line(HEADERS)) == 1
    assert "AGPL-3.0" in p2.content_md


def test_case3_different_col_count_no_pollution(tmp_path):
    """用例 3：第 2 页是列数不同的新表 -> 不错误继承。"""
    pdf = tmp_path / "cross_newtable.pdf"
    other = [["CVE", "Severity", "Fixed"], ["CVE-2021-1", "HIGH", "1.2.3"]]
    _build_pdf(pdf, [[HEADERS] + ROWS[:11], other])

    parsed = parse_compliance_pdf(str(pdf), inherit_cross_page_header=True)
    p2 = _table_parents(parsed)[1]
    lines = p2.content_md.splitlines()
    # 第 2 页保留自己的 3 列表头，未被 6 列许可证表头污染
    assert lines[0] == _header_line(["CVE", "Severity", "Fixed"])
    assert lines[1] == _separator_line(3)
    assert "License" not in p2.content_md


def test_case4_three_page_propagation(tmp_path):
    """用例 4：连续跨 3 页 -> 第 3 页依然继承第 1 页真实表头。"""
    pdf = tmp_path / "cross_three.pdf"
    _build_pdf(pdf, [[HEADERS] + ROWS[:11], ROWS[11:17], ROWS[17:21]])

    parsed = parse_compliance_pdf(str(pdf), inherit_cross_page_header=True)
    tables = _table_parents(parsed)
    assert len(tables) == 3
    for p in tables[1:]:
        lines = p.content_md.splitlines()
        assert lines[0] == _header_line(HEADERS)
        assert lines[1] == _separator_line(6)
    assert tables[2].page_num == 3
    assert "OSL-3.0" in tables[2].content_md
