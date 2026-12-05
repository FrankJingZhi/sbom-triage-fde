#!/usr/bin/env python3
"""生成 Day 4 公开跨页许可证矩阵测试 PDF（仅公开 SPDX 许可证知识）。

产出 data/license_matrix_cross_page.pdf：
  - 6 列中文矩阵：许可证名称 | 静态链接传染性 | 动态链接传染性 |
    SaaS网络交互触发开源 | 专利授权条款 | 企业商用合规结论；
  - 26 行公开 SPDX 许可证，单一表格 repeatRows=0 自然跨页：
    第 1 页 = 表头 + 前 14 行（MIT ... LGPL-2.1），
    第 2 页 = 后 12 行（LGPL-3.0 ... MulanPSL-2.0），刻意不重复表头，
    AGPL-3.0 / SSPL-1.0 等高风险许可证落在第 2 页；
  - 中文字体：优先注册系统 TTF/TTC（Windows msyh.ttc / simhei.ttf，
    macOS STHeiti / PingFang / Songti，Linux Noto Sans CJK），
    全部缺失时兜底 ReportLab 内置 CID 字体 STSong-Light，保证不乱码。

内容为公开许可证条款的简化科普摘要，仅供解析测试，不构成法律意见。

用法（仓库根目录）：
    uv --project backend run python backend/scripts/generate_cross_page_license_pdf.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate, Table, TableStyle

REPO_ROOT = Path(__file__).resolve().parents[2]
OUTPUT_PATH = REPO_ROOT / "data" / "license_matrix_cross_page.pdf"

HEADERS = [
    "许可证名称",
    "静态链接传染性",
    "动态链接传染性",
    "SaaS网络交互触发开源",
    "专利授权条款",
    "企业商用合规结论",
]

# 26 行公开 SPDX 许可证（前 14 行落在第 1 页，后 12 行落在第 2 页）
ROWS: list[list[str]] = [
    ["MIT", "无", "无", "不触发", "无明示专利条款", "可商用，保留版权声明"],
    ["Apache-2.0", "无", "无", "不触发", "明示专利授权+报复条款", "可商用，保留NOTICE"],
    ["BSD-3-Clause", "无", "无", "不触发", "无明示专利条款", "可商用，保留声明"],
    ["BSD-2-Clause", "无", "无", "不触发", "无明示专利条款", "可商用，保留声明"],
    ["ISC", "无", "无", "不触发", "无明示专利条款", "可商用，保留声明"],
    ["Zlib", "无", "无", "不触发", "无明示专利条款", "可商用，勿虚假署名"],
    ["BSL-1.0", "无", "无", "不触发", "无明示专利条款", "可商用，保留声明"],
    ["Unlicense", "无", "无", "不触发", "无明示专利条款", "可商用，公有领域奉献"],
    ["CC0-1.0", "无", "无", "不触发", "明示不授予专利", "可商用，注意专利风险"],
    ["WTFPL", "无", "无", "不触发", "无明示专利条款", "可商用，条款极宽松"],
    ["PostgreSQL", "无", "无", "不触发", "无明示专利条款", "可商用，保留声明"],
    ["NCSA", "无", "无", "不触发", "无明示专利条款", "可商用，保留声明"],
    ["MPL-2.0", "文件级传染", "文件级传染", "不触发", "明示专利授权", "可商用，修改文件须开源"],
    ["LGPL-2.1", "静态须可重链接", "无", "不触发", "无明示专利条款", "可商用，动态链接为宜"],
    ["LGPL-3.0", "静态须可重链接", "无", "不触发", "明示专利授权", "可商用，动态链接为宜"],
    ["GPL-2.0", "强传染", "强传染", "不触发", "隐式专利授权", "商用须整体开源，闭源慎用"],
    ["GPL-3.0", "强传染", "强传染", "不触发", "明示专利授权+反Tivo", "商用须整体开源，闭源慎用"],
    ["AGPL-3.0", "强传染", "强传染", "触发，须开源服务端", "明示专利授权", "SaaS高风险，闭源商用禁入"],
    ["SSPL-1.0", "强传染", "强传染", "触发，须开源服务栈", "无明示专利条款", "非OSI认证，云服务禁入"],
    ["EPL-2.0", "模块级传染", "模块级传染", "不触发", "明示专利授权+报复", "可商用，修改模块须开源"],
    ["CDDL-1.0", "文件级传染", "文件级传染", "不触发", "明示专利授权", "可商用，与GPL不兼容"],
    ["Artistic-2.0", "弱传染", "弱传染", "不触发", "明示专利授权", "可商用，保留修改说明"],
    ["EUPL-1.2", "强传染", "强传染", "触发，网络传播视同分发", "明示专利授权", "商用须评估开源义务"],
    ["CPAL-1.0", "强传染", "强传染", "触发，须展示归属声明", "明示专利授权", "商用须保留显著署名"],
    ["OSL-3.0", "强传染", "强传染", "触发，外部部署视同分发", "明示专利授权+报复", "SaaS场景须开源，慎用"],
    ["MulanPSL-2.0", "无", "无", "不触发", "明示专利授权", "可商用，保留声明"],
]

# 第 1 页数据行数（表头之外）；其余行跨到第 2 页且不重复表头
PAGE1_DATA_ROWS = 14


def register_cjk_font() -> str:
    """注册可用中文字体，返回字体名；全部失败时兜底内置 CID 字体。"""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    candidates: list[tuple[str, int]] = [
        # Windows 系统字体
        ("C:/Windows/Fonts/msyh.ttc", 0),
        ("C:/Windows/Fonts/simhei.ttf", 0),
        # macOS 系统字体
        ("/System/Library/Fonts/PingFang.ttc", 0),
        ("/System/Library/Fonts/STHeiti Light.ttc", 0),
        ("/System/Library/Fonts/Supplemental/Songti.ttc", 0),
        # Linux 常见发行版字体
        ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 0),
        ("/usr/share/fonts/truetype/wqy/wqy-microhei.ttc", 0),
    ]
    for font_path, subfont_index in candidates:
        if not Path(font_path).is_file():
            continue
        try:
            pdfmetrics.registerFont(
                TTFont("CJK", font_path, subfontIndex=subfont_index)
            )
            return "CJK"
        except Exception:
            continue
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont

    pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
    return "STSong-Light"


def build_pdf(output_path: Path) -> None:
    font_name = register_cjk_font()
    style_title = ParagraphStyle(
        "Title", fontName=font_name, fontSize=14, leading=18, spaceAfter=4
    )
    style_note = ParagraphStyle(
        "Note", fontName=font_name, fontSize=8, leading=11, spaceAfter=8,
        textColor=colors.HexColor("#555555"),
    )
    style_cell = ParagraphStyle(
        "Cell", fontName=font_name, fontSize=8, leading=10
    )
    style_head = ParagraphStyle(
        "Head", parent=style_cell, textColor=colors.white
    )

    data = [[Paragraph(c, style_head) for c in HEADERS]]
    data += [[Paragraph(c, style_cell) for c in row] for row in ROWS]

    # 固定行高 + repeatRows=0：第 1 页恰好容纳表头 + 14 行数据，
    # 其余 12 行自然溢出到第 2 页，且第 2 页不重复打印表头。
    table = Table(
        data,
        colWidths=[76, 78, 78, 100, 92, 99],
        rowHeights=[26] + [48] * len(ROWS),
        repeatRows=0,
    )
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#888888")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334455")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )

    story = [
        Paragraph("开源许可证合规矩阵（公开测试数据）", style_title),
        Paragraph(
            "本表为公开 SPDX 许可证条款的简化科普摘要，仅供 PDF 解析测试，"
            "不构成法律意见。表格跨页时第 2 页刻意不重复表头。",
            style_note,
        ),
        table,
    ]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36,
        title="Cross-page license matrix (public test data)",
    )
    doc.build(story)


def self_check(output_path: Path) -> None:
    """逐页自检：页数、跨页位置、第 2 页无表头、高风险许可证落在第 2 页。"""
    import pdfplumber

    with pdfplumber.open(str(output_path)) as pdf:
        assert len(pdf.pages) >= 2, f"页数不足 2：{len(pdf.pages)}"
        page1_text = pdf.pages[0].extract_text() or ""
        page2_text = pdf.pages[1].extract_text() or ""
        tables2 = pdf.pages[1].find_tables()
        assert tables2, "第 2 页未检测到表格"
        first_row2 = tables2[0].extract()[0]
        cleaned = [re.sub(r"\s+", "", c or "") for c in first_row2]
        header_clean = [re.sub(r"\s+", "", h) for h in HEADERS]
        assert cleaned != header_clean, "第 2 页意外重复了表头"
        assert "MIT" in page1_text, "MIT 应在第 1 页"
        assert "LGPL-2.1" in page1_text, "LGPL-2.1 应在第 1 页"
        for lic in ("AGPL-3.0", "SSPL-1.0"):
            assert lic in page2_text, f"{lic} 应落在第 2 页"
        print(f"[SelfCheck OK] {output_path.name} | 页数={len(pdf.pages)}")
        for i, page in enumerate(pdf.pages):
            ts = page.find_tables()
            if ts:
                rows = ts[0].extract()
                print(
                    f"  第{i + 1}页: 表格行数={len(rows)} 首行首格={rows[0][0]!r} "
                    f"top_ratio={ts[0].bbox[1] / page.height:.3f} "
                    f"bottom_ratio={ts[0].bbox[3] / page.height:.3f}"
                )


if __name__ == "__main__":
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    build_pdf(OUTPUT_PATH)
    self_check(OUTPUT_PATH)
    print(f"[OK] 已生成 {OUTPUT_PATH}")
