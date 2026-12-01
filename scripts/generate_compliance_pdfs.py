#!/usr/bin/env python3
"""生成 Day 1 公开测试用合规模拟规范 PDF（reportlab）。

产出两份纯公开、开源领域通用表述的模拟规范，绝不包含私有企业内容：
  1. data/compliance/oss_license_matrix_v1.pdf  —— 至少 3 页；
     许可证矩阵表固定行高 + repeatRows=0，强制从第 1 页跨到第 2 页，
     且第 2 页故意不重复表头，用于 Day 4 复现"跨页丢表头"解析故障。
  2. data/compliance/vuln_sla_policy_v1.pdf     —— 至少 2 页；
     CVSS 修复 SLA 分级 + VEX 豁免审批条件等公开通用安全规范。

中文渲染说明：为避免在无中文字体环境下出现乱码方块，正文统一采用
全英文标准开源合规表述，仅使用 PDF 内置 Helvetica 字体（无嵌入依赖，
任何平台可稳定渲染），同时便于对生成结果做逐页文本自检。

用法（仓库根目录）：
    backend/.venv/Scripts/python.exe scripts/generate_compliance_pdfs.py
"""

from __future__ import annotations

import argparse
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# ---------------------------------------------------------------------------
# 样式定义：全部使用内置字体，规避中文字体缺失导致的乱码问题
# ---------------------------------------------------------------------------
_BASE = getSampleStyleSheet()
STYLE_TITLE = ParagraphStyle(
    "DocTitle", parent=_BASE["Title"], fontName="Helvetica-Bold",
    fontSize=16, leading=20, spaceAfter=6,
)
STYLE_SUBTITLE = ParagraphStyle(
    "DocSubtitle", parent=_BASE["Normal"], fontName="Helvetica",
    fontSize=9, leading=12, textColor=colors.HexColor("#555555"),
)
STYLE_H2 = ParagraphStyle(
    "SectionHead", parent=_BASE["Heading2"], fontName="Helvetica-Bold",
    fontSize=12, leading=16, spaceBefore=10, spaceAfter=4,
)
STYLE_BODY = ParagraphStyle(
    "Body", parent=_BASE["Normal"], fontName="Helvetica",
    fontSize=9.5, leading=13, spaceAfter=6,
)
STYLE_CELL = ParagraphStyle(
    "Cell", parent=_BASE["Normal"], fontName="Helvetica",
    fontSize=7.5, leading=9.5,
)
STYLE_CELL_HEAD = ParagraphStyle(
    "CellHead", parent=STYLE_CELL, fontName="Helvetica-Bold",
    fontSize=8, leading=10, textColor=colors.white,
)


def _footer(page_canvas: canvas.Canvas, doc) -> None:
    """每页页脚：文档标识 + 页码，便于人工核对跨页行为。"""
    page_canvas.saveState()
    page_canvas.setFont("Helvetica", 7.5)
    page_canvas.setFillColor(colors.HexColor("#777777"))
    page_canvas.drawString(45, 28, "Public mock compliance specification - for testing only")
    page_canvas.drawRightString(A4[0] - 45, 28, f"Page {page_canvas.getPageNumber()}")
    page_canvas.restoreState()


def build_pdf(path: Path, story: list) -> list[str]:
    """构建 PDF，并捕获每一页的绘制指令文本，供跨页自检使用。"""
    captured: list[str] = []

    class _CaptureCanvas(canvas.Canvas):
        """在每页提交前记录该页内容流文本（内置字体无子集化，可直接检索）。"""

        def showPage(self):
            parts = []
            for chunk in self._code:
                if isinstance(chunk, bytes):
                    chunk = chunk.decode("latin-1", errors="replace")
                parts.append(chunk)
            captured.append("\n".join(parts))
            super().showPage()

    doc = SimpleDocTemplate(
        str(path), pagesize=A4,
        leftMargin=45, rightMargin=45, topMargin=50, bottomMargin=50,
        title=path.stem, author="SBOM Triage FDE (public test data)",
    )
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer, canvasmaker=_CaptureCanvas)
    return captured


# ---------------------------------------------------------------------------
# 文件 1：开源许可证兼容性与商用义务矩阵
# ---------------------------------------------------------------------------
SCENARIOS = [
    "Static linking",
    "Dynamic linking",
    "SaaS / network use",
    "Modified source redistribution",
    "Unmodified binary redistribution",
]

# 每个许可证对应 5 个集成场景，元组为 (copyleft 传染范围, SaaS 网络触发, 合规处置动作)
LICENSE_MATRIX: dict[str, list[tuple[str, str, str]]] = {
    "MIT": [
        ("None (permissive)", "No",
         "Retain copyright and license notice in all copies or substantial portions."),
        ("None (permissive)", "No",
         "Same notice retention duty; no source disclosure obligation arises."),
        ("None", "No",
         "Network use is not distribution; no obligation triggered for hosted services."),
        ("None (permissive)", "No",
         "Ship license text with the source; modifications may stay proprietary."),
        ("None (permissive)", "No",
         "Include license notice in documentation or about box of the product."),
    ],
    "Apache-2.0": [
        ("None (permissive)", "No",
         "Retain NOTICE file, license text and attribution; note significant changes."),
        ("None (permissive)", "No",
         "Same NOTICE and attribution duties; patent grant applies to contributors."),
        ("None", "No",
         "Hosted use triggers no disclosure; patent retaliation clause still applies."),
        ("None (permissive)", "No",
         "Mark modified files with change notices; keep NOTICE aggregation intact."),
        ("None (permissive)", "No",
         "Distribute NOTICE and license; do not remove existing attribution statements."),
    ],
    "BSD-3-Clause": [
        ("None (permissive)", "No",
         "Retain copyright, conditions and disclaimer in source redistributions."),
        ("None (permissive)", "No",
         "Reproduce notice in binary documentation; no linking-based copyleft."),
        ("None", "No",
         "No network clause; SaaS offering creates no source obligation."),
        ("None (permissive)", "No",
         "Keep disclaimer intact; never use contributor names to endorse products."),
        ("None (permissive)", "No",
         "Include license text in about box; endorsement restriction still applies."),
    ],
    "MPL-2.0": [
        ("Modified files only", "No",
         "Larger work may use other licenses; MPL-covered files stay under MPL."),
        ("Modified files only", "No",
         "Dynamic linking permitted; provide MPL file sources on distribution."),
        ("None for pure hosting", "No",
         "No network trigger; obligations attach only when executables are shipped."),
        ("File-level copyleft", "No",
         "Publish modified MPL file sources under MPL-2.0 with change notices."),
        ("File-level copyleft", "No",
         "Offer corresponding MPL-covered source or a written source offer."),
    ],
    "LGPL-2.1": [
        ("Library scope; relink rule", "No",
         "Static linking requires relinkable object files or equivalent mechanism."),
        ("Library scope only", "No",
         "Dynamic linking allowed; ship license and allow library replacement."),
        ("None for pure hosting", "No",
         "LGPL has no network clause; hosted use alone triggers no disclosure."),
        ("Modified library copyleft", "No",
         "Modified library sources must be released under LGPL-2.1 terms."),
        ("Library scope only", "No",
         "Provide library source or offer; keep reverse-engineering rights for relinking."),
    ],
    "GPL-3.0": [
        ("Whole combined work", "No",
         "Distributed combined work must be GPL; provide complete corresponding source."),
        ("Whole combined work", "No",
         "FSF treats dynamic linking as a combined work; apply full GPL on shipping."),
        ("None (no distribution)", "No",
         "Mere network use is not distribution; GPL-3.0 alone has no SaaS trigger."),
        ("Whole work copyleft", "No",
         "Release derivative sources under GPL-3.0; add installation info if required."),
        ("Whole work copyleft", "No",
         "Provide source, license text and anti-tivoization installation information."),
    ],
    "AGPL-3.0": [
        ("Whole combined work", "Yes (section 13)",
         "Same as GPL on distribution; network clause additionally applies."),
        ("Whole combined work", "Yes (section 13)",
         "Combined work under AGPL; remote users must be offered source access."),
        ("Whole work + network users", "Yes (section 13)",
         "Modified version offered over a network must expose source to all users."),
        ("Whole work copyleft", "Yes (section 13)",
         "Publish modified sources; keep the section 13 remote interaction offer."),
        ("Whole work copyleft", "Yes (section 13)",
         "Ship source offer and prominent in-UI link for network users to fetch it."),
    ],
}


def build_license_matrix_story() -> list:
    """组装文件 1 的 flowable 列表：背景说明 + 跨页矩阵表 + 附录。"""
    story: list = [
        Paragraph("Open Source License Compatibility and<br/>Commercial Obligations Matrix", STYLE_TITLE),
        Paragraph("Mock Compliance Specification v1.0 - Public test document. "
                  "All statements below are generic summaries of well-known public "
                  "open source licenses and are not legal advice.", STYLE_SUBTITLE),
        Spacer(1, 8),
        Paragraph("1. Background and Scope", STYLE_H2),
        Paragraph(
            "This specification defines how engineering teams shall assess third-party "
            "open source components before commercial release. It covers seven widely "
            "used SPDX licenses (MIT, Apache-2.0, BSD-3-Clause, MPL-2.0, LGPL-2.1, "
            "GPL-3.0 and AGPL-3.0) across five integration patterns. The matrix in "
            "section 2 is the normative reference for triage decisions: reviewers must "
            "locate the row matching both the license identifier and the integration "
            "pattern, then execute the required compliance action before approval. "
            "Note that the matrix intentionally continues onto the next page without "
            "repeating its column headers; downstream parsers must therefore recover "
            "column semantics from the first page when reconstructing later rows.",
            STYLE_BODY,
        ),
        Paragraph("2. Normative Compatibility and Obligations Matrix", STYLE_H2),
    ]

    header = ["License", "Integration Scenario", "Copyleft Reach",
              "SaaS Trigger", "Required Compliance Action"]
    data = [[Paragraph(h, STYLE_CELL_HEAD) for h in header]]
    for license_id, rows in LICENSE_MATRIX.items():
        for scenario, (reach, saas, action) in zip(SCENARIOS, rows):
            data.append([
                Paragraph(license_id, STYLE_CELL),
                Paragraph(scenario, STYLE_CELL),
                Paragraph(reach, STYLE_CELL),
                Paragraph(saas, STYLE_CELL),
                Paragraph(action, STYLE_CELL),
            ])

    # 固定行高保证分页位置可复现；repeatRows=0 即"后续页不重复表头"（故意保留的故障点）
    table = Table(
        data,
        colWidths=[62, 96, 92, 76, 179],
        rowHeights=[26] + [38] * (len(data) - 1),
        repeatRows=0,
        splitByRow=1,
        splitInRow=0,
    )
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2F5B7C")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#999999")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#F2F6FA")]),
    ]))
    story.append(table)

    # 附录另起一页，确保全文至少 3 页
    story.append(PageBreak())
    story.append(Paragraph("Appendix A - Interpretation Notes (Public Mock Text)", STYLE_H2))
    for text in [
        "A.1 Distribution versus network use. Copyleft obligations in GPL-family "
        "licenses attach to conveying a covered work. Running unmodified or modified "
        "software purely as a hosted service is not conveying, except that AGPL-3.0 "
        "section 13 adds an explicit offer of source to remote network users.",
        "A.2 Linking boundaries. For LGPL-2.1, a work that uses the library may remain "
        "under terms of choice provided users can relink against a modified library. "
        "Static linking therefore requires object files or an equivalent relinking "
        "mechanism; dynamic linking is the preferred low-friction pattern.",
        "A.3 File-level copyleft. MPL-2.0 obligations are scoped to covered source "
        "files. A larger executable may combine MPL files with proprietary files, "
        "but every modified covered file must remain available under MPL-2.0.",
        "A.4 Notice hygiene. Permissive licenses (MIT, Apache-2.0, BSD-3-Clause) never "
        "require source disclosure, but always require preservation of copyright, "
        "license text and disclaimers. Apache-2.0 additionally requires the NOTICE "
        "file and prominent change notices on modified files.",
        "A.5 Escalation. Any row whose required action cannot be satisfied must be "
        "escalated to the open source review board before the release gate closes.",
    ]:
        story.append(Paragraph(text, STYLE_BODY))
    return story


# ---------------------------------------------------------------------------
# 文件 2：漏洞修复 SLA 与 VEX 豁免规范
# ---------------------------------------------------------------------------
def build_vuln_sla_story() -> list:
    """组装文件 2 的 flowable 列表：SLA 分级表 + VEX 豁免条件。"""
    story: list = [
        Paragraph("Vulnerability Remediation SLA and<br/>VEX Exemption Policy", STYLE_TITLE),
        Paragraph("Mock Security Specification v1.0 - Public test document based on "
                  "CVSS v3.1, CycloneDX VEX and OpenVEX public concepts. Not legal or "
                  "security advice.", STYLE_SUBTITLE),
        Spacer(1, 8),
        Paragraph("1. Purpose", STYLE_H2),
        Paragraph(
            "This policy defines maximum remediation timelines for vulnerabilities "
            "found in shipped software components, and the conditions under which a "
            "finding may be suppressed through a documented VEX (Vulnerability "
            "Exploitability eXchange) statement. It applies to all severity levels "
            "reported by SBOM-driven scanners and is intentionally aligned with "
            "public, vendor-neutral standards.",
            STYLE_BODY,
        ),
        Paragraph("2. CVSS Severity Bands and Remediation SLA", STYLE_H2),
    ]

    sla_header = ["Severity", "CVSS v3.1 Range", "Acknowledge Within",
                  "Remediate Within", "Interim Requirement"]
    sla_rows = [
        ("Critical", "9.0 - 10.0", "4 hours", "72 hours",
         "Mitigate or isolate within 24 hours if a fix is not yet available."),
        ("High", "7.0 - 8.9", "1 business day", "7 calendar days",
         "Document compensating controls until the fixed version is deployed."),
        ("Medium", "4.0 - 6.9", "3 business days", "30 calendar days",
         "Batch into the next scheduled release train where practical."),
        ("Low", "0.1 - 3.9", "5 business days", "90 calendar days",
         "Track in the backlog; fix opportunistically during upgrades."),
        ("None", "0.0", "Best effort", "Next major upgrade",
         "Informational only; no remediation clock is started."),
    ]
    data = [[Paragraph(h, STYLE_CELL_HEAD) for h in sla_header]]
    for row in sla_rows:
        data.append([Paragraph(c, STYLE_CELL) for c in row])
    table = Table(data, colWidths=[55, 80, 90, 90, 190], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7C2F2F")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#999999")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#FAF2F2")]),
    ]))
    story.append(table)
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "2.1 Clock semantics. The remediation clock starts when the scanner finding "
        "is confirmed reachable in a shipped artifact, not at CVE publication time. "
        "Severity is taken from the highest available CVSS v3.1 base score; where a "
        "vendor and NVD score disagree, the higher score governs until triage closes. "
        "2.2 Escalation. Any SLA breach must be reported to the security duty officer "
        "with a revised commitment date and an interim mitigation plan.",
        STYLE_BODY,
    ))

    story.append(PageBreak())
    story.append(Paragraph("3. VEX Exemption Approval Conditions", STYLE_H2))
    story.append(Paragraph(
        "A finding may be marked not_affected only when at least one of the following "
        "justifications is evidenced, reviewed and recorded as a machine-readable VEX "
        "statement linked to the SBOM component and the exact vulnerability ID:",
        STYLE_BODY,
    ))
    for text in [
        "3.1 dev_only scope. The component is used exclusively in development or test "
        "tooling (dep_scope = dev) and is provably absent from every shipped artifact. "
        "Evidence: build manifest diff plus artifact content scan.",
        "3.2 Vulnerable code not invoked. The affected function or module exists in "
        "the dependency but is never reachable from application entry points. "
        "Evidence: static call-graph report or runtime coverage trace attached to "
        "the exemption record.",
        "3.3 Vulnerable code not present. The shipped build excludes the affected "
        "code path (feature flag off, tree-shaken, or platform-specific code not "
        "compiled). Evidence: build configuration and binary symbol inspection.",
        "3.4 Inline mitigation exists. A vendor-documented configuration or platform "
        "control fully neutralizes the attack vector without a version upgrade. "
        "Evidence: mitigation reference plus a regression test proving it is active.",
        "3.5 Component not shipped. The vulnerable package appears only in the "
        "lockfile of an unbuilt workspace and never enters a distributed image or "
        "bundle. Evidence: release artifact inventory.",
    ]:
        story.append(Paragraph(text, STYLE_BODY))

    story.append(Paragraph("4. VEX Status Vocabulary and Governance", STYLE_H2))
    vex_header = ["VEX Status", "Meaning", "Required Follow-up"]
    vex_rows = [
        ("not_affected", "A listed justification applies with evidence.",
         "Re-validate on every dependency version bump."),
        ("affected", "The product is exploitable as described.",
         "Remediation SLA of section 2 applies immediately."),
        ("fixed", "A remediated version is already deployed.",
         "Link the fixing release and close the finding."),
        ("under_investigation", "Reachability is not yet determined.",
         "Resolve within 5 business days; SLA clock keeps running."),
    ]
    data = [[Paragraph(h, STYLE_CELL_HEAD) for h in vex_header]]
    for row in vex_rows:
        data.append([Paragraph(c, STYLE_CELL) for c in row])
    table = Table(data, colWidths=[110, 190, 205], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#3D6B35")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#999999")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#F2FAF2")]),
    ]))
    story.append(table)
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "4.1 Approval workflow. Every exemption requires two approvers: the security "
        "triage owner and the owning service team lead. 4.2 Expiry. Exemptions expire "
        "after 90 calendar days or on any upgrade of the affected component, whichever "
        "comes first, and must then be re-evidenced. 4.3 Audit. All VEX statements, "
        "evidence artifacts and approvals are retained for at least one year and "
        "exported alongside the SBOM on request.",
        STYLE_BODY,
    ))
    return story


# ---------------------------------------------------------------------------
# 自检：验证页数与"跨页且不重复表头"的关键约束
# ---------------------------------------------------------------------------
def verify_matrix_pdf(pages: list[str]) -> None:
    assert len(pages) >= 3, f"矩阵 PDF 应至少 3 页，实际 {len(pages)} 页"
    assert "Scenario" in pages[0], "第 1 页应包含表头列 Integration Scenario"
    assert "Scenario" not in pages[1], "第 2 页不应重复表头（故意保留的故障点）"
    assert "LGPL-2.1" in pages[1], "矩阵数据行应延续到第 2 页（跨页表成立）"


def verify_sla_pdf(pages: list[str]) -> None:
    assert len(pages) >= 2, f"SLA PDF 应至少 2 页，实际 {len(pages)} 页"
    assert "Critical" in pages[0], "第 1 页应包含 SLA 分级表"
    assert "VEX" in pages[1], "第 2 页应包含 VEX 豁免章节"


def main() -> None:
    parser = argparse.ArgumentParser(description="生成公开合规模拟规范测试 PDF")
    parser.add_argument(
        "--out-dir", type=Path,
        default=Path(__file__).resolve().parents[1] / "data" / "compliance",
        help="输出目录，默认 <仓库根>/data/compliance",
    )
    args = parser.parse_args()
    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    matrix_path = out_dir / "oss_license_matrix_v1.pdf"
    pages = build_pdf(matrix_path, build_license_matrix_story())
    verify_matrix_pdf(pages)
    print(f"[OK] {matrix_path} - {len(pages)} pages, "
          "table spans page 1->2 with header intentionally not repeated")

    sla_path = out_dir / "vuln_sla_policy_v1.pdf"
    pages = build_pdf(sla_path, build_vuln_sla_story())
    verify_sla_pdf(pages)
    print(f"[OK] {sla_path} - {len(pages)} pages, SLA table + VEX policy")


if __name__ == "__main__":
    main()
