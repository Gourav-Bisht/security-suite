"""
Technical detail PDF report generator.

Audience: Development team and security engineers.

Structure:
  - Cover page
  - One full page per finding:
      title, severity badge, CVSS score + vector
      description, steps to reproduce, evidence, screenshot, remediation,
      OWASP references
  - Appendix: all raw evidence strings captured across findings

Output: {REPORT_DIR}/technical_report.pdf
"""

from __future__ import annotations

import logging
import os
from datetime import date
from pathlib import Path
from typing import List, Optional

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    HRFlowable,
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from config import settings
from core.finding import Finding, Severity

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Colour palette (matches executive.py)
# ---------------------------------------------------------------------------

_DARK   = colors.HexColor("#1A1A2E")
_ACCENT = colors.HexColor("#E94560")
_LIGHT  = colors.HexColor("#F5F5F5")
_CODE   = colors.HexColor("#F0F0F0")
_WHITE  = colors.white
_GREY   = colors.HexColor("#757575")
_TEXT   = colors.HexColor("#333333")

_SEV_COLORS: dict[Severity, colors.HexColor] = {
    Severity.CRITICAL: colors.HexColor("#D32F2F"),
    Severity.HIGH:     colors.HexColor("#F57C00"),
    Severity.MEDIUM:   colors.HexColor("#F9A825"),
    Severity.LOW:      colors.HexColor("#1976D2"),
    Severity.INFO:     colors.HexColor("#757575"),
}
_SEV_TEXT: dict[Severity, colors.HexColor] = {
    Severity.CRITICAL: _WHITE,
    Severity.HIGH:     _WHITE,
    Severity.MEDIUM:   _DARK,
    Severity.LOW:      _WHITE,
    Severity.INFO:     _WHITE,
}

# Maximum characters per evidence block before truncation (keep PDF readable)
_MAX_EVIDENCE_CHARS = 1500
# Maximum screenshot width / height in the PDF
_SCREENSHOT_MAX_W = 13 * cm
_SCREENSHOT_MAX_H = 8 * cm


# ---------------------------------------------------------------------------
# Styles
# ---------------------------------------------------------------------------

def _styles() -> dict:
    return {
        "cover_title": ParagraphStyle(
            "tech_cover_title",
            fontName="Helvetica-Bold",
            fontSize=28,
            textColor=_WHITE,
            alignment=TA_CENTER,
            leading=34,
        ),
        "cover_sub": ParagraphStyle(
            "tech_cover_sub",
            fontName="Helvetica",
            fontSize=13,
            textColor=colors.HexColor("#CCCCCC"),
            alignment=TA_CENTER,
            leading=18,
        ),
        "cover_meta": ParagraphStyle(
            "tech_cover_meta",
            fontName="Helvetica",
            fontSize=10,
            textColor=colors.HexColor("#AAAAAA"),
            alignment=TA_CENTER,
            leading=15,
        ),
        "finding_title": ParagraphStyle(
            "tech_finding_title",
            fontName="Helvetica-Bold",
            fontSize=14,
            textColor=_DARK,
            leading=18,
            spaceAfter=4,
        ),
        "h2": ParagraphStyle(
            "tech_h2",
            fontName="Helvetica-Bold",
            fontSize=10,
            textColor=_DARK,
            spaceBefore=8,
            spaceAfter=3,
        ),
        "body": ParagraphStyle(
            "tech_body",
            fontName="Helvetica",
            fontSize=9,
            textColor=_TEXT,
            leading=14,
            spaceAfter=4,
        ),
        "step": ParagraphStyle(
            "tech_step",
            fontName="Helvetica",
            fontSize=9,
            textColor=_TEXT,
            leading=14,
            leftIndent=14,
            spaceAfter=2,
        ),
        "code": ParagraphStyle(
            "tech_code",
            fontName="Courier",
            fontSize=7.5,
            textColor=colors.HexColor("#1A237E"),
            leading=11,
            leftIndent=8,
            backColor=_CODE,
            spaceAfter=4,
        ),
        "ref": ParagraphStyle(
            "tech_ref",
            fontName="Helvetica",
            fontSize=8,
            textColor=colors.HexColor("#1565C0"),
            leading=12,
            leftIndent=10,
        ),
        "appendix_title": ParagraphStyle(
            "tech_appendix_title",
            fontName="Helvetica-Bold",
            fontSize=14,
            textColor=_DARK,
            spaceBefore=10,
            spaceAfter=6,
        ),
        "appendix_sub": ParagraphStyle(
            "tech_appendix_sub",
            fontName="Helvetica-Bold",
            fontSize=10,
            textColor=_DARK,
            spaceBefore=8,
            spaceAfter=3,
        ),
        "table_header": ParagraphStyle(
            "tech_th",
            fontName="Helvetica-Bold",
            fontSize=8,
            textColor=_WHITE,
            alignment=TA_LEFT,
        ),
        "table_cell": ParagraphStyle(
            "tech_td",
            fontName="Helvetica",
            fontSize=8,
            textColor=_TEXT,
            leading=12,
        ),
    }


# ---------------------------------------------------------------------------
# Canvas callbacks
# ---------------------------------------------------------------------------

def _cover_canvas(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(_DARK)
    canvas.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)
    canvas.setFillColor(_ACCENT)
    canvas.rect(0, 0, A4[0], 8 * mm, fill=1, stroke=0)
    canvas.restoreState()


def _page_canvas(canvas, doc):
    w, h = A4
    canvas.saveState()
    canvas.setStrokeColor(_ACCENT)
    canvas.setLineWidth(1.5)
    canvas.line(2 * cm, h - 1.5 * cm, w - 2 * cm, h - 1.5 * cm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(_GREY)
    canvas.drawString(2 * cm, h - 1.2 * cm, "CONFIDENTIAL – Security Assessment")
    canvas.drawRightString(w - 2 * cm, h - 1.2 * cm,
                           f"Technical Report  ·  {date.today().isoformat()}")
    canvas.setStrokeColor(colors.HexColor("#DDDDDD"))
    canvas.setLineWidth(0.5)
    canvas.line(2 * cm, 1.5 * cm, w - 2 * cm, 1.5 * cm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(_GREY)
    canvas.drawCentredString(w / 2, 1.0 * cm, f"Page {doc.page}")
    canvas.restoreState()


# ---------------------------------------------------------------------------
# Cover page
# ---------------------------------------------------------------------------

def _cover_page(target_name: str, tester: str, total: int, s: dict) -> list:
    story = []
    story.append(Spacer(1, 6 * cm))
    story.append(Paragraph("Web Application", s["cover_sub"]))
    story.append(Paragraph("Security Assessment", s["cover_title"]))
    story.append(Spacer(1, 0.6 * cm))
    story.append(Paragraph("Technical Detail Report", s["cover_sub"]))
    story.append(Spacer(1, 2.5 * cm))
    story.append(Paragraph(f"Target: <b>{target_name}</b>", s["cover_meta"]))
    story.append(Paragraph(
        f"Assessment Date: <b>{date.today().strftime('%B %d, %Y')}</b>",
        s["cover_meta"],
    ))
    story.append(Paragraph(f"Assessed By: <b>{tester}</b>", s["cover_meta"]))
    story.append(Paragraph(f"Total Findings: <b>{total}</b>", s["cover_meta"]))
    story.append(Paragraph("Classification: <b>CONFIDENTIAL</b>", s["cover_meta"]))
    story.append(PageBreak())
    return story


# ---------------------------------------------------------------------------
# Per-finding page
# ---------------------------------------------------------------------------

def _severity_badge_table(finding: Finding) -> Table:
    """Return a small coloured badge Table for the severity level."""
    sev_col  = _SEV_COLORS[finding.severity]
    txt_col  = _SEV_TEXT[finding.severity]
    badge_p  = Paragraph(
        finding.severity.value.upper(),
        ParagraphStyle("badge", fontName="Helvetica-Bold", fontSize=8,
                       textColor=txt_col, alignment=TA_CENTER),
    )
    badge = Table([[badge_p]], colWidths=[2.2 * cm])
    badge.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), sev_col),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
    ]))
    return badge


def _meta_table(finding: Finding, s: dict) -> Table:
    """Return a 2-column metadata table: CVSS score, vector, URL, category."""
    score_str = (
        f"{finding.cvss_score:.1f}" if finding.cvss_score > 0 else "N/A"
    )
    rows = [
        [Paragraph("<b>CVSS Base Score</b>", s["table_cell"]),
         Paragraph(score_str, s["table_cell"])],
        [Paragraph("<b>CVSS Vector</b>", s["table_cell"]),
         Paragraph(
             f'<font name="Courier" size="7">{finding.cvss_vector or "N/A"}</font>',
             s["table_cell"],
         )],
        [Paragraph("<b>URL</b>", s["table_cell"]),
         Paragraph(finding.url, s["table_cell"])],
        [Paragraph("<b>Category</b>", s["table_cell"]),
         Paragraph(finding.category.value, s["table_cell"])],
        [Paragraph("<b>Finding ID</b>", s["table_cell"]),
         Paragraph(finding.id, s["table_cell"])],
    ]
    tbl = Table(rows, colWidths=[3.5 * cm, 13.5 * cm])
    tbl.setStyle(TableStyle([
        ("FONTNAME",    (0, 0), (-1, -1), "Helvetica"),
        ("FONTSIZE",    (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [_LIGHT, _WHITE]),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ("GRID",          (0, 0), (-1, -1), 0.4, colors.HexColor("#DDDDDD")),
        ("VALIGN",        (0, 0), (-1, -1), "TOP"),
    ]))
    return tbl


def _finding_page(finding: Finding, index: int, total: int, s: dict) -> list:
    """Build the story elements for a single finding."""
    story = []

    # ---- Header strip ----
    badge   = _severity_badge_table(finding)
    counter = Paragraph(
        f"<font color='#999999'>Finding {index} of {total}</font>",
        ParagraphStyle("counter", fontName="Helvetica", fontSize=8,
                       alignment=TA_LEFT),
    )
    header_tbl = Table(
        [[badge, Paragraph(finding.title, s["finding_title"]), counter]],
        colWidths=[2.4 * cm, 12.6 * cm, 2 * cm],
    )
    header_tbl.setStyle(TableStyle([
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING",   (0, 0), (-1, -1), 0),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 0),
        ("TOPPADDING",    (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    story.append(header_tbl)
    story.append(HRFlowable(width="100%", thickness=1,
                            color=_SEV_COLORS[finding.severity], spaceAfter=6))

    # ---- Metadata ----
    story.append(_meta_table(finding, s))
    story.append(Spacer(1, 0.3 * cm))

    # ---- Description ----
    story.append(Paragraph("Description", s["h2"]))
    story.append(Paragraph(
        finding.description.replace("\n", "<br/>"), s["body"]
    ))

    # ---- Steps to reproduce ----
    if finding.steps_to_reproduce:
        story.append(Paragraph("Steps to Reproduce", s["h2"]))
        for i, step in enumerate(finding.steps_to_reproduce, 1):
            story.append(Paragraph(f"{i}. {step}", s["step"]))

    # ---- Evidence ----
    if finding.evidence:
        story.append(Paragraph("Evidence", s["h2"]))
        for ev in finding.evidence:
            truncated = ev if len(ev) <= _MAX_EVIDENCE_CHARS else (
                ev[:_MAX_EVIDENCE_CHARS] + "\n… [truncated — see full log]"
            )
            # Escape XML special chars for Preformatted
            safe = (truncated
                    .replace("&", "&amp;")
                    .replace("<", "&lt;")
                    .replace(">", "&gt;"))
            story.append(Preformatted(
                safe,
                ParagraphStyle("ev_pre", fontName="Courier", fontSize=7,
                               leading=10, backColor=_CODE,
                               leftIndent=6, rightIndent=6,
                               spaceBefore=2, spaceAfter=4,
                               textColor=colors.HexColor("#1A237E")),
            ))

    # ---- Screenshot ----
    if finding.screenshots:
        story.append(Paragraph("Screenshot Evidence", s["h2"]))
        for ss_path in finding.screenshots:
            if os.path.isfile(ss_path):
                img = Image(ss_path)
                # Scale to fit within max dimensions while preserving aspect ratio
                iw, ih = img.imageWidth, img.imageHeight
                if iw > 0 and ih > 0:
                    scale = min(
                        _SCREENSHOT_MAX_W / iw,
                        _SCREENSHOT_MAX_H / ih,
                        1.0,
                    )
                    img.drawWidth  = iw * scale
                    img.drawHeight = ih * scale
                story.append(img)
                story.append(Spacer(1, 0.2 * cm))
            else:
                story.append(Paragraph(
                    f"Screenshot not found: {ss_path}", s["body"]
                ))

    # ---- Remediation ----
    story.append(Paragraph("Remediation", s["h2"]))
    story.append(Paragraph(
        finding.remediation.replace("\n", "<br/>"), s["body"]
    ))

    # ---- References ----
    if finding.references:
        story.append(Paragraph("References", s["h2"]))
        for ref in finding.references:
            story.append(Paragraph(f"• {ref}", s["ref"]))

    story.append(PageBreak())
    return story


# ---------------------------------------------------------------------------
# Appendix
# ---------------------------------------------------------------------------

def _appendix(findings: List[Finding], s: dict) -> list:
    """
    Render an appendix page containing all raw evidence strings grouped by
    finding title, formatted as monospace code blocks.
    """
    story = []
    all_evidence = [f for f in findings if f.evidence]
    if not all_evidence:
        return story

    story.append(Paragraph("Appendix: Evidence Log", s["appendix_title"]))
    story.append(HRFlowable(width="100%", thickness=1, color=_ACCENT,
                            spaceAfter=8))
    story.append(Paragraph(
        "This appendix contains all raw HTTP request/response fragments and "
        "tool output captured as evidence during the assessment.",
        ParagraphStyle("app_body", fontName="Helvetica", fontSize=9,
                       textColor=_TEXT, leading=14, spaceAfter=8),
    ))

    for f in all_evidence:
        story.append(Paragraph(
            f"[{f.id}] {f.title}", s["appendix_sub"]
        ))
        for ev in f.evidence:
            truncated = ev if len(ev) <= _MAX_EVIDENCE_CHARS else (
                ev[:_MAX_EVIDENCE_CHARS] + "\n… [truncated]"
            )
            safe = (truncated
                    .replace("&", "&amp;")
                    .replace("<", "&lt;")
                    .replace(">", "&gt;"))
            story.append(Preformatted(
                safe,
                ParagraphStyle("app_pre", fontName="Courier", fontSize=7,
                               leading=10, backColor=_CODE,
                               leftIndent=6, rightIndent=6,
                               spaceBefore=2, spaceAfter=6,
                               textColor=colors.HexColor("#1A237E")),
            ))

    return story


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def build_technical_report(
    findings: List[Finding],
    target_name: Optional[str] = None,
    tester: str = "Security Suite (automated)",
    output_path: Optional[str] = None,
) -> str:
    """
    Generate the full technical detail PDF report.

    Args:
        findings: Deduplicated, scored list of Finding objects (sorted Critical→Info).
        target_name: Human-readable target name (defaults to TARGET_URL).
        tester: Name/identifier of the tester or tool.
        output_path: Absolute path for the output PDF.
                     Defaults to settings.REPORT_DIR/technical_report.pdf.

    Returns:
        Absolute path string of the generated PDF.
    """
    target_name = target_name or settings.TARGET_URL
    out = Path(output_path or settings.REPORT_DIR / "technical_report.pdf")

    s = _styles()
    doc = SimpleDocTemplate(
        str(out),
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=2.5 * cm,
        bottomMargin=2 * cm,
        title="Technical Report — Security Assessment",
        author=tester,
        subject=f"Security Assessment: {target_name}",
    )

    story = []
    story += _cover_page(target_name, tester, len(findings), s)

    for i, finding in enumerate(findings, 1):
        story += _finding_page(finding, i, len(findings), s)

    story += _appendix(findings, s)

    def _on_page(canvas, doc):
        if doc.page == 1:
            _cover_canvas(canvas, doc)
        else:
            _page_canvas(canvas, doc)

    doc.build(story, onFirstPage=_on_page, onLaterPages=_on_page)
    logger.info("Technical report saved: %s", out)
    return str(out)
