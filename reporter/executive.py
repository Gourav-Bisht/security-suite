"""
Executive summary PDF report generator.

Audience: C-suite / non-technical stakeholders.

Pages:
  1. Cover page — target, date, tester, overall risk badge
  2. Executive summary — plain-English risk narrative + severity bar chart
  3. Top findings table — title, severity badge, one-line impact (up to 5)
  4. Recommendations — prioritised action items grouped by severity

Output: {REPORT_DIR}/executive_report.pdf
"""

from __future__ import annotations

import logging
import os
from datetime import date
from pathlib import Path
from typing import List, Optional

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    HRFlowable,
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from aggregator.scorer import ScanSummary
from config import settings
from core.finding import Finding, Severity
from reporter.charts import build_category_chart, build_severity_chart

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Brand colours
# ---------------------------------------------------------------------------

_DARK    = colors.HexColor("#1A1A2E")
_ACCENT  = colors.HexColor("#E94560")
_LIGHT   = colors.HexColor("#F5F5F5")
_WHITE   = colors.white
_GREY    = colors.HexColor("#757575")
_TEXT    = colors.HexColor("#333333")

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


# ---------------------------------------------------------------------------
# Style helpers
# ---------------------------------------------------------------------------

def _styles() -> dict:
    base = getSampleStyleSheet()
    return {
        "cover_title": ParagraphStyle(
            "cover_title",
            fontName="Helvetica-Bold",
            fontSize=28,
            textColor=_WHITE,
            alignment=TA_CENTER,
            leading=34,
        ),
        "cover_sub": ParagraphStyle(
            "cover_sub",
            fontName="Helvetica",
            fontSize=13,
            textColor=colors.HexColor("#CCCCCC"),
            alignment=TA_CENTER,
            leading=18,
        ),
        "cover_meta": ParagraphStyle(
            "cover_meta",
            fontName="Helvetica",
            fontSize=10,
            textColor=colors.HexColor("#AAAAAA"),
            alignment=TA_CENTER,
            leading=15,
        ),
        "h1": ParagraphStyle(
            "exec_h1",
            fontName="Helvetica-Bold",
            fontSize=16,
            textColor=_DARK,
            spaceBefore=14,
            spaceAfter=6,
        ),
        "h2": ParagraphStyle(
            "exec_h2",
            fontName="Helvetica-Bold",
            fontSize=12,
            textColor=_DARK,
            spaceBefore=10,
            spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "exec_body",
            fontName="Helvetica",
            fontSize=10,
            textColor=_TEXT,
            leading=15,
            spaceAfter=6,
        ),
        "table_header": ParagraphStyle(
            "exec_th",
            fontName="Helvetica-Bold",
            fontSize=9,
            textColor=_WHITE,
            alignment=TA_LEFT,
        ),
        "table_cell": ParagraphStyle(
            "exec_td",
            fontName="Helvetica",
            fontSize=9,
            textColor=_TEXT,
            leading=13,
        ),
        "recommendation": ParagraphStyle(
            "exec_rec",
            fontName="Helvetica",
            fontSize=10,
            textColor=_TEXT,
            leading=14,
            leftIndent=12,
            spaceAfter=4,
        ),
    }


# ---------------------------------------------------------------------------
# Risk narrative helpers
# ---------------------------------------------------------------------------

_RISK_NARRATIVES: dict[Severity, str] = {
    Severity.CRITICAL: (
        "The assessment identified <b>critical vulnerabilities</b> that present an "
        "immediate and severe risk to the application and its users. Exploitation "
        "requires little to no skill and can result in full system compromise, data "
        "breach, or complete service disruption. <b>Immediate remediation is required "
        "before the application is accessible to users.</b>"
    ),
    Severity.HIGH: (
        "The assessment identified <b>high-severity vulnerabilities</b> that can be "
        "exploited by a motivated attacker to compromise user accounts, access "
        "sensitive data, or manipulate application behaviour. "
        "<b>Remediation should be prioritised within the current development sprint.</b>"
    ),
    Severity.MEDIUM: (
        "The assessment identified <b>medium-severity findings</b> that increase the "
        "attack surface or weaken the application's security posture. While not "
        "immediately exploitable in isolation, they can be chained with other "
        "weaknesses to produce significant impact. "
        "<b>Remediation is recommended within 30 days.</b>"
    ),
    Severity.LOW: (
        "The assessment identified only <b>low-severity and informational findings</b>. "
        "The application demonstrates reasonable security hygiene. The issues found "
        "represent defence-in-depth improvements rather than urgent vulnerabilities. "
        "<b>Address these findings in the next maintenance window.</b>"
    ),
    Severity.INFO: (
        "The assessment did not identify any exploitable vulnerabilities. "
        "The application meets baseline security requirements for the tested scope. "
        "Continue applying secure development practices and schedule regular re-assessments."
    ),
}


def _risk_narrative(overall_risk: Severity) -> str:
    return _RISK_NARRATIVES.get(overall_risk, _RISK_NARRATIVES[Severity.INFO])


def _one_line_impact(finding: Finding) -> str:
    """Produce a ≤120-char impact summary from the finding description."""
    desc = finding.description.replace("\n", " ").strip()
    if len(desc) <= 120:
        return desc
    # Trim at last space before 120 chars
    trimmed = desc[:117]
    cut = trimmed.rfind(" ")
    return (trimmed[:cut] if cut > 80 else trimmed) + "…"


# ---------------------------------------------------------------------------
# Page canvas callbacks
# ---------------------------------------------------------------------------

def _cover_canvas(canvas, doc):
    """Draw the dark cover background."""
    canvas.saveState()
    canvas.setFillColor(_DARK)
    canvas.rect(0, 0, A4[0], A4[1], fill=1, stroke=0)
    # Accent strip at bottom
    canvas.setFillColor(_ACCENT)
    canvas.rect(0, 0, A4[0], 8 * mm, fill=1, stroke=0)
    canvas.restoreState()


def _page_canvas(canvas, doc):
    """Draw header/footer on body pages."""
    w, h = A4
    canvas.saveState()

    # Top rule
    canvas.setStrokeColor(_ACCENT)
    canvas.setLineWidth(1.5)
    canvas.line(2 * cm, h - 1.5 * cm, w - 2 * cm, h - 1.5 * cm)

    # Header text
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(_GREY)
    canvas.drawString(2 * cm, h - 1.2 * cm, "CONFIDENTIAL – Security Assessment")
    canvas.drawRightString(w - 2 * cm, h - 1.2 * cm,
                           f"Executive Summary  ·  {date.today().isoformat()}")

    # Bottom rule + page number
    canvas.setStrokeColor(colors.HexColor("#DDDDDD"))
    canvas.setLineWidth(0.5)
    canvas.line(2 * cm, 1.5 * cm, w - 2 * cm, 1.5 * cm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(_GREY)
    canvas.drawCentredString(w / 2, 1.0 * cm, f"Page {doc.page}")

    canvas.restoreState()


# ---------------------------------------------------------------------------
# Content builders
# ---------------------------------------------------------------------------

def _cover_page(
    target_name: str,
    tester: str,
    overall_risk: Severity,
    s: dict,
) -> list:
    story = []
    story.append(Spacer(1, 6 * cm))
    story.append(Paragraph("Web Application", s["cover_sub"]))
    story.append(Paragraph("Security Assessment", s["cover_title"]))
    story.append(Spacer(1, 0.6 * cm))
    story.append(Paragraph("Executive Summary", s["cover_sub"]))
    story.append(Spacer(1, 2.5 * cm))

    # Overall risk badge as a mini table
    risk_color = _SEV_COLORS[overall_risk]
    risk_text_color = _SEV_TEXT[overall_risk]
    badge_data = [[Paragraph(
        f"<font color='#{_hex(risk_text_color)}'>Overall Risk: "
        f"<b>{overall_risk.value.upper()}</b></font>",
        ParagraphStyle("badge", fontName="Helvetica-Bold", fontSize=14,
                       alignment=TA_CENTER, textColor=risk_text_color),
    )]]
    badge = Table(badge_data, colWidths=[8 * cm])
    badge.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), risk_color),
        ("ALIGN",      (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("ROUNDEDCORNERS", [4]),
    ]))

    # Centre badge
    wrapper = Table([[badge]], colWidths=[A4[0] - 4 * cm])
    wrapper.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    story.append(wrapper)

    story.append(Spacer(1, 3 * cm))
    story.append(Paragraph(f"Target: <b>{target_name}</b>", s["cover_meta"]))
    story.append(Paragraph(f"Assessment Date: <b>{date.today().strftime('%B %d, %Y')}</b>", s["cover_meta"]))
    story.append(Paragraph(f"Assessed By: <b>{tester}</b>", s["cover_meta"]))
    story.append(Paragraph("Classification: <b>CONFIDENTIAL</b>", s["cover_meta"]))
    story.append(PageBreak())
    return story


def _executive_summary_page(
    summary: ScanSummary,
    severity_chart_path: str,
    s: dict,
) -> list:
    story = []
    story.append(Paragraph("Executive Summary", s["h1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=_ACCENT,
                            spaceAfter=8))

    # Risk narrative
    story.append(Paragraph("Risk Overview", s["h2"]))
    story.append(Paragraph(_risk_narrative(summary.overall_risk), s["body"]))
    story.append(Spacer(1, 0.4 * cm))

    # Key metrics table
    story.append(Paragraph("Key Metrics", s["h2"]))
    metrics = [
        ["Total Findings",    str(summary.total)],
        ["Overall Risk",      summary.overall_risk.value],
        ["Highest CVSS Score", f"{summary.cvss_max:.1f} / 10.0"],
        ["Average CVSS Score", f"{summary.cvss_avg:.1f} / 10.0"],
    ]
    # Add severity breakdown
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        count = summary.by_severity.get(sev, 0)
        if count or sev in (Severity.CRITICAL, Severity.HIGH):
            metrics.append([f"  {sev.value}", str(count)])

    metric_table = Table(metrics, colWidths=[7 * cm, 4 * cm])
    metric_table.setStyle(TableStyle([
        ("FONTNAME",    (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME",    (1, 0), (1, -1), "Helvetica"),
        ("FONTSIZE",    (0, 0), (-1, -1), 10),
        ("TEXTCOLOR",   (0, 0), (-1, -1), _TEXT),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [_LIGHT, _WHITE]),
        ("TOPPADDING",    (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
        ("GRID",          (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
    ]))
    story.append(metric_table)
    story.append(Spacer(1, 0.6 * cm))

    # Severity bar chart
    if os.path.isfile(severity_chart_path):
        story.append(Paragraph("Finding Distribution", s["h2"]))
        story.append(Image(severity_chart_path, width=14 * cm, height=6.5 * cm))

    story.append(PageBreak())
    return story


def _top_findings_table(findings: List[Finding], s: dict) -> list:
    story = []
    story.append(Paragraph("Top Findings", s["h1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=_ACCENT,
                            spaceAfter=8))
    story.append(Paragraph(
        "The following findings represent the highest-risk issues identified "
        "during the assessment and should be addressed as a priority.",
        s["body"],
    ))
    story.append(Spacer(1, 0.3 * cm))

    top5 = findings[:5]
    if not top5:
        story.append(Paragraph("No findings were identified during this assessment.", s["body"]))
        return story

    col_widths = [1.8 * cm, 8 * cm, 7.2 * cm]
    header = [
        Paragraph("Severity", s["table_header"]),
        Paragraph("Title", s["table_header"]),
        Paragraph("Impact", s["table_header"]),
    ]
    rows = [header]

    for f in top5:
        sev_color   = _SEV_COLORS[f.severity]
        sev_txt_col = _SEV_TEXT[f.severity]
        badge = Table(
            [[Paragraph(
                f.severity.value,
                ParagraphStyle("sev_badge", fontName="Helvetica-Bold",
                               fontSize=7, textColor=sev_txt_col,
                               alignment=TA_CENTER),
            )]],
            colWidths=[1.5 * cm],
        )
        badge.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, -1), sev_color),
            ("TOPPADDING",    (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ]))
        rows.append([
            badge,
            Paragraph(f.title, s["table_cell"]),
            Paragraph(_one_line_impact(f), s["table_cell"]),
        ])

    tbl = Table(rows, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(TableStyle([
        # Header row
        ("BACKGROUND",  (0, 0), (-1, 0), _DARK),
        ("FONTNAME",    (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",    (0, 0), (-1, 0), 9),
        ("TEXTCOLOR",   (0, 0), (-1, 0), _WHITE),
        ("TOPPADDING",    (0, 0), (-1, 0), 7),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 7),
        # Data rows
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_WHITE, _LIGHT]),
        ("FONTNAME",    (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE",    (0, 1), (-1, -1), 9),
        ("TOPPADDING",    (0, 1), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 6),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("GRID",          (0, 0), (-1, -1), 0.5, colors.HexColor("#DDDDDD")),
    ]))
    story.append(tbl)
    story.append(PageBreak())
    return story


def _recommendations_page(findings: List[Finding], s: dict) -> list:
    story = []
    story.append(Paragraph("Recommendations", s["h1"]))
    story.append(HRFlowable(width="100%", thickness=1, color=_ACCENT,
                            spaceAfter=8))
    story.append(Paragraph(
        "The following remediation actions are listed in priority order. "
        "Critical and High findings should be addressed before the application "
        "is released to production.",
        s["body"],
    ))
    story.append(Spacer(1, 0.3 * cm))

    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        sev_findings = [f for f in findings if f.severity == sev]
        if not sev_findings:
            continue

        story.append(Paragraph(f"{sev.value} Priority", s["h2"]))
        for i, f in enumerate(sev_findings, 1):
            story.append(Paragraph(
                f"<b>{i}. {f.title}</b> — {f.remediation}",
                s["recommendation"],
            ))
        story.append(Spacer(1, 0.3 * cm))

    return story


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def build_executive_report(
    findings: List[Finding],
    summary: ScanSummary,
    target_name: Optional[str] = None,
    tester: str = "Security Suite (automated)",
    output_path: Optional[str] = None,
) -> str:
    """
    Generate the executive summary PDF.

    Args:
        findings: Deduplicated, scored list of Finding objects (sorted Critical→Info).
        summary: ScanSummary from aggregator.scorer.summarise().
        target_name: Human-readable name of the target (defaults to TARGET_URL).
        tester: Name/identifier of the tester or tool.
        output_path: Absolute path for the output PDF.
                     Defaults to settings.REPORT_DIR/executive_report.pdf.

    Returns:
        Absolute path string of the generated PDF.
    """
    target_name = target_name or settings.TARGET_URL
    out = Path(output_path or settings.REPORT_DIR / "executive_report.pdf")

    severity_chart = build_severity_chart(findings)

    s = _styles()
    doc = SimpleDocTemplate(
        str(out),
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=2.5 * cm,
        bottomMargin=2 * cm,
        title="Executive Summary — Security Assessment",
        author=tester,
        subject=f"Security Assessment: {target_name}",
    )

    story = []
    story += _cover_page(target_name, tester, summary.overall_risk, s)
    story += _executive_summary_page(summary, severity_chart, s)
    story += _top_findings_table(findings, s)
    story += _recommendations_page(findings, s)

    def _on_page(canvas, doc):
        if doc.page == 1:
            _cover_canvas(canvas, doc)
        else:
            _page_canvas(canvas, doc)

    doc.build(story, onFirstPage=_on_page, onLaterPages=_on_page)
    logger.info("Executive report saved: %s", out)
    return str(out)


# ---------------------------------------------------------------------------
# Internal colour helper
# ---------------------------------------------------------------------------

def _hex(color) -> str:
    """Return a 6-char hex string from a ReportLab color (no leading #)."""
    try:
        return "{:02X}{:02X}{:02X}".format(
            int(color.red * 255),
            int(color.green * 255),
            int(color.blue * 255),
        )
    except Exception:
        return "FFFFFF"
