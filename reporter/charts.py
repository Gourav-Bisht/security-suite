"""
Matplotlib chart generation for PDF reports.

Produces:
  - Horizontal bar chart: finding count by severity (saved as PNG)
  - Pie chart: finding distribution by category (saved as PNG)

Both charts are saved to settings.REPORT_DIR and their absolute paths
are returned so the PDF builders can embed them.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import List

from config import settings
from core.finding import Category, Finding, Severity

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Colour palette (consistent across both chart types)
# ---------------------------------------------------------------------------

SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "#D32F2F",   # deep red
    Severity.HIGH:     "#F57C00",   # orange
    Severity.MEDIUM:   "#F9A825",   # amber
    Severity.LOW:      "#1976D2",   # blue
    Severity.INFO:     "#757575",   # grey
}

# 12-color qualitative palette for categories
_CATEGORY_PALETTE = [
    "#E53935", "#8E24AA", "#1E88E5", "#00ACC1",
    "#43A047", "#FFB300", "#F4511E", "#6D4C41",
    "#546E7A", "#D81B60", "#3949AB", "#00897B",
]


# ---------------------------------------------------------------------------
# Severity bar chart
# ---------------------------------------------------------------------------

def build_severity_chart(
    findings: List[Finding],
    filename: str = "severity_chart.png",
) -> str:
    """
    Render a horizontal bar chart of finding counts by severity.

    Order (top→bottom): Critical, High, Medium, Low, Info.
    Bars are coloured using SEVERITY_COLORS.

    Args:
        findings: List of Finding objects to summarise.
        filename: Output PNG filename (placed in settings.REPORT_DIR).

    Returns:
        Absolute path string of the saved PNG.
    """
    import matplotlib
    matplotlib.use("Agg")  # non-interactive backend — safe for headless environments
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches

    order = [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]
    counts = {s: 0 for s in order}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    labels = [s.value for s in order]
    values = [counts[s] for s in order]
    colors = [SEVERITY_COLORS[s] for s in order]

    fig, ax = plt.subplots(figsize=(7, 3.2))
    bars = ax.barh(labels, values, color=colors, edgecolor="white", height=0.55)

    # Annotate count on each bar
    for bar, val in zip(bars, values):
        if val > 0:
            ax.text(
                bar.get_width() + 0.05,
                bar.get_y() + bar.get_height() / 2,
                str(val),
                va="center", ha="left",
                fontsize=10, fontweight="bold",
                color="#333333",
            )

    ax.set_xlabel("Number of Findings", fontsize=10, color="#444444")
    ax.set_title("Findings by Severity", fontsize=13, fontweight="bold",
                 color="#222222", pad=12)
    ax.invert_yaxis()  # Critical at the top
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#cccccc")
    ax.spines["bottom"].set_color("#cccccc")
    ax.tick_params(axis="both", colors="#555555", labelsize=10)
    ax.set_xlim(0, max(values + [1]) * 1.2)
    ax.xaxis.set_major_locator(plt.MaxNLocator(integer=True))

    fig.tight_layout(pad=1.2)

    out_path = settings.REPORT_DIR / filename
    fig.savefig(str(out_path), dpi=150, bbox_inches="tight",
                facecolor="white", edgecolor="none")
    plt.close(fig)

    logger.info("Severity chart saved: %s", out_path)
    return str(out_path)


# ---------------------------------------------------------------------------
# Category pie chart
# ---------------------------------------------------------------------------

def build_category_chart(
    findings: List[Finding],
    filename: str = "category_chart.png",
) -> str:
    """
    Render a pie chart of finding distribution by category.

    Only categories with at least one finding are included.

    Args:
        findings: List of Finding objects to summarise.
        filename: Output PNG filename (placed in settings.REPORT_DIR).

    Returns:
        Absolute path string of the saved PNG.
    """
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    counts: dict[str, int] = {}
    for f in findings:
        label = f.category.value
        counts[label] = counts.get(label, 0) + 1

    if not counts:
        return _empty_chart(filename, "No findings to chart")

    labels = list(counts.keys())
    values = list(counts.values())
    colors = _CATEGORY_PALETTE[: len(labels)]

    fig, ax = plt.subplots(figsize=(7, 5))
    wedges, texts, autotexts = ax.pie(
        values,
        labels=None,
        colors=colors,
        autopct=lambda p: f"{p:.0f}%" if p >= 5 else "",
        startangle=140,
        wedgeprops={"edgecolor": "white", "linewidth": 1.5},
        pctdistance=0.82,
    )
    for at in autotexts:
        at.set_fontsize(8)
        at.set_color("white")
        at.set_fontweight("bold")

    ax.legend(
        wedges, labels,
        loc="lower center",
        bbox_to_anchor=(0.5, -0.28),
        ncol=2,
        fontsize=8,
        frameon=False,
    )
    ax.set_title("Findings by Category", fontsize=13, fontweight="bold",
                 color="#222222", pad=10)

    fig.tight_layout(pad=1.5)

    out_path = settings.REPORT_DIR / filename
    fig.savefig(str(out_path), dpi=150, bbox_inches="tight",
                facecolor="white", edgecolor="none")
    plt.close(fig)

    logger.info("Category chart saved: %s", out_path)
    return str(out_path)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _empty_chart(filename: str, message: str) -> str:
    """Save a blank placeholder chart when there is nothing to render."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(5, 2))
    ax.text(0.5, 0.5, message, ha="center", va="center",
            fontsize=11, color="#999999", transform=ax.transAxes)
    ax.axis("off")

    out_path = settings.REPORT_DIR / filename
    fig.savefig(str(out_path), dpi=100, bbox_inches="tight",
                facecolor="white")
    plt.close(fig)
    return str(out_path)
