"""
CVSS v3.1 scorer and scan summary generator.

Responsibilities:
  1. Parse the CVSS vector stored on each Finding.
  2. Write the computed base score back to finding.cvss_score.
  3. Re-map finding.severity from the score using the canonical thresholds.
  4. Produce a ScanSummary with counts by severity/category and overall risk.

Score-to-severity thresholds (CVSS v3.1 spec):
  >= 9.0  → CRITICAL
  >= 7.0  → HIGH
  >= 4.0  → MEDIUM
  >= 0.1  → LOW
  == 0.0  → INFO
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import List

from core.finding import Category, Finding, Severity

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# ScanSummary
# ---------------------------------------------------------------------------

@dataclass
class ScanSummary:
    """
    Aggregate statistics for a completed scan.

    Attributes:
        total: Total number of deduplicated findings.
        by_severity: Finding count per Severity level.
        by_category: Finding count per Category.
        overall_risk: Highest severity level present (INFO when no findings).
        cvss_max: Highest CVSS base score across all scored findings.
        cvss_avg: Mean CVSS base score of findings that have a non-zero score.
    """

    total: int
    by_severity: dict[Severity, int]
    by_category: dict[Category, int]
    overall_risk: Severity
    cvss_max: float
    cvss_avg: float

    def __str__(self) -> str:
        lines = [
            f"Total findings : {self.total}",
            f"Overall risk   : {self.overall_risk.value}",
            f"CVSS max/avg   : {self.cvss_max:.1f} / {self.cvss_avg:.1f}",
            "By severity    :",
        ]
        for sev in (
            Severity.CRITICAL, Severity.HIGH,
            Severity.MEDIUM, Severity.LOW, Severity.INFO,
        ):
            count = self.by_severity.get(sev, 0)
            if count:
                lines.append(f"  {sev.value:<10} {count}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Score-to-severity mapping
# ---------------------------------------------------------------------------

def _score_to_severity(score: float) -> Severity:
    """Map a CVSS v3.1 base score to the canonical Severity label."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def score_findings(findings: List[Finding]) -> List[Finding]:
    """
    Parse each finding's CVSS vector, update cvss_score, and re-map severity.

    Findings with an empty or malformed cvss_vector are left unchanged
    (the originating module already set severity correctly for these).

    Args:
        findings: List of Finding objects to update in-place.

    Returns:
        The same list, with cvss_score and severity updated where possible.
    """
    # Import here to keep the module importable even if 'cvss' is not yet installed
    try:
        from cvss import CVSS3
        from cvss.exceptions import CVSS3MalformedError
    except ImportError:
        logger.error(
            "The 'cvss' package is not installed. "
            "Run: pip install cvss  — scores will not be computed."
        )
        return findings

    for finding in findings:
        vector = finding.cvss_vector.strip()
        if not vector:
            continue  # Info-only finding; leave score = 0.0 and severity as-is

        try:
            c = CVSS3(vector)
            score = float(c.base_score)
        except (CVSS3MalformedError, Exception) as exc:
            logger.warning(
                "Could not parse CVSS vector for finding '%s': %s — skipping score",
                finding.title, exc,
            )
            continue

        finding.cvss_score = score
        finding.severity = _score_to_severity(score)
        logger.debug(
            "Scored '%s': vector=%s score=%.1f severity=%s",
            finding.title, vector, score, finding.severity.value,
        )

    return findings


def summarise(findings: List[Finding]) -> ScanSummary:
    """
    Compute aggregate statistics from a (scored) list of findings.

    Call score_findings() before summarise() to ensure cvss_score is current.

    Args:
        findings: List of Finding objects.

    Returns:
        A ScanSummary dataclass populated with counts and risk metrics.
    """
    by_severity: dict[Severity, int] = {s: 0 for s in Severity}
    by_category: dict[Category, int] = {c: 0 for c in Category}
    scored_scores: list[float] = []
    overall_risk = Severity.INFO

    for finding in findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        by_category[finding.category] = by_category.get(finding.category, 0) + 1

        if finding.cvss_score > 0.0:
            scored_scores.append(finding.cvss_score)

        if finding.severity > overall_risk:
            overall_risk = finding.severity

    # Strip zero-count entries for cleaner output
    by_severity = {k: v for k, v in by_severity.items() if v > 0}
    by_category = {k: v for k, v in by_category.items() if v > 0}

    cvss_max = max(scored_scores, default=0.0)
    cvss_avg = sum(scored_scores) / len(scored_scores) if scored_scores else 0.0

    return ScanSummary(
        total=len(findings),
        by_severity=by_severity,
        by_category=by_category,
        overall_risk=overall_risk,
        cvss_max=cvss_max,
        cvss_avg=cvss_avg,
    )
