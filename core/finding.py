"""
Finding dataclass — the canonical unit of output for every test module.

Every security and functional check must produce zero or more Finding objects.
Findings are never printed; they are returned and collected by the aggregator.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class Severity(str, Enum):
    """Ordered severity levels mapped to CVSS v3.1 base score ranges."""

    CRITICAL = "Critical"   # CVSS >= 9.0
    HIGH = "High"           # CVSS >= 7.0
    MEDIUM = "Medium"       # CVSS >= 4.0
    LOW = "Low"             # CVSS >= 0.1
    INFO = "Info"           # CVSS  = 0.0  (no exploitability, observation only)

    def __lt__(self, other: "Severity") -> bool:
        return _SEVERITY_ORDER[self] < _SEVERITY_ORDER[other]

    def __le__(self, other: "Severity") -> bool:
        return _SEVERITY_ORDER[self] <= _SEVERITY_ORDER[other]


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Category(str, Enum):
    """OWASP-aligned finding categories."""

    INJECTION = "Injection"
    BROKEN_AUTH = "Broken Authentication"
    SENSITIVE_DATA = "Sensitive Data Exposure"
    XXE = "XML External Entities"
    BROKEN_ACCESS = "Broken Access Control"
    SECURITY_MISCONFIG = "Security Misconfiguration"
    XSS = "Cross-Site Scripting"
    INSECURE_DESERIALIZATION = "Insecure Deserialization"
    COMPONENTS = "Using Components with Known Vulnerabilities"
    LOGGING = "Insufficient Logging & Monitoring"
    CSRF = "Cross-Site Request Forgery"
    IDOR = "Insecure Direct Object Reference"
    HEADERS = "Security Headers"
    SESSION = "Session Management"
    RECON = "Reconnaissance / Information Disclosure"
    OTHER = "Other"


@dataclass
class Finding:
    """
    Represents a single security or functional finding discovered during assessment.

    Attributes:
        id: Unique identifier (auto-generated UUID4 short string if not supplied).
        title: Short, descriptive title (e.g. "Reflected XSS in search parameter").
        category: OWASP-aligned category from the Category enum.
        severity: Severity level from the Severity enum.
        cvss_vector: CVSS v3.1 vector string
                     (e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N").
                     Empty string for Info-only observations.
        cvss_score: Numeric base score (0.0–10.0); populated by scorer.py.
        url: The URL where the finding was observed.
        description: Human-readable explanation of the vulnerability.
        steps_to_reproduce: Ordered list of steps a tester can follow to reproduce.
        evidence: Raw evidence strings (HTTP snippets, DOM excerpts, error messages).
        screenshots: Absolute file paths to captured PNG screenshots.
        remediation: Concrete remediation guidance for developers.
        references: List of OWASP / CVE / RFC reference URLs.
    """

    title: str
    category: Category
    severity: Severity
    url: str
    description: str
    remediation: str

    # Auto-populated fields
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    cvss_vector: str = ""
    cvss_score: float = 0.0
    steps_to_reproduce: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    screenshots: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)

    # Optional tester notes (internal, not rendered in executive report)
    notes: Optional[str] = None

    def add_evidence(self, item: str) -> None:
        """Append a raw evidence string (request/response snippet, error text)."""
        self.evidence.append(item)

    def add_screenshot(self, path: str) -> None:
        """Append an absolute path to a screenshot PNG."""
        self.screenshots.append(path)

    def add_step(self, step: str) -> None:
        """Append a reproduction step (will be numbered in the report)."""
        self.steps_to_reproduce.append(step)

    def to_dict(self) -> dict:
        """Serialise to a plain dict for JSON export or logging."""
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category.value,
            "severity": self.severity.value,
            "cvss_vector": self.cvss_vector,
            "cvss_score": self.cvss_score,
            "url": self.url,
            "description": self.description,
            "steps_to_reproduce": self.steps_to_reproduce,
            "evidence": self.evidence,
            "screenshots": self.screenshots,
            "remediation": self.remediation,
            "references": self.references,
        }

    def __repr__(self) -> str:
        return (
            f"Finding(id={self.id!r}, severity={self.severity.value}, "
            f"title={self.title!r})"
        )
