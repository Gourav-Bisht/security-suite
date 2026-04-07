"""
Security HTTP response headers check module.

Verifies the presence and correctness of the following headers on GET /:
  - Content-Security-Policy
  - Strict-Transport-Security
  - X-Frame-Options
  - X-Content-Type-Options
  - Referrer-Policy
  - Permissions-Policy

Each header has an expected minimum value; deviations produce a Finding at
the appropriate severity level.

All findings are returned — nothing is printed.

pytest marks:
  @pytest.mark.security  — run with: pytest -m security
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Callable, List, Optional

import pytest

from config import settings
from core.finding import Category, Finding, Severity
from core.http_client import HttpClient

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Header rule definitions
# ---------------------------------------------------------------------------

@dataclass
class HeaderRule:
    """Specification for a single expected security header."""

    header: str                          # canonical header name (case-insensitive match)
    severity_if_missing: Severity        # severity when the header is absent entirely
    severity_if_weak: Severity           # severity when the header is present but misconfigured
    check_value: Optional[Callable[[str], Optional[str]]]  # returns error msg or None
    description_missing: str             # human-readable impact when absent
    remediation: str
    references: list[str] = field(default_factory=list)


def _check_csp(value: str) -> Optional[str]:
    """Return an error string if CSP looks dangerously weak, else None."""
    v = value.lower()
    if "unsafe-inline" in v and "nonce-" not in v and "hash-" not in v:
        return "CSP contains 'unsafe-inline' without a nonce/hash — inline scripts are permitted"
    if "unsafe-eval" in v:
        return "CSP contains 'unsafe-eval' — dynamic code execution is permitted"
    if "*" == v.strip() or "default-src *" in v:
        return "CSP allows loading resources from any origin ('*')"
    return None


def _check_hsts(value: str) -> Optional[str]:
    """Return an error string if HSTS max-age is too short."""
    lower = value.lower()
    match = None
    import re
    m = re.search(r"max-age=(\d+)", lower)
    if not m:
        return "HSTS header missing max-age directive"
    max_age = int(m.group(1))
    if max_age < 31536000:  # 1 year minimum
        return f"HSTS max-age={max_age} is less than 31536000 (1 year)"
    return None


def _check_x_frame_options(value: str) -> Optional[str]:
    v = value.upper().strip()
    if v not in ("DENY", "SAMEORIGIN"):
        return f"X-Frame-Options value '{value}' is not DENY or SAMEORIGIN"
    return None


def _check_x_content_type(value: str) -> Optional[str]:
    if value.strip().lower() != "nosniff":
        return f"X-Content-Type-Options value '{value}' should be 'nosniff'"
    return None


def _check_referrer_policy(value: str) -> Optional[str]:
    safe_values = {
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }
    if value.lower().strip() not in safe_values:
        return f"Referrer-Policy value '{value}' is not a recommended safe value"
    return None


def _check_permissions_policy(value: str) -> Optional[str]:
    # Any non-empty value is acceptable — the presence itself is what we enforce
    if not value.strip():
        return "Permissions-Policy header is empty"
    return None


HEADER_RULES: list[HeaderRule] = [
    HeaderRule(
        header="Content-Security-Policy",
        severity_if_missing=Severity.HIGH,
        severity_if_weak=Severity.MEDIUM,
        check_value=_check_csp,
        description_missing=(
            "No Content-Security-Policy header is set. Without CSP, "
            "the browser has no restrictions on which scripts, styles, "
            "or resources can execute, making XSS exploitation trivial."
        ),
        remediation=(
            "Define a strict CSP: Content-Security-Policy: "
            "default-src 'self'; script-src 'self' 'nonce-<random>'; "
            "object-src 'none'; base-uri 'self'."
        ),
        references=[
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
            "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
        ],
    ),
    HeaderRule(
        header="Strict-Transport-Security",
        severity_if_missing=Severity.HIGH,
        severity_if_weak=Severity.MEDIUM,
        check_value=_check_hsts,
        description_missing=(
            "No Strict-Transport-Security (HSTS) header is set. "
            "Browsers may downgrade HTTPS connections to HTTP, "
            "enabling man-in-the-middle attacks and cookie theft."
        ),
        remediation=(
            "Add: Strict-Transport-Security: max-age=31536000; "
            "includeSubDomains; preload"
        ),
        references=[
            "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
        ],
    ),
    HeaderRule(
        header="X-Frame-Options",
        severity_if_missing=Severity.MEDIUM,
        severity_if_weak=Severity.LOW,
        check_value=_check_x_frame_options,
        description_missing=(
            "No X-Frame-Options header is set. The application can be "
            "embedded in an iframe on an attacker-controlled page, "
            "enabling clickjacking attacks."
        ),
        remediation=(
            "Add: X-Frame-Options: DENY  (or SAMEORIGIN if framing is "
            "required by the same domain). Supplement with "
            "Content-Security-Policy: frame-ancestors 'none'."
        ),
        references=[
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
            "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
        ],
    ),
    HeaderRule(
        header="X-Content-Type-Options",
        severity_if_missing=Severity.MEDIUM,
        severity_if_weak=Severity.LOW,
        check_value=_check_x_content_type,
        description_missing=(
            "No X-Content-Type-Options header is set. Older browsers "
            "may MIME-sniff responses, allowing attacker-uploaded files "
            "to be interpreted as executable scripts."
        ),
        remediation="Add: X-Content-Type-Options: nosniff",
        references=[
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
        ],
    ),
    HeaderRule(
        header="Referrer-Policy",
        severity_if_missing=Severity.LOW,
        severity_if_weak=Severity.LOW,
        check_value=_check_referrer_policy,
        description_missing=(
            "No Referrer-Policy header is set. The browser may include "
            "the full URL (including query parameters) of internal pages "
            "in the Referer header sent to third-party servers."
        ),
        remediation=(
            "Add: Referrer-Policy: strict-origin-when-cross-origin  "
            "(or 'no-referrer' for maximum privacy)"
        ),
        references=[
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
        ],
    ),
    HeaderRule(
        header="Permissions-Policy",
        severity_if_missing=Severity.LOW,
        severity_if_weak=Severity.INFO,
        check_value=_check_permissions_policy,
        description_missing=(
            "No Permissions-Policy header is set. Browser features such "
            "as camera, microphone, and geolocation are unrestricted for "
            "the application and any embedded third-party frames."
        ),
        remediation=(
            "Add: Permissions-Policy: camera=(), microphone=(), "
            "geolocation=(), payment=()"
        ),
        references=[
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
        ],
    ),
]


# ---------------------------------------------------------------------------
# Core check function
# ---------------------------------------------------------------------------

def check_security_headers(
    findings: List[Finding],
    url: Optional[str] = None,
) -> List[Finding]:
    """
    Fetch the target root URL and evaluate all security response headers.

    Args:
        findings: Shared list to append Finding objects to.
        url: URL to check. Defaults to settings.TARGET_URL.

    Returns:
        The updated findings list.
    """
    target = url or settings.TARGET_URL
    client = HttpClient()
    resp = client.get(target, allow_redirects=True)
    client.close()

    headers = resp.headers  # CaseInsensitiveDict

    logger.info(
        "Headers check on %s — received %d response headers",
        target, len(headers),
    )

    for rule in HEADER_RULES:
        value = headers.get(rule.header, "").strip()
        present = bool(value)

        if not present:
            finding = Finding(
                title=f"Missing security header: {rule.header}",
                category=Category.HEADERS,
                severity=rule.severity_if_missing,
                cvss_vector=_cvss_for_severity(rule.severity_if_missing),
                url=resp.url,
                description=rule.description_missing,
                remediation=rule.remediation,
                references=rule.references,
            )
            finding.add_evidence(
                f"GET {resp.url}\n"
                f"HTTP {resp.status}\n"
                f"Header '{rule.header}' not present in response"
            )
            finding.add_step(f"Send GET {resp.url}")
            finding.add_step(f"Inspect response headers for '{rule.header}'")
            finding.add_step("Observe: header is absent")
            findings.append(finding)

        elif rule.check_value is not None:
            error_msg = rule.check_value(value)
            if error_msg:
                finding = Finding(
                    title=f"Weak {rule.header} configuration: {error_msg}",
                    category=Category.HEADERS,
                    severity=rule.severity_if_weak,
                    cvss_vector=_cvss_for_severity(rule.severity_if_weak),
                    url=resp.url,
                    description=(
                        f"The {rule.header} header is present but misconfigured. "
                        f"{error_msg}."
                    ),
                    remediation=rule.remediation,
                    references=rule.references,
                )
                finding.add_evidence(
                    f"GET {resp.url}\n"
                    f"HTTP {resp.status}\n"
                    f"{rule.header}: {value}"
                )
                finding.add_step(f"Send GET {resp.url}")
                finding.add_step(f"Inspect the {rule.header} header value")
                finding.add_step(f"Observe: {error_msg}")
                findings.append(finding)
        else:
            logger.debug("Header '%s' OK: %s", rule.header, value)

    return findings


def _cvss_for_severity(severity: Severity) -> str:
    """Return a representative CVSS vector for a severity level."""
    return {
        Severity.CRITICAL: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        Severity.HIGH:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N",
        Severity.MEDIUM:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        Severity.LOW:      "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        Severity.INFO:     "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N",
    }.get(severity, "")


# ---------------------------------------------------------------------------
# pytest entry point
# ---------------------------------------------------------------------------

@pytest.mark.security
def test_security_headers_present() -> None:
    """All required security headers must be present and correctly configured."""
    findings: List[Finding] = []
    check_security_headers(findings)

    high_or_above = [
        f for f in findings if f.severity in (Severity.HIGH, Severity.CRITICAL)
    ]
    assert not high_or_above, (
        f"Critical/High header findings: {[f.title for f in high_or_above]}"
    )


@pytest.mark.security
def test_no_weak_headers() -> None:
    """Security headers that are present must carry safe values."""
    findings: List[Finding] = []
    check_security_headers(findings)

    medium_or_above = [
        f for f in findings if f.severity >= Severity.MEDIUM
    ]
    assert not medium_or_above, (
        f"Weak header configurations: {[f.title for f in medium_or_above]}"
    )
