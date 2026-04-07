"""
Security misconfiguration detection module.

Probes a comprehensive list of common sensitive paths and flags any that
return a non-404 response. Categories covered:

  - Admin panels and management interfaces
  - Database administration tools
  - Version control exposure (.git, .svn, .hg)
  - Backup and archive files
  - Server status / diagnostics pages
  - Cloud metadata endpoints
  - Configuration and credential files
  - Directory listing indicators

All findings are returned — nothing is printed.

pytest marks:
  @pytest.mark.security  — run with: pytest -m security
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import List, Optional

import pytest

from config import settings
from core.finding import Category, Finding, Severity
from core.http_client import HttpClient

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Path inventory
# ---------------------------------------------------------------------------

@dataclass
class ProbeTarget:
    """A single path to probe with its associated risk metadata."""
    path: str
    label: str
    severity: Severity
    cvss_vector: str
    description: str
    remediation: str
    references: list[str] = field(default_factory=list)


PROBE_TARGETS: list[ProbeTarget] = [
    # --- Admin panels ---
    ProbeTarget(
        path="/admin",
        label="Admin panel exposed",
        severity=Severity.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        description="The /admin path is accessible without authentication, exposing the administrative interface.",
        remediation="Restrict /admin to authorised IPs or require MFA. Return 403 for all unauthenticated requests.",
        references=["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
    ),
    ProbeTarget(
        path="/admin/",
        label="Admin panel exposed (trailing slash)",
        severity=Severity.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        description="The /admin/ path (trailing slash) is accessible, potentially bypassing path-based access controls.",
        remediation="Normalise URL paths server-side and enforce access control on both /admin and /admin/.",
        references=["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
    ),
    ProbeTarget(
        path="/admin/login",
        label="Admin login page exposed",
        severity=Severity.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        description="The admin login endpoint is publicly accessible, providing a brute-force surface.",
        remediation="Restrict the admin login page to trusted IP ranges.",
        references=[],
    ),
    ProbeTarget(
        path="/administrator",
        label="Administrator panel exposed",
        severity=Severity.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        description="The /administrator path is accessible.",
        remediation="Restrict to authorised IPs and require strong authentication.",
        references=[],
    ),
    ProbeTarget(
        path="/wp-admin",
        label="WordPress admin panel exposed",
        severity=Severity.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        description="WordPress admin interface is exposed at /wp-admin.",
        remediation="Restrict /wp-admin to trusted IPs; enable 2FA for all admin accounts.",
        references=[],
    ),
    ProbeTarget(
        path="/phpmyadmin",
        label="phpMyAdmin exposed",
        severity=Severity.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        description="phpMyAdmin database management interface is accessible. This provides full database access to anyone who can authenticate.",
        remediation="Remove phpMyAdmin from production. If required, restrict to localhost or VPN only.",
        references=["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
    ),
    ProbeTarget(
        path="/phpmyadmin/",
        label="phpMyAdmin exposed (trailing slash)",
        severity=Severity.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        description="phpMyAdmin is accessible via /phpmyadmin/.",
        remediation="Remove phpMyAdmin from production environments.",
        references=[],
    ),
    # --- VCS exposure ---
    ProbeTarget(
        path="/.git/HEAD",
        label="Git repository exposed",
        severity=Severity.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        description="The .git directory is publicly accessible. An attacker can reconstruct the full source code, including credentials committed to history.",
        remediation="Block access to /.git in web server config (e.g. Nginx: location ~ /\\.git { deny all; }).",
        references=["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
    ),
    ProbeTarget(
        path="/.git/config",
        label="Git config file exposed",
        severity=Severity.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        description="The .git/config file is accessible, revealing remote repository URLs and potentially credentials.",
        remediation="Block all /.git/* paths at the web server level.",
        references=[],
    ),
    ProbeTarget(
        path="/.svn/entries",
        label="SVN repository exposed",
        severity=Severity.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        description="The .svn directory is publicly accessible, potentially exposing source code.",
        remediation="Block access to /.svn in web server configuration.",
        references=[],
    ),
    # --- Backup and archive files ---
    ProbeTarget(
        path="/backup.zip",
        label="Backup archive exposed",
        severity=Severity.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        description="A backup archive is publicly downloadable. It may contain source code, configuration files, and credentials.",
        remediation="Store backups outside the web root. Restrict access with authentication and IP allowlisting.",
        references=[],
    ),
    ProbeTarget(
        path="/backup.sql",
        label="Database backup exposed",
        severity=Severity.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        description="A SQL database dump is publicly accessible.",
        remediation="Never store database backups in the web root.",
        references=[],
    ),
    ProbeTarget(
        path="/dump.sql",
        label="Database dump exposed",
        severity=Severity.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        description="A SQL dump file is publicly accessible.",
        remediation="Remove all database dump files from the web root immediately.",
        references=[],
    ),
    ProbeTarget(
        path="/www.zip",
        label="Web root archive exposed",
        severity=Severity.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        description="A web root archive is publicly downloadable.",
        remediation="Remove all archive files from the web root.",
        references=[],
    ),
    # --- Server diagnostics ---
    ProbeTarget(
        path="/server-status",
        label="Apache server-status exposed",
        severity=Severity.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        description="Apache mod_status is publicly accessible, exposing server activity, worker status, and internal URLs.",
        remediation="Restrict /server-status to localhost: Allow from 127.0.0.1.",
        references=["https://httpd.apache.org/docs/current/mod/mod_status.html"],
    ),
    ProbeTarget(
        path="/server-info",
        label="Apache server-info exposed",
        severity=Severity.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        description="Apache mod_info is publicly accessible, exposing server configuration details.",
        remediation="Restrict /server-info to localhost or remove mod_info.",
        references=[],
    ),
    ProbeTarget(
        path="/.env",
        label="Environment file exposed",
        severity=Severity.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        description="The .env file is publicly accessible and likely contains database credentials, API keys, and other secrets.",
        remediation="Block access to .env files at the web server level and rotate all credentials immediately.",
        references=[],
    ),
    ProbeTarget(
        path="/.env.production",
        label="Production environment file exposed",
        severity=Severity.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        description="The .env.production file is publicly accessible.",
        remediation="Block all .env* files at the web server level.",
        references=[],
    ),
    ProbeTarget(
        path="/config.php",
        label="PHP config file exposed",
        severity=Severity.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        description="A PHP configuration file is directly accessible, potentially exposing database credentials.",
        remediation="Store configuration files outside the web root or deny direct HTTP access.",
        references=[],
    ),
    ProbeTarget(
        path="/config.yml",
        label="YAML config file exposed",
        severity=Severity.HIGH,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        description="A YAML configuration file is directly accessible.",
        remediation="Store configuration files outside the web root.",
        references=[],
    ),
    # --- Cloud metadata ---
    ProbeTarget(
        path="/latest/meta-data/",
        label="AWS EC2 metadata endpoint exposed",
        severity=Severity.CRITICAL,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        description="AWS EC2 instance metadata is reachable. An SSRF vulnerability could be used to steal IAM credentials.",
        remediation="Enable IMDSv2 and block 169.254.169.254 at the application firewall level.",
        references=["https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html"],
    ),
    # --- Directory listing ---
    ProbeTarget(
        path="/uploads/",
        label="Uploads directory listing",
        severity=Severity.MEDIUM,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        description="The uploads directory listing is enabled, exposing all uploaded file names and paths.",
        remediation="Disable directory listing (e.g. Options -Indexes in Apache, autoindex off in Nginx).",
        references=[],
    ),
    ProbeTarget(
        path="/static/",
        label="Static assets directory listing",
        severity=Severity.LOW,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        description="Directory listing is enabled for /static/, revealing file structure.",
        remediation="Disable directory listing on all web-served directories.",
        references=[],
    ),
    # --- Error pages / debug ---
    ProbeTarget(
        path="/trace",
        label="HTTP TRACE method enabled",
        severity=Severity.LOW,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        description="The TRACE HTTP method is enabled, potentially allowing Cross-Site Tracing (XST) attacks.",
        remediation="Disable the TRACE method in web server configuration.",
        references=[],
    ),
]

# Responses matching these keywords in body indicate directory listing
DIRECTORY_LISTING_INDICATORS = [
    "index of /",
    "parent directory",
    "directory listing",
]


# ---------------------------------------------------------------------------
# Core check function
# ---------------------------------------------------------------------------

def check_misconfig(
    findings: List[Finding],
    base_url: Optional[str] = None,
) -> List[Finding]:
    """
    Probe all paths in PROBE_TARGETS and flag non-404 responses.

    Args:
        findings: Shared list to append Finding objects to.
        base_url: Base URL to prepend paths to. Defaults to settings.TARGET_URL.

    Returns:
        The updated findings list.
    """
    target = (base_url or settings.TARGET_URL).rstrip("/")
    client = HttpClient(base_url=target)

    for probe in PROBE_TARGETS:
        try:
            resp = client.get(probe.path, allow_redirects=False)
        except Exception as exc:
            logger.warning("Error probing %s%s: %s", target, probe.path, exc)
            continue

        full_url = f"{target}{probe.path}"
        logger.debug("Probe %s → HTTP %d", full_url, resp.status)

        # A 404 means not found — no finding
        if resp.status == 404:
            continue

        # 301/302 redirecting to login is not a finding
        if resp.status in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location", "")
            if "login" in location.lower() or "signin" in location.lower():
                continue

        # Check for directory listing in body (even on 200 responses)
        body_lower = resp.body.lower() if resp.body else ""
        is_dir_listing = any(kw in body_lower for kw in DIRECTORY_LISTING_INDICATORS)

        # Elevate severity for directory listings
        severity = probe.severity
        description = probe.description
        if is_dir_listing:
            if severity < Severity.MEDIUM:
                severity = Severity.MEDIUM
            description += " Directory listing is active on this path."

        finding = Finding(
            title=f"{probe.label} ({probe.path} → HTTP {resp.status})",
            category=Category.SECURITY_MISCONFIG,
            severity=severity,
            cvss_vector=probe.cvss_vector,
            url=full_url,
            description=description,
            remediation=probe.remediation,
            references=probe.references + [
                "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"
            ],
        )
        finding.add_evidence(
            f"GET {full_url}\n"
            f"HTTP {resp.status}\n"
            f"Response size: {len(resp.body)} bytes\n"
            + (f"Response preview: {resp.body[:300]!r}" if resp.body else "")
        )
        finding.add_step(f"Send GET {full_url} (no authentication)")
        finding.add_step(f"Observe: HTTP {resp.status} (not 404)")
        if is_dir_listing:
            finding.add_step("Observe: response contains directory listing HTML")
        findings.append(finding)

    client.close()
    return findings


# ---------------------------------------------------------------------------
# pytest entry point
# ---------------------------------------------------------------------------

@pytest.mark.security
def test_no_sensitive_paths_exposed() -> None:
    """No sensitive admin/backup/config paths should return non-404 responses."""
    findings: List[Finding] = []
    check_misconfig(findings)

    high_or_above = [
        f for f in findings
        if f.severity in (Severity.HIGH, Severity.CRITICAL)
    ]
    assert not high_or_above, (
        f"Sensitive paths exposed: {[f.title for f in high_or_above]}"
    )


@pytest.mark.security
def test_no_medium_misconfig() -> None:
    """No medium-severity misconfigurations should be present."""
    findings: List[Finding] = []
    check_misconfig(findings)

    medium_or_above = [
        f for f in findings if f.severity >= Severity.MEDIUM
    ]
    assert not medium_or_above, (
        f"Misconfiguration findings: {[f.title for f in medium_or_above]}"
    )
