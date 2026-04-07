"""
Functional session management tests.

Verifies that session cookies set by the application carry the correct
security attributes:
  - HttpOnly  — prevents JavaScript from reading the cookie
  - Secure    — transmit only over HTTPS
  - SameSite  — should be Strict or Lax (never None without Secure)

Tests are both pytest-runnable and importable by the aggregator.

pytest marks:
  @pytest.mark.functional  — run with: pytest -m functional
"""

from __future__ import annotations

import logging
from http.cookiejar import CookieJar
from typing import List, Optional

import pytest
import requests

from config import settings
from core.finding import Category, Finding, Severity
from core.http_client import HttpClient

logger = logging.getLogger(__name__)

# Paths
LOGIN_PATH = "/login"

# Common session cookie names — extend as needed for the target app
SESSION_COOKIE_NAMES = {
    "session", "sessionid", "sessid", "sid", "auth_token",
    "access_token", "JSESSIONID", "PHPSESSID", "ASP.NET_SessionId",
    "connect.sid", "csrftoken",
}


# ---------------------------------------------------------------------------
# Helper: extract Set-Cookie headers from a login response
# ---------------------------------------------------------------------------

def _login_and_get_set_cookie_headers(
    username: str, password: str
) -> list[dict]:
    """
    Perform a login POST and return a list of parsed Set-Cookie attribute dicts.

    Each dict has keys: name, value, httponly, secure, samesite, path, domain.
    Uses requests directly (not Selenium) so we can inspect raw response headers.
    """
    client = HttpClient()

    # Step 1: GET the login page to pick up any pre-login cookies / CSRF token
    client.get(LOGIN_PATH)

    # Step 2: POST credentials — follow redirects so the full cookie jar is populated
    resp = client.post(
        LOGIN_PATH,
        data={"username": username, "password": password},
        allow_redirects=True,
    )

    # Extract raw Set-Cookie headers from the response *history* + final response
    raw_responses: list[requests.Response] = list(resp.raw.history) + [resp.raw]
    cookies: list[dict] = []

    for r in raw_responses:
        # requests exposes multiple Set-Cookie values via .headers.getlist (or raw)
        set_cookie_values = r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw, "headers") else []

        # Fallback: iterate the response cookies object
        if not set_cookie_values:
            for cookie in r.cookies:
                cookies.append(_parse_requests_cookie(cookie))
            continue

        for raw_value in set_cookie_values:
            cookies.append(_parse_raw_set_cookie(raw_value))

    # De-duplicate by name (keep last occurrence, which reflects final server state)
    seen: dict[str, dict] = {}
    for c in cookies:
        seen[c["name"]] = c
    return list(seen.values())


def _parse_raw_set_cookie(header_value: str) -> dict:
    """
    Parse a raw Set-Cookie header string into a structured dict.

    E.g.:
      "sessionid=abc123; Path=/; HttpOnly; Secure; SameSite=Strict"
    """
    parts = [p.strip() for p in header_value.split(";")]
    name, _, value = parts[0].partition("=")
    attrs = {p.lower(): True for p in parts[1:] if "=" not in p}
    for p in parts[1:]:
        if "=" in p:
            k, _, v = p.partition("=")
            attrs[k.strip().lower()] = v.strip()

    return {
        "name": name.strip(),
        "value": value.strip(),
        "httponly": attrs.get("httponly", False) is True or "httponly" in attrs,
        "secure": attrs.get("secure", False) is True or "secure" in attrs,
        "samesite": str(attrs.get("samesite", "")).lower(),
        "path": attrs.get("path", "/"),
        "domain": attrs.get("domain", ""),
        "raw": header_value,
    }


def _parse_requests_cookie(cookie) -> dict:
    """Convert a requests.cookies.RequestsCookieJar entry to our dict format."""
    has_httponly = getattr(cookie, "has_nonstandard_attr", lambda _: False)("HttpOnly")
    return {
        "name": cookie.name,
        "value": cookie.value,
        "httponly": has_httponly,
        "secure": bool(cookie.secure),
        "samesite": "",
        "path": cookie.path or "/",
        "domain": cookie.domain or "",
        "raw": f"{cookie.name}={cookie.value}",
    }


def _is_session_cookie(name: str) -> bool:
    """Return True if the cookie name looks like a session identifier."""
    return name.lower() in {n.lower() for n in SESSION_COOKIE_NAMES}


# ---------------------------------------------------------------------------
# Core check functions
# ---------------------------------------------------------------------------

def check_cookie_httponly(findings: List[Finding]) -> List[Finding]:
    """
    Assert that session cookies carry the HttpOnly attribute.

    Without HttpOnly, client-side JavaScript can read the session token,
    making XSS attacks immediately session-hijacking capable.
    """
    cookies = _login_and_get_set_cookie_headers(
        settings.AUTH_USERNAME, settings.AUTH_PASSWORD
    )

    for cookie in cookies:
        if not _is_session_cookie(cookie["name"]):
            continue
        if not cookie["httponly"]:
            finding = Finding(
                title=f"Session cookie '{cookie['name']}' missing HttpOnly flag",
                category=Category.SESSION,
                severity=Severity.MEDIUM,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N",
                url=f"{settings.TARGET_URL}{LOGIN_PATH}",
                description=(
                    f"The session cookie '{cookie['name']}' is set without the "
                    f"HttpOnly attribute. Any injected JavaScript can read this "
                    f"cookie via document.cookie, enabling session hijacking if an "
                    f"XSS vulnerability is also present."
                ),
                remediation=(
                    "Add the HttpOnly attribute to all session cookies: "
                    "Set-Cookie: session=...; HttpOnly; Secure; SameSite=Strict"
                ),
                references=[
                    "https://owasp.org/www-community/HttpOnly",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
                ],
            )
            finding.add_evidence(f"Set-Cookie: {cookie['raw']}")
            finding.add_step(f"POST valid credentials to {settings.TARGET_URL}{LOGIN_PATH}")
            finding.add_step(f"Inspect Set-Cookie response header for '{cookie['name']}'")
            finding.add_step("Observe: HttpOnly attribute is absent")
            findings.append(finding)

    return findings


def check_cookie_secure(findings: List[Finding]) -> List[Finding]:
    """
    Assert that session cookies carry the Secure attribute.

    Without Secure the browser may transmit the cookie over plain HTTP,
    exposing it to network eavesdroppers.
    """
    cookies = _login_and_get_set_cookie_headers(
        settings.AUTH_USERNAME, settings.AUTH_PASSWORD
    )

    for cookie in cookies:
        if not _is_session_cookie(cookie["name"]):
            continue
        if not cookie["secure"]:
            finding = Finding(
                title=f"Session cookie '{cookie['name']}' missing Secure flag",
                category=Category.SESSION,
                severity=Severity.MEDIUM,
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                url=f"{settings.TARGET_URL}{LOGIN_PATH}",
                description=(
                    f"The session cookie '{cookie['name']}' is set without the "
                    f"Secure attribute. The browser will include this cookie in "
                    f"plain HTTP requests, allowing a network attacker to steal it."
                ),
                remediation=(
                    "Add the Secure attribute to all session cookies and enforce "
                    "HTTPS site-wide with HSTS."
                ),
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
                ],
            )
            finding.add_evidence(f"Set-Cookie: {cookie['raw']}")
            finding.add_step(f"POST valid credentials to {settings.TARGET_URL}{LOGIN_PATH}")
            finding.add_step(f"Inspect Set-Cookie header for '{cookie['name']}'")
            finding.add_step("Observe: Secure attribute is absent")
            findings.append(finding)

    return findings


def check_cookie_samesite(findings: List[Finding]) -> List[Finding]:
    """
    Assert that session cookies carry SameSite=Strict or SameSite=Lax.

    SameSite=None (or absent) allows cross-site requests to carry the cookie,
    facilitating CSRF attacks.
    """
    cookies = _login_and_get_set_cookie_headers(
        settings.AUTH_USERNAME, settings.AUTH_PASSWORD
    )

    for cookie in cookies:
        if not _is_session_cookie(cookie["name"]):
            continue

        samesite = cookie["samesite"].lower()
        if samesite not in ("strict", "lax"):
            severity = Severity.MEDIUM if samesite == "none" else Severity.LOW
            finding = Finding(
                title=(
                    f"Session cookie '{cookie['name']}' has weak SameSite value "
                    f"('{cookie['samesite'] or 'not set'}')"
                ),
                category=Category.SESSION,
                severity=severity,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                url=f"{settings.TARGET_URL}{LOGIN_PATH}",
                description=(
                    f"The session cookie '{cookie['name']}' has SameSite="
                    f"'{cookie['samesite'] or 'not set'}'. This allows the browser "
                    f"to attach the cookie to cross-site requests, weakening CSRF "
                    f"protections. Recommended value is SameSite=Strict."
                ),
                remediation=(
                    "Set SameSite=Strict on all session cookies. If cross-origin "
                    "requests are required (e.g. OAuth redirects) use SameSite=Lax "
                    "at minimum, never SameSite=None without a separate CSRF token."
                ),
                references=[
                    "https://owasp.org/www-community/SameSite",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
                ],
            )
            finding.add_evidence(f"Set-Cookie: {cookie['raw']}")
            finding.add_step(f"POST valid credentials to {settings.TARGET_URL}{LOGIN_PATH}")
            finding.add_step(f"Inspect Set-Cookie header for '{cookie['name']}'")
            finding.add_step(
                f"Observe: SameSite='{cookie['samesite'] or 'not set'}' — expected Strict"
            )
            findings.append(finding)

    return findings


# ---------------------------------------------------------------------------
# pytest entry points
# ---------------------------------------------------------------------------

@pytest.mark.functional
def test_session_cookie_httponly() -> None:
    """Session cookies must carry the HttpOnly flag."""
    findings: List[Finding] = []
    check_cookie_httponly(findings)
    failures = [f for f in findings if f.severity >= Severity.MEDIUM]
    assert not failures, f"HttpOnly missing: {[f.title for f in failures]}"


@pytest.mark.functional
def test_session_cookie_secure() -> None:
    """Session cookies must carry the Secure flag."""
    findings: List[Finding] = []
    check_cookie_secure(findings)
    failures = [f for f in findings if f.severity >= Severity.MEDIUM]
    assert not failures, f"Secure flag missing: {[f.title for f in failures]}"


@pytest.mark.functional
def test_session_cookie_samesite() -> None:
    """Session cookies must have SameSite=Strict or SameSite=Lax."""
    findings: List[Finding] = []
    check_cookie_samesite(findings)
    failures = [f for f in findings if f.severity >= Severity.MEDIUM]
    assert not failures, f"SameSite weak: {[f.title for f in failures]}"
