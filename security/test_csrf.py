"""
Cross-Site Request Forgery (CSRF) detection module.

Strategy:
  1. Crawl all pages for HTML forms that use POST / PUT / DELETE / PATCH
     (i.e. state-changing methods).
  2. Strip any CSRF token fields from the form data.
  3. Replay the request from a clean session (no origin/referer headers).
  4. Flag as vulnerable if the server responds with 2xx without redirecting
     back to the login page or returning a 4xx CSRF error.

A form is considered CSRF-protected if it contains a field whose name matches
CSRF_TOKEN_NAMES, or if the server rejects the tokenless replay with 4xx.

All findings are returned — nothing is printed.

pytest marks:
  @pytest.mark.security  — run with: pytest -m security
"""

from __future__ import annotations

import logging
from typing import List
from urllib.parse import urljoin, urlparse

import pytest
import requests
from bs4 import BeautifulSoup

from config import settings
from core.finding import Category, Finding, Severity
from core.http_client import HttpClient

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Field name patterns that indicate a CSRF token is present in the form
CSRF_TOKEN_NAMES: set[str] = {
    "csrf_token", "csrftoken", "_csrf", "csrf", "csrf_field",
    "_token", "authenticity_token", "__requestverificationtoken",
    "xsrf_token", "_csrf_token", "csrfmiddlewaretoken",
}

# HTTP methods that change server state
STATE_CHANGING_METHODS = {"post", "put", "delete", "patch"}

# A server response that contains these strings is likely a CSRF rejection
CSRF_REJECTION_PATTERNS: list[str] = [
    "csrf", "forbidden", "invalid token", "token mismatch",
    "security token", "session expired",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fetch_html(url: str, cookies: dict) -> str:
    try:
        resp = requests.get(
            url, cookies=cookies, timeout=settings.HTTP_TIMEOUT,
            verify=False, allow_redirects=True,
        )
        return resp.text
    except requests.RequestException as exc:
        logger.warning("Could not fetch %s: %s", url, exc)
        return ""


def _extract_state_changing_forms(html: str, base_url: str) -> list[dict]:
    """
    Return form descriptors for forms that use state-changing HTTP methods.

    Each descriptor:
      action, method, fields [{name, type, value}], has_csrf_field (bool)
    """
    soup = BeautifulSoup(html, "lxml")
    forms = []

    for form in soup.find_all("form"):
        method = form.get("method", "get").lower()
        if method not in STATE_CHANGING_METHODS:
            continue

        action = urljoin(base_url, form.get("action", ""))
        fields = []
        has_csrf = False

        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name", "")
            if not name:
                continue
            itype = inp.get("type", "text").lower()
            value = inp.get("value", "test_value")

            if name.lower() in CSRF_TOKEN_NAMES:
                has_csrf = True
                # Do NOT include the CSRF token in our replayed request

            fields.append({
                "name": name,
                "type": itype,
                "value": value,
                "is_csrf": name.lower() in CSRF_TOKEN_NAMES,
            })

        forms.append({
            "action": action,
            "method": method,
            "fields": fields,
            "has_csrf_field": has_csrf,
        })

    return forms


def _is_csrf_rejection(resp_body: str, status: int) -> bool:
    """Return True if the response looks like a CSRF-token rejection."""
    if status in (403, 419, 422):
        return True
    body_lower = resp_body.lower()
    return any(p in body_lower for p in CSRF_REJECTION_PATTERNS)


def _is_redirect_to_login(final_url: str) -> bool:
    return "login" in final_url.lower() or "signin" in final_url.lower()


# ---------------------------------------------------------------------------
# Core check function
# ---------------------------------------------------------------------------

def check_csrf(
    findings: List[Finding],
    urls: list[str] | None = None,
) -> List[Finding]:
    """
    Probe all state-changing forms for CSRF protection.

    Args:
        findings: Shared list to append Finding objects to.
        urls: Pages to crawl. Defaults to [TARGET_URL].

    Returns:
        The updated findings list.
    """
    if urls is None:
        urls = [settings.TARGET_URL]

    # Authenticated session (to reach forms behind login)
    auth_client = HttpClient()
    auth_client.get("/login")
    auth_client.post("/login", data={
        "username": settings.AUTH_USERNAME,
        "password": settings.AUTH_PASSWORD,
    })
    auth_cookies = auth_client.get_cookies()
    auth_client.close()

    seen: set[str] = set()

    for url in urls:
        html = _fetch_html(url, auth_cookies)
        forms = _extract_state_changing_forms(html, url)
        logger.info("CSRF: found %d state-changing form(s) on %s", len(forms), url)

        for form in forms:
            action = form["action"]
            method = form["method"]
            dedup_key = f"{method}::{action}"
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            # Build payload WITHOUT any CSRF token field
            data = {
                f["name"]: f["value"]
                for f in form["fields"]
                if not f["is_csrf"]
                and f["type"] not in ("submit", "button", "image", "reset")
            }

            # Replay from a session that shares auth cookies but sends no
            # Referer or Origin header (cross-site simulation)
            try:
                if method == "post":
                    resp = requests.post(
                        action,
                        data=data,
                        cookies=auth_cookies,
                        headers={"Referer": "", "Origin": ""},
                        timeout=settings.HTTP_TIMEOUT,
                        verify=False,
                        allow_redirects=True,
                    )
                else:
                    resp = requests.request(
                        method.upper(),
                        action,
                        data=data,
                        cookies=auth_cookies,
                        headers={"Referer": "", "Origin": ""},
                        timeout=settings.HTTP_TIMEOUT,
                        verify=False,
                        allow_redirects=True,
                    )
            except requests.RequestException as exc:
                logger.warning("CSRF replay failed for %s: %s", action, exc)
                continue

            rejected = _is_csrf_rejection(resp.text, resp.status_code)
            login_redirect = _is_redirect_to_login(resp.url)

            if not rejected and not login_redirect and resp.status_code < 400:
                severity = Severity.HIGH if form["has_csrf_field"] else Severity.HIGH
                detail = (
                    "The form contained a CSRF token field but the server accepted "
                    "the request even when the token was omitted."
                    if form["has_csrf_field"]
                    else "The form had no CSRF token field and the server accepted "
                    "the token-less request."
                )

                finding = Finding(
                    title=f"CSRF: state-changing form accepted request without token at {action}",
                    category=Category.CSRF,
                    severity=severity,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
                    url=action,
                    description=(
                        f"A {method.upper()} request to {action} was accepted "
                        f"(HTTP {resp.status_code}) without a valid CSRF token "
                        f"and without a Referer or Origin header. {detail} "
                        f"An attacker can host a forged page that causes an "
                        f"authenticated victim to perform unintended actions."
                    ),
                    remediation=(
                        "Implement the Synchronizer Token Pattern: generate a "
                        "per-session CSRF token, embed it as a hidden field in "
                        "every state-changing form, and validate it server-side. "
                        "Alternatively, use the Double Submit Cookie pattern or "
                        "rely on SameSite=Strict cookies as a second defence layer."
                    ),
                    references=[
                        "https://owasp.org/www-community/attacks/csrf",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
                    ],
                )
                finding.add_evidence(
                    f"{method.upper()} {action}\n"
                    f"Payload (no token): {data}\n"
                    f"Response status: {resp.status_code}\n"
                    f"Final URL: {resp.url}"
                )
                finding.add_step(f"Log in as '{settings.AUTH_USERNAME}'")
                finding.add_step(f"Locate the form that POSTs to {action}")
                finding.add_step("Remove the CSRF token field from the request")
                finding.add_step("Clear Referer and Origin headers")
                finding.add_step("Replay the request")
                finding.add_step(f"Observe: server responds {resp.status_code} (request accepted)")
                findings.append(finding)

    return findings


# ---------------------------------------------------------------------------
# pytest entry point
# ---------------------------------------------------------------------------

@pytest.mark.security
def test_no_csrf() -> None:
    """All state-changing forms must validate a CSRF token."""
    findings: List[Finding] = []
    check_csrf(findings)
    assert not findings, (
        f"CSRF vulnerabilities found: {[f.title for f in findings]}"
    )
