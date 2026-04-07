"""
SQL Injection detection module.

Strategy:
  1. Crawl the target for all HTML <form> elements via BeautifulSoup.
  2. For each form, submit each field with a payload from SQLI_PAYLOADS while
     keeping all other fields at benign defaults.
  3. Flag the form if the response body contains a known SQL error keyword OR
     the round-trip time exceeds settings.SQLI_TIME_THRESHOLD_SECONDS
     (time-based blind injection signal).

All findings are returned — nothing is printed.

pytest marks:
  @pytest.mark.security  — run with: pytest -m security
"""

from __future__ import annotations

import logging
import time
from typing import List
from urllib.parse import urljoin, urlparse

import pytest
import requests
from bs4 import BeautifulSoup

from config import settings
from core.driver import DriverContext, save_screenshot
from core.finding import Category, Finding, Severity
from core.http_client import HttpClient

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Payload list — deliberately minimal, enough to trigger verbose error messages
# ---------------------------------------------------------------------------
SQLI_PAYLOADS: list[str] = [
    "'",
    "''",
    "`",
    "\"",
    "\\",
    "' OR '1'='1",
    "' OR '1'='1' --",
    "' OR 1=1 --",
    "\" OR \"1\"=\"1",
    "\" OR 1=1 --",
    "' OR 1=1#",
    "admin'--",
    "1; SELECT SLEEP(5)--",
    "1; WAITFOR DELAY '0:0:5'--",
    "' AND SLEEP(5)--",
    "1 OR SLEEP(5)=0 LIMIT 1--",
]

# SQL error substrings that indicate the payload reached the database layer
SQL_ERROR_PATTERNS: list[str] = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sql syntax",
    "sqlexception",
    "syntax error",
    "pg_query",
    "ora-01756",
    "ora-00933",
    "microsoft ole db provider for sql server",
    "odbc sql server driver",
    "invalid query",
    "sqlite_error",
    "sqlite3.operationalerror",
    "unterminated string literal",
    "division by zero",
    "supplied argument is not a valid mysql",
]


def _get_forms(url: str, session_cookies: dict) -> list[dict]:
    """
    Fetch a page and return a list of form descriptors:
      {action, method, fields: [{name, type, value}]}
    """
    try:
        resp = requests.get(
            url, cookies=session_cookies,
            timeout=settings.HTTP_TIMEOUT, verify=False
        )
    except requests.RequestException as exc:
        logger.warning("Could not fetch %s: %s", url, exc)
        return []

    soup = BeautifulSoup(resp.text, "lxml")
    forms = []

    for form in soup.find_all("form"):
        action = form.get("action", "")
        method = form.get("method", "get").lower()
        full_action = urljoin(url, action) if action else url

        fields = []
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            fields.append({
                "name": name,
                "type": inp.get("type", "text").lower(),
                "value": inp.get("value", "test"),
            })

        forms.append({"action": full_action, "method": method, "fields": fields})

    return forms


def _submit_form(
    action: str,
    method: str,
    data: dict,
    session_cookies: dict,
) -> tuple[str, float]:
    """Submit a form and return (response_body_lower, elapsed_seconds)."""
    try:
        start = time.monotonic()
        if method == "post":
            resp = requests.post(
                action, data=data, cookies=session_cookies,
                timeout=settings.HTTP_TIMEOUT + 10, verify=False,
                allow_redirects=True,
            )
        else:
            resp = requests.get(
                action, params=data, cookies=session_cookies,
                timeout=settings.HTTP_TIMEOUT + 10, verify=False,
                allow_redirects=True,
            )
        elapsed = time.monotonic() - start
        return resp.text.lower(), elapsed
    except requests.Timeout:
        # A timeout itself is evidence of time-based SQLi
        elapsed = settings.SQLI_TIME_THRESHOLD_SECONDS + 1
        return "", elapsed
    except requests.RequestException as exc:
        logger.warning("Form submission error: %s", exc)
        return "", 0.0


# ---------------------------------------------------------------------------
# Core check function
# ---------------------------------------------------------------------------

def check_sqli(
    findings: List[Finding],
    urls: list[str] | None = None,
) -> List[Finding]:
    """
    Probe all discovered forms on each URL for SQL injection.

    Args:
        findings: Shared list to append Finding objects to.
        urls: Pages to crawl for forms. Defaults to [TARGET_URL].

    Returns:
        The updated findings list.
    """
    if urls is None:
        urls = [settings.TARGET_URL]

    # Obtain a session cookie by logging in
    client = HttpClient()
    client.get("/login")
    client.post("/login", data={
        "username": settings.AUTH_USERNAME,
        "password": settings.AUTH_PASSWORD,
    })
    session_cookies = client.get_cookies()
    client.close()

    seen: set[str] = set()  # deduplicate by (action, field_name)

    for url in urls:
        forms = _get_forms(url, session_cookies)
        logger.info("Found %d form(s) on %s", len(forms), url)

        for form in forms:
            action  = form["action"]
            method  = form["method"]
            fields  = form["fields"]

            # Build a baseline data dict with benign values
            baseline: dict[str, str] = {
                f["name"]: f["value"] or "test" for f in fields
                if f["type"] not in ("submit", "button", "image", "reset")
            }

            for field in fields:
                fname = field["name"]
                if field["type"] in ("submit", "button", "image", "reset", "hidden"):
                    continue

                dedup_key = f"{action}::{fname}"
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                for payload in SQLI_PAYLOADS:
                    data = {**baseline, fname: payload}
                    body, elapsed = _submit_form(action, method, data, session_cookies)

                    # Detection 1: error-based
                    matched_pattern = next(
                        (p for p in SQL_ERROR_PATTERNS if p in body), None
                    )
                    # Detection 2: time-based
                    time_based = elapsed >= settings.SQLI_TIME_THRESHOLD_SECONDS

                    if matched_pattern or time_based:
                        technique = (
                            "error-based" if matched_pattern else "time-based blind"
                        )

                        with DriverContext() as driver:
                            driver.get(url)
                            screenshot = save_screenshot(
                                driver,
                                f"sqli_{urlparse(action).path.strip('/').replace('/', '_')}_{fname}"
                            )

                        finding = Finding(
                            title=f"SQL Injection ({technique}) in field '{fname}' at {action}",
                            category=Category.INJECTION,
                            severity=Severity.CRITICAL,
                            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            url=action,
                            description=(
                                f"The '{fname}' field in the form at {action} "
                                f"({method.upper()}) appears vulnerable to {technique} "
                                f"SQL injection. "
                                + (
                                    f"The response contained the SQL error pattern: "
                                    f"'{matched_pattern}'."
                                    if matched_pattern
                                    else f"The response took {elapsed:.1f}s, exceeding "
                                    f"the {settings.SQLI_TIME_THRESHOLD_SECONDS}s threshold."
                                )
                            ),
                            remediation=(
                                "Use parameterised queries / prepared statements for all "
                                "database interactions. Never concatenate user input into "
                                "SQL strings. Apply an ORM or query builder that enforces "
                                "separation of code and data."
                            ),
                            references=[
                                "https://owasp.org/www-community/attacks/SQL_Injection",
                                "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                            ],
                        )
                        finding.add_screenshot(screenshot)
                        finding.add_evidence(
                            f"Payload: {payload!r}\n"
                            f"Field: {fname}\n"
                            f"Form action: {method.upper()} {action}\n"
                            + (f"Matched pattern: {matched_pattern!r}" if matched_pattern
                               else f"Response time: {elapsed:.2f}s")
                        )
                        finding.add_step(f"Navigate to {url}")
                        finding.add_step(f"Locate the form that submits to {action}")
                        finding.add_step(f"Set field '{fname}' to: {payload!r}")
                        finding.add_step("Submit the form")
                        finding.add_step(
                            f"Observe: {'SQL error in response' if matched_pattern else f'response delayed {elapsed:.1f}s'}"
                        )
                        findings.append(finding)
                        break  # one finding per field is sufficient

    return findings


# ---------------------------------------------------------------------------
# pytest entry point
# ---------------------------------------------------------------------------

@pytest.mark.security
def test_no_sqli() -> None:
    """No form field on the target should be vulnerable to SQL injection."""
    findings: List[Finding] = []
    check_sqli(findings)
    assert not findings, (
        f"SQL injection detected: {[f.title for f in findings]}"
    )
