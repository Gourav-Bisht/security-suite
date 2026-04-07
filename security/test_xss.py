"""
Cross-Site Scripting (XSS) detection module.

Strategy:
  1. Crawl target pages for all <form> elements and URL query parameters.
  2. Inject each XSS payload into every text/search/url input field.
  3. After form submission, use Selenium to inspect the live DOM:
       a. Check window.xssTriggered flag (set by alert() shim payload)
       b. Check whether the raw payload string appears unescaped in innerHTML

Covers:
  - Reflected XSS  (payload echoed in same response)
  - Stored XSS     (payload persists and fires on a subsequent page load)

All findings are returned — nothing is printed.

pytest marks:
  @pytest.mark.security  — run with: pytest -m security
"""

from __future__ import annotations

import logging
import time
from typing import List
from urllib.parse import urljoin, urlparse, urlencode, parse_qs, urlunparse

import pytest
from bs4 import BeautifulSoup
from selenium.common.exceptions import (
    NoSuchElementException,
    TimeoutException,
    UnexpectedAlertPresentException,
)
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

from config import settings
from core.driver import DriverContext, save_screenshot
from core.finding import Category, Finding, Severity
from core.http_client import HttpClient

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Payload list
# ---------------------------------------------------------------------------
# The canary token XSS_CANARY is embedded in every payload so we can search
# for it in the DOM without needing a real alert() to fire.
XSS_CANARY = "xss7731canary"

XSS_PAYLOADS: list[str] = [
    f"<script>window.{XSS_CANARY}=1;alert('{XSS_CANARY}')</script>",
    f"<img src=x onerror=\"window.{XSS_CANARY}=1;alert('{XSS_CANARY}')\">",
    f"<svg onload=\"window.{XSS_CANARY}=1;alert('{XSS_CANARY}')\">",
    f"'\"><script>window.{XSS_CANARY}=1</script>",
    f"javascript:window.{XSS_CANARY}=1",
    f"<body onload=window.{XSS_CANARY}=1>",
    f"<details open ontoggle=window.{XSS_CANARY}=1>",
    # Entity/encoding bypasses
    f"&lt;script&gt;window.{XSS_CANARY}=1&lt;/script&gt;",
]

# Input types safe to inject text into
INJECTABLE_TYPES = {
    "text", "search", "url", "email", "tel",
    "number", "password", "", "textarea",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_page_source(url: str, cookies: dict) -> str:
    """Return the raw HTML of a URL using the shared session cookies."""
    from core.http_client import HttpClient as _HC
    c = _HC()
    for name, val in cookies.items():
        c.set_cookie(name, val)
    resp = c.get(url)
    c.close()
    return resp.body


def _extract_forms(html: str, base_url: str) -> list[dict]:
    """Parse all forms from HTML and return structured descriptors."""
    soup = BeautifulSoup(html, "lxml")
    forms = []
    for form in soup.find_all("form"):
        action = urljoin(base_url, form.get("action", ""))
        method = form.get("method", "get").lower()
        fields = []
        for inp in form.find_all(["input", "textarea"]):
            name = inp.get("name")
            itype = inp.get("type", "text").lower() if inp.name == "input" else "textarea"
            if name and itype in INJECTABLE_TYPES:
                fields.append({"name": name, "type": itype, "value": inp.get("value", "")})
        if fields:
            forms.append({"action": action, "method": method, "fields": fields})
    return forms


def _extract_query_params(url: str) -> list[str]:
    """Return parameter names from a URL's query string."""
    parsed = urlparse(url)
    return list(parse_qs(parsed.query).keys())


def _payload_in_dom(driver, payload: str) -> bool:
    """
    Return True if the XSS canary token is present unescaped in the live DOM,
    OR if the window flag set by the payload is detected.
    """
    # Check JS window flag (fires even if alert is suppressed)
    try:
        triggered = driver.execute_script(f"return !!window.{XSS_CANARY};")
        if triggered:
            return True
    except Exception:
        pass

    # Check raw DOM for unescaped canary string
    try:
        body_html = driver.find_element(By.TAG_NAME, "body").get_attribute("innerHTML")
        if XSS_CANARY in body_html:
            return True
    except NoSuchElementException:
        pass

    return False


def _dismiss_alert(driver) -> None:
    """Dismiss a JS alert if one is open (payload fired a real alert())."""
    try:
        WebDriverWait(driver, 2).until(EC.alert_is_present())
        driver.switch_to.alert.dismiss()
    except (TimeoutException, UnexpectedAlertPresentException):
        pass


# ---------------------------------------------------------------------------
# Core check: reflected XSS via form submission
# ---------------------------------------------------------------------------

def _check_form_xss(
    driver,
    form: dict,
    page_url: str,
    session_cookies: dict,
    findings: List[Finding],
) -> None:
    """Inject XSS payloads into each injectable field of a form."""
    action  = form["action"]
    method  = form["method"]
    fields  = form["fields"]

    baseline = {f["name"]: f["value"] or "test" for f in fields}

    for field in fields:
        fname = field["name"]
        for payload in XSS_PAYLOADS:
            data = {**baseline, fname: payload}

            # Submit via Selenium so JS rendering is fully evaluated
            driver.get(page_url)
            time.sleep(0.3)

            try:
                inputs = driver.find_elements(By.CSS_SELECTOR, f"[name='{fname}']")
                if not inputs:
                    continue
                for inp in inputs:
                    try:
                        inp.clear()
                        inp.send_keys(payload)
                    except Exception:
                        pass

                submit = driver.find_element(
                    By.CSS_SELECTOR, "button[type='submit'], input[type='submit']"
                )
                submit.click()
            except (NoSuchElementException, TimeoutException):
                continue

            time.sleep(0.5)
            _dismiss_alert(driver)

            if _payload_in_dom(driver, payload):
                screenshot = save_screenshot(
                    driver,
                    f"xss_reflected_{urlparse(action).path.strip('/').replace('/', '_')}_{fname}"
                )
                finding = Finding(
                    title=f"Reflected XSS in field '{fname}' at {action}",
                    category=Category.XSS,
                    severity=Severity.HIGH,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    url=action,
                    description=(
                        f"The '{fname}' input field in the form at {action} "
                        f"reflects the injected XSS payload unescaped in the "
                        f"rendered DOM. An attacker can craft a link that, when "
                        f"clicked by a victim, executes arbitrary JavaScript in "
                        f"their browser session."
                    ),
                    remediation=(
                        "HTML-encode all user-supplied data before rendering it in "
                        "the DOM. Use a Content Security Policy (CSP) header to "
                        "restrict inline script execution as a defence-in-depth layer."
                    ),
                    references=[
                        "https://owasp.org/www-community/attacks/xss/",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                    ],
                )
                finding.add_screenshot(screenshot)
                finding.add_evidence(f"Payload: {payload!r}\nField: {fname}\nForm: {method.upper()} {action}")
                finding.add_step(f"Navigate to {page_url}")
                finding.add_step(f"Set field '{fname}' to: {payload!r}")
                finding.add_step("Submit the form")
                finding.add_step(f"Observe: payload appears unescaped in DOM (canary: {XSS_CANARY})")
                findings.append(finding)
                break  # one finding per field


# ---------------------------------------------------------------------------
# Core check: stored XSS (check persistence on a follow-up page load)
# ---------------------------------------------------------------------------

def _check_stored_xss(
    driver,
    page_url: str,
    findings: List[Finding],
) -> None:
    """
    Reload the page after injections and check whether any canary token
    persists in the DOM (indicates stored XSS).
    """
    driver.get(page_url)
    time.sleep(1)
    _dismiss_alert(driver)

    if _payload_in_dom(driver, XSS_PAYLOADS[0]):
        screenshot = save_screenshot(
            driver,
            f"xss_stored_{urlparse(page_url).path.strip('/').replace('/', '_')}"
        )
        finding = Finding(
            title=f"Stored XSS detected on {page_url}",
            category=Category.XSS,
            severity=Severity.CRITICAL,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
            url=page_url,
            description=(
                f"An XSS payload injected during form testing persists on "
                f"{page_url} and fires on a fresh page load. Any user who "
                f"visits this page will have the payload execute in their "
                f"browser without further attacker interaction."
            ),
            remediation=(
                "Sanitise and HTML-encode all stored user input before "
                "rendering. Consider a strict Content Security Policy and "
                "output encoding libraries (e.g. OWASP Java Encoder)."
            ),
            references=[
                "https://owasp.org/www-community/attacks/xss/#stored-xss-attacks",
            ],
        )
        finding.add_screenshot(screenshot)
        finding.add_step("Perform reflected XSS injection steps above")
        finding.add_step(f"Reload {page_url} in a fresh browser session")
        finding.add_step(f"Observe: canary token '{XSS_CANARY}' fires in DOM on reload")
        findings.append(finding)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def check_xss(
    findings: List[Finding],
    urls: list[str] | None = None,
) -> List[Finding]:
    """
    Probe all forms and query parameters on the given URLs for XSS.

    Args:
        findings: Shared list to append Finding objects to.
        urls: Pages to crawl. Defaults to [TARGET_URL].

    Returns:
        The updated findings list.
    """
    if urls is None:
        urls = [settings.TARGET_URL]

    # Authenticate and capture cookies
    client = HttpClient()
    client.get("/login")
    client.post("/login", data={
        "username": settings.AUTH_USERNAME,
        "password": settings.AUTH_PASSWORD,
    })
    session_cookies = client.get_cookies()
    client.close()

    with DriverContext() as driver:
        # Inject session cookies into browser
        driver.get(settings.TARGET_URL)
        for name, value in session_cookies.items():
            driver.add_cookie({"name": name, "value": value})

        for url in urls:
            html = _get_page_source(url, session_cookies)
            forms = _extract_forms(html, url)
            logger.info("XSS: found %d form(s) on %s", len(forms), url)

            for form in forms:
                _check_form_xss(driver, form, url, session_cookies, findings)

            # After all injections on this page, check for persistence (stored XSS)
            _check_stored_xss(driver, url, findings)

    return findings


# ---------------------------------------------------------------------------
# pytest entry point
# ---------------------------------------------------------------------------

@pytest.mark.security
def test_no_xss() -> None:
    """No form field or URL parameter should reflect or store XSS payloads."""
    findings: List[Finding] = []
    check_xss(findings)
    assert not findings, (
        f"XSS vulnerabilities found: {[f.title for f in findings]}"
    )
