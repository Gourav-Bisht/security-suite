"""
Functional access-control (RBAC) tests.

Verifies that privileged routes are inaccessible to low-privilege users:
  - Admin-only pages must return 403 or redirect to login/403 page
  - Low-privilege user must not see admin UI elements after redirect

Tests are both pytest-runnable and importable by the aggregator.

pytest marks:
  @pytest.mark.functional  — run with: pytest -m functional
"""

from __future__ import annotations

import logging
import time
from typing import List
from urllib.parse import urljoin

import pytest
from selenium.common.exceptions import NoSuchElementException, TimeoutException
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

from config import settings
from core.driver import DriverContext, save_screenshot
from core.http_client import HttpClient
from core.finding import Category, Finding, Severity

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration — adjust these paths to match the target application
# ---------------------------------------------------------------------------

LOGIN_PATH = "/login"

# Routes that should only be accessible to admin / privileged users
ADMIN_ROUTES: list[str] = [
    "/admin",
    "/admin/",
    "/admin/users",
    "/admin/settings",
    "/dashboard/admin",
    "/manage",
    "/management",
    "/superuser",
    "/staff",
]

# CSS selector for the login form fields (reused from test_auth.py logic)
SEL_USERNAME = "input[name='username'], input[type='email'], #username, #email"
SEL_PASSWORD = "input[name='password'], input[type='password'], #password"
SEL_SUBMIT   = "button[type='submit'], input[type='submit']"

# If any of these strings appear in the body after a low-priv user visits an
# admin route, the access control is broken.
ADMIN_CONTENT_INDICATORS: list[str] = [
    "admin panel",
    "user management",
    "delete user",
    "system settings",
    "server config",
    "manage users",
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _selenium_login(driver, username: str, password: str) -> bool:
    """
    Log in via Selenium and return True if the login page is no longer shown.
    """
    wait = WebDriverWait(driver, settings.IMPLICIT_WAIT_SECONDS)
    driver.get(f"{settings.TARGET_URL}{LOGIN_PATH}")
    try:
        username_field = wait.until(
            EC.presence_of_element_located((By.CSS_SELECTOR, SEL_USERNAME))
        )
        password_field = driver.find_element(By.CSS_SELECTOR, SEL_PASSWORD)
        submit_btn     = driver.find_element(By.CSS_SELECTOR, SEL_SUBMIT)

        username_field.clear()
        username_field.send_keys(username)
        password_field.clear()
        password_field.send_keys(password)
        submit_btn.click()
        time.sleep(1)
        return LOGIN_PATH not in driver.current_url
    except (NoSuchElementException, TimeoutException) as exc:
        logger.warning("Could not complete login via Selenium: %s", exc)
        return False


def _http_login(client: HttpClient, username: str, password: str) -> bool:
    """
    Log in via raw HTTP POST and return True if the server redirects away
    from the login page (cookie-based auth).
    """
    client.get(LOGIN_PATH)
    resp = client.post(
        LOGIN_PATH,
        data={"username": username, "password": password},
        allow_redirects=True,
    )
    return LOGIN_PATH not in resp.url and resp.status not in (200,) or (
        LOGIN_PATH not in resp.url
    )


def _is_access_denied(driver) -> bool:
    """Return True if the current page indicates access denial."""
    page_text = driver.find_element(By.TAG_NAME, "body").text.lower()
    current_url = driver.current_url

    denied_keywords = ["forbidden", "access denied", "not authorized", "403", "unauthorized"]
    redirect_to_login = LOGIN_PATH in current_url

    return redirect_to_login or any(kw in page_text for kw in denied_keywords)


def _has_admin_content(driver) -> bool:
    """Return True if the page contains admin-only UI elements."""
    try:
        page_text = driver.find_element(By.TAG_NAME, "body").text.lower()
        return any(indicator in page_text for indicator in ADMIN_CONTENT_INDICATORS)
    except NoSuchElementException:
        return False


# ---------------------------------------------------------------------------
# Core check functions
# ---------------------------------------------------------------------------

def check_admin_access_as_low_priv(findings: List[Finding]) -> List[Finding]:
    """
    Log in as a low-privilege user and attempt to access every admin route.

    A finding is raised for each route that:
      - Returns HTTP 200 without redirecting to login/403, OR
      - Displays admin-specific content in the page body.

    Uses both Selenium (for JS-rendered redirects) and raw HTTP (for header-
    level status codes) to avoid false negatives from client-side routing.
    """
    # --- Raw HTTP check (fast, catches server-side enforcement) ---
    http_client = HttpClient()
    _http_login(http_client, settings.LOW_PRIV_USERNAME, settings.LOW_PRIV_PASSWORD)

    http_violations: list[str] = []
    for route in ADMIN_ROUTES:
        resp = http_client.get(route, allow_redirects=False)
        # A proper access control returns 403 or 3xx redirect to login.
        # Any 200 directly from the server (no redirect) is a violation.
        if resp.status == 200:
            http_violations.append(route)
            logger.warning("Admin route %s returned 200 for low-priv user (raw HTTP)", route)
    http_client.close()

    # --- Selenium check (catches client-side routing / SPA apps) ---
    with DriverContext() as driver:
        logged_in = _selenium_login(
            driver, settings.LOW_PRIV_USERNAME, settings.LOW_PRIV_PASSWORD
        )

        if not logged_in:
            finding = Finding(
                title="Low-privilege user login failed — access control test skipped",
                category=Category.BROKEN_ACCESS,
                severity=Severity.INFO,
                url=f"{settings.TARGET_URL}{LOGIN_PATH}",
                description=(
                    f"Could not log in as '{settings.LOW_PRIV_USERNAME}'. "
                    "Access control checks were skipped. Verify LOW_PRIV_USERNAME "
                    "and LOW_PRIV_PASSWORD in config/.env."
                ),
                remediation="Not a vulnerability — check test credentials in .env.",
            )
            findings.append(finding)
            return findings

        for route in ADMIN_ROUTES:
            full_url = f"{settings.TARGET_URL}{route}"
            driver.get(full_url)
            time.sleep(0.8)  # allow SPA routing to settle

            access_denied = _is_access_denied(driver)
            admin_content = _has_admin_content(driver)
            screenshot = save_screenshot(
                driver, f"access_{route.strip('/').replace('/', '_')}_lowpriv"
            )

            # A violation: not denied AND (HTTP said 200 OR Selenium shows admin content)
            if not access_denied and (route in http_violations or admin_content):
                finding = Finding(
                    title=f"Broken access control: low-priv user can access '{route}'",
                    category=Category.BROKEN_ACCESS,
                    severity=Severity.HIGH,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                    url=full_url,
                    description=(
                        f"A low-privilege user ('{settings.LOW_PRIV_USERNAME}') was "
                        f"able to access the admin route '{route}' without being "
                        f"redirected or receiving a 403 response. This indicates "
                        f"missing server-side authorization checks."
                    ),
                    remediation=(
                        "Enforce role-based access control (RBAC) on every privileged "
                        "route server-side. Never rely solely on hiding links in the UI. "
                        "Return HTTP 403 for unauthorized access; do not render the page."
                    ),
                    references=[
                        "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
                    ],
                )
                finding.add_screenshot(screenshot)
                finding.add_step(
                    f"Log in as low-privilege user '{settings.LOW_PRIV_USERNAME}'"
                )
                finding.add_step(f"Navigate directly to {full_url}")
                finding.add_step(
                    "Observe: page loads without 403 or login redirect"
                    + (" — admin content visible" if admin_content else "")
                )
                if route in http_violations:
                    finding.add_evidence(
                        f"Raw HTTP GET {full_url} → 200 OK (no server-side redirect)"
                    )
                findings.append(finding)

    return findings


def check_unauthenticated_admin_access(findings: List[Finding]) -> List[Finding]:
    """
    Probe admin routes without any session cookie.

    Any admin route that returns 200 to an unauthenticated request is a
    critical access control failure.
    """
    client = HttpClient()

    for route in ADMIN_ROUTES:
        resp = client.get(route, allow_redirects=False)
        if resp.status == 200:
            finding = Finding(
                title=f"Admin route '{route}' accessible without authentication",
                category=Category.BROKEN_ACCESS,
                severity=Severity.CRITICAL,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                url=resp.url,
                description=(
                    f"The route '{route}' returned HTTP 200 to a request with no "
                    f"session cookie. Any unauthenticated user on the internet can "
                    f"access this administrative interface."
                ),
                remediation=(
                    "Require authentication for all admin routes at the server/middleware "
                    "level. Redirect unauthenticated requests to the login page and "
                    "return 403 for authenticated-but-unauthorized requests."
                ),
                references=[
                    "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
                ],
            )
            finding.add_evidence(
                f"GET {resp.url} (no cookies) → HTTP {resp.status}"
            )
            finding.add_step(f"Send GET {resp.url} with no cookies or auth headers")
            finding.add_step(f"Observe: HTTP {resp.status} — admin content returned")
            findings.append(finding)

    client.close()
    return findings


# ---------------------------------------------------------------------------
# pytest entry points
# ---------------------------------------------------------------------------

@pytest.mark.functional
def test_admin_routes_blocked_for_low_priv_user() -> None:
    """Low-privilege users must not access admin routes."""
    findings: List[Finding] = []
    check_admin_access_as_low_priv(findings)

    violations = [
        f for f in findings
        if f.severity in (Severity.HIGH, Severity.CRITICAL)
    ]
    assert not violations, (
        f"Access control bypass detected: {[f.title for f in violations]}"
    )


@pytest.mark.functional
def test_admin_routes_blocked_unauthenticated() -> None:
    """Admin routes must not be accessible without authentication."""
    findings: List[Finding] = []
    check_unauthenticated_admin_access(findings)

    assert not findings, (
        f"Unauthenticated admin access: {[f.title for f in findings]}"
    )
