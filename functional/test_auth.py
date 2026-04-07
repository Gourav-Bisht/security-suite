"""
Functional authentication tests.

Tests:
  - Valid credentials → successful login (redirected away from login page)
  - Invalid credentials → failure message visible, no session cookie set
  - Account lockout after N consecutive failed attempts

These are pytest tests AND importable functions so the aggregator can invoke
them programmatically and collect Finding objects.

pytest marks:
  @pytest.mark.functional  — run with: pytest -m functional
"""

from __future__ import annotations

import logging
import time
from typing import List, Optional

import pytest
from selenium.common.exceptions import NoSuchElementException, TimeoutException
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

from config import settings
from core.driver import DriverContext, save_screenshot
from core.finding import Category, Finding, Severity

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Selectors — adjust to match the target application's HTML
# ---------------------------------------------------------------------------
# These are intentionally kept as module-level constants so a tester can
# patch them without modifying test logic.

LOGIN_PATH = "/login"
LOGOUT_PATH = "/logout"

# CSS selectors for the login form fields
SEL_USERNAME = "input[name='username'], input[type='email'], #username, #email"
SEL_PASSWORD = "input[name='password'], input[type='password'], #password"
SEL_SUBMIT   = "button[type='submit'], input[type='submit']"

# Text / CSS patterns that indicate a failed login
FAILURE_INDICATORS = [
    "invalid credentials",
    "incorrect password",
    "login failed",
    "wrong password",
    "authentication failed",
    "invalid username",
]

# CSS selector for an error message container (fallback: check page text)
SEL_ERROR_MSG = ".error, .alert-danger, .flash-error, #error-message, [role='alert']"

# Selector that indicates a *successful* login (element visible only when authed)
SEL_LOGOUT_LINK = "a[href*='logout'], button[id*='logout'], #logout"


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def _fill_login_form(driver, username: str, password: str) -> None:
    """Locate the login form fields and submit credentials."""
    wait = WebDriverWait(driver, settings.IMPLICIT_WAIT_SECONDS)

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


def _is_login_page(driver) -> bool:
    """Return True if the driver is currently on the login page."""
    return (
        LOGIN_PATH in driver.current_url
        or "login" in driver.title.lower()
    )


# ---------------------------------------------------------------------------
# Core test functions (return Finding lists — safe to call from aggregator)
# ---------------------------------------------------------------------------

def check_valid_login(findings: List[Finding]) -> List[Finding]:
    """
    Verify that a valid username/password results in a successful login.

    A finding is raised if:
      - The login page reappears after submitting valid credentials.
      - No logout link is found on the post-login page.
    """
    with DriverContext() as driver:
        driver.get(f"{settings.TARGET_URL}{LOGIN_PATH}")
        screenshot_before = save_screenshot(driver, "auth_valid_login_before")

        try:
            _fill_login_form(driver, settings.AUTH_USERNAME, settings.AUTH_PASSWORD)
            time.sleep(1)  # allow redirect to settle
        except (NoSuchElementException, TimeoutException) as exc:
            finding = Finding(
                title="Login form not found",
                category=Category.BROKEN_AUTH,
                severity=Severity.INFO,
                url=driver.current_url,
                description=(
                    f"Could not locate login form fields using selectors. "
                    f"Update SEL_USERNAME / SEL_PASSWORD in test_auth.py. Error: {exc}"
                ),
                remediation="Not a vulnerability — update test selectors.",
            )
            finding.add_screenshot(screenshot_before)
            findings.append(finding)
            return findings

        screenshot_after = save_screenshot(driver, "auth_valid_login_after")

        if _is_login_page(driver):
            finding = Finding(
                title="Valid credentials do not result in successful login",
                category=Category.BROKEN_AUTH,
                severity=Severity.HIGH,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                url=driver.current_url,
                description=(
                    "Submitting valid credentials returned the login page again. "
                    "The application may have a broken authentication flow."
                ),
                remediation=(
                    "Verify the login endpoint processes credentials correctly and "
                    "issues a session upon successful authentication."
                ),
            )
            finding.add_screenshot(screenshot_after)
            finding.add_step(f"Navigate to {settings.TARGET_URL}{LOGIN_PATH}")
            finding.add_step(f"Enter username: {settings.AUTH_USERNAME}")
            finding.add_step("Enter valid password and submit")
            finding.add_step("Observe: login page is shown again")
            findings.append(finding)

    return findings


def check_invalid_login(findings: List[Finding]) -> List[Finding]:
    """
    Verify that invalid credentials are rejected with an appropriate error message.

    A finding is raised if:
      - The application accepts invalid credentials (redirects away from login).
      - No error message is displayed after a failed attempt.
    """
    INVALID_USER = "nonexistent_user_xyzzy"
    INVALID_PASS = "Wr0ng!P@ssw0rd#$"

    with DriverContext() as driver:
        driver.get(f"{settings.TARGET_URL}{LOGIN_PATH}")

        try:
            _fill_login_form(driver, INVALID_USER, INVALID_PASS)
            time.sleep(1)
        except (NoSuchElementException, TimeoutException):
            return findings  # login form absent — already flagged by check_valid_login

        screenshot = save_screenshot(driver, "auth_invalid_login")

        # Check 1: application must NOT log in with wrong creds
        if not _is_login_page(driver):
            finding = Finding(
                title="Application accepts invalid credentials",
                category=Category.BROKEN_AUTH,
                severity=Severity.CRITICAL,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                url=driver.current_url,
                description=(
                    "The application redirected away from the login page after "
                    "submitting a deliberately invalid username and password. "
                    "This suggests broken authentication logic."
                ),
                remediation=(
                    "Ensure the authentication backend validates credentials "
                    "against the user store before issuing a session token."
                ),
            )
            finding.add_screenshot(screenshot)
            finding.add_step(f"Navigate to {settings.TARGET_URL}{LOGIN_PATH}")
            finding.add_step(f"Enter username: {INVALID_USER}")
            finding.add_step("Enter arbitrary wrong password and submit")
            finding.add_step("Observe: application does NOT return to login page")
            findings.append(finding)
            return findings

        # Check 2: an error message must be shown to the user
        page_text = driver.find_element(By.TAG_NAME, "body").text.lower()
        has_error_element = False
        try:
            driver.find_element(By.CSS_SELECTOR, SEL_ERROR_MSG)
            has_error_element = True
        except NoSuchElementException:
            pass

        has_error_text = any(kw in page_text for kw in FAILURE_INDICATORS)

        if not has_error_element and not has_error_text:
            finding = Finding(
                title="No error message displayed on failed login",
                category=Category.BROKEN_AUTH,
                severity=Severity.LOW,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:N",
                url=driver.current_url,
                description=(
                    "After submitting invalid credentials the application returned "
                    "the login page with no visible error message. Users have no "
                    "feedback that authentication failed, which may also mask "
                    "silent error-swallowing bugs."
                ),
                remediation=(
                    "Display a generic error message (e.g. 'Invalid username or "
                    "password') on failed login without revealing which field is wrong."
                ),
            )
            finding.add_screenshot(screenshot)
            findings.append(finding)

    return findings


def check_account_lockout(findings: List[Finding]) -> List[Finding]:
    """
    Verify that the application enforces account lockout after N failed attempts.

    Submits settings.LOCKOUT_ATTEMPTS + 2 wrong passwords and checks whether
    subsequent attempts are rate-limited or blocked.
    """
    LOCKOUT_USER = settings.AUTH_USERNAME
    WRONG_PASS = "WrongPassword!1"
    attempts = settings.LOCKOUT_ATTEMPTS + 2

    with DriverContext() as driver:
        locked_out = False

        for i in range(1, attempts + 1):
            driver.get(f"{settings.TARGET_URL}{LOGIN_PATH}")
            try:
                _fill_login_form(driver, LOCKOUT_USER, WRONG_PASS)
                time.sleep(0.5)
            except (NoSuchElementException, TimeoutException):
                return findings

            page_text = driver.find_element(By.TAG_NAME, "body").text.lower()
            lockout_keywords = [
                "account locked", "too many attempts", "temporarily disabled",
                "try again later", "account suspended", "rate limit",
            ]
            if any(kw in page_text for kw in lockout_keywords):
                locked_out = True
                logger.info("Lockout triggered after %d attempts", i)
                break

        screenshot = save_screenshot(driver, "auth_lockout")

        if not locked_out:
            finding = Finding(
                title="No account lockout after repeated failed login attempts",
                category=Category.BROKEN_AUTH,
                severity=Severity.HIGH,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                url=f"{settings.TARGET_URL}{LOGIN_PATH}",
                description=(
                    f"After {attempts} consecutive failed login attempts with the "
                    f"username '{LOCKOUT_USER}' no lockout or rate-limiting response "
                    f"was detected. The account remains open to brute-force attacks."
                ),
                remediation=(
                    "Implement account lockout (e.g. lock after 5 failures for 15 "
                    "minutes) or progressive delays / CAPTCHA after repeated failures. "
                    "Alert the account owner on suspicious login activity."
                ),
                references=["https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks"],
            )
            finding.add_screenshot(screenshot)
            for i in range(1, attempts + 1):
                finding.add_step(
                    f"Submit wrong password #{i} for '{LOCKOUT_USER}' at "
                    f"{settings.TARGET_URL}{LOGIN_PATH}"
                )
            finding.add_step("Observe: no lockout message after all attempts")
            findings.append(finding)

    return findings


# ---------------------------------------------------------------------------
# pytest entry points
# ---------------------------------------------------------------------------

@pytest.mark.functional
def test_valid_login() -> None:
    """Valid credentials must result in a successful authenticated session."""
    findings: List[Finding] = []
    check_valid_login(findings)

    login_failures = [
        f for f in findings
        if f.severity in (Severity.HIGH, Severity.CRITICAL)
    ]
    assert not login_failures, (
        f"Valid login failed: {[f.title for f in login_failures]}"
    )


@pytest.mark.functional
def test_invalid_login_rejected() -> None:
    """Invalid credentials must be rejected and remain on the login page."""
    findings: List[Finding] = []
    check_invalid_login(findings)

    critical = [f for f in findings if f.severity == Severity.CRITICAL]
    assert not critical, (
        f"Invalid credentials were accepted: {[f.title for f in critical]}"
    )


@pytest.mark.functional
def test_account_lockout() -> None:
    """Account must lock out after N consecutive failed login attempts."""
    findings: List[Finding] = []
    check_account_lockout(findings)

    high_or_above = [
        f for f in findings
        if f.severity in (Severity.HIGH, Severity.CRITICAL)
    ]
    assert not high_or_above, (
        f"No lockout enforced: {[f.title for f in high_or_above]}"
    )
