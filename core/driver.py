"""
Selenium WebDriver factory for headless Chrome.

Usage:
    from core.driver import make_driver

    driver = make_driver()
    try:
        driver.get("http://example.com")
        ...
    finally:
        driver.quit()

Or use as a context manager via the DriverContext helper:

    with DriverContext() as driver:
        driver.get("http://example.com")
"""

from __future__ import annotations

import logging
import time
from contextlib import contextmanager
from typing import Generator, Optional

from selenium import webdriver
from selenium.common.exceptions import WebDriverException
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from webdriver_manager.chrome import ChromeDriverManager

from config import settings

logger = logging.getLogger(__name__)


def _build_options(
    headless: bool,
    window_width: int,
    window_height: int,
    extra_args: Optional[list[str]] = None,
) -> Options:
    """Construct Chrome options for security testing."""
    options = Options()

    if headless:
        # Modern headless mode (Chrome 112+)
        options.add_argument("--headless=new")

    # Stability / sandbox flags required in CI and container environments
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--disable-gpu")

    # Suppress TLS errors so HTTPS-only apps don't block navigation
    options.add_argument("--ignore-certificate-errors")
    options.add_argument("--allow-insecure-localhost")

    # Viewport
    options.add_argument(f"--window-size={window_width},{window_height}")

    # Silence Chrome's internal logging noise
    options.add_argument("--log-level=3")
    options.add_experimental_option("excludeSwitches", ["enable-logging"])

    if extra_args:
        for arg in extra_args:
            options.add_argument(arg)

    return options


def make_driver(
    headless: Optional[bool] = None,
    window_width: Optional[int] = None,
    window_height: Optional[int] = None,
    implicit_wait: Optional[int] = None,
    extra_args: Optional[list[str]] = None,
) -> webdriver.Chrome:
    """
    Create and return a configured Chrome WebDriver instance.

    ChromeDriver is downloaded and cached automatically via webdriver-manager.
    All parameters fall back to values in config/settings.py when omitted.

    Args:
        headless: Run Chrome without a visible window. Defaults to settings.HEADLESS.
        window_width: Viewport width in pixels. Defaults to settings.WINDOW_WIDTH.
        window_height: Viewport height in pixels. Defaults to settings.WINDOW_HEIGHT.
        implicit_wait: Global implicit wait in seconds. Defaults to settings.IMPLICIT_WAIT_SECONDS.
        extra_args: Additional Chrome CLI flags to append.

    Returns:
        A ready-to-use selenium.webdriver.Chrome instance.

    Raises:
        WebDriverException: If ChromeDriver cannot be started.
    """
    _headless = headless if headless is not None else settings.HEADLESS
    _width = window_width or settings.WINDOW_WIDTH
    _height = window_height or settings.WINDOW_HEIGHT
    _wait = implicit_wait if implicit_wait is not None else settings.IMPLICIT_WAIT_SECONDS

    options = _build_options(_headless, _width, _height, extra_args)

    logger.info("Starting Chrome (headless=%s, %dx%d)", _headless, _width, _height)

    try:
        service = Service(ChromeDriverManager().install())
        driver = webdriver.Chrome(service=service, options=options)
    except WebDriverException as exc:
        logger.exception("Failed to start ChromeDriver: %s", exc)
        raise

    driver.implicitly_wait(_wait)
    logger.info("ChromeDriver ready (implicit_wait=%ds)", _wait)
    return driver


@contextmanager
def DriverContext(
    headless: Optional[bool] = None,
    window_width: Optional[int] = None,
    window_height: Optional[int] = None,
    implicit_wait: Optional[int] = None,
    extra_args: Optional[list[str]] = None,
) -> Generator[webdriver.Chrome, None, None]:
    """
    Context manager that yields a WebDriver and guarantees quit() on exit.

    On any unhandled exception a full-page screenshot is saved to
    SCREENSHOTS_DIR/error_<timestamp>.png before the driver is torn down.

    Example:
        with DriverContext() as driver:
            driver.get("http://target.local")
    """
    driver = make_driver(
        headless=headless,
        window_width=window_width,
        window_height=window_height,
        implicit_wait=implicit_wait,
        extra_args=extra_args,
    )
    try:
        yield driver
    except Exception:
        _save_error_screenshot(driver)
        raise
    finally:
        driver.quit()
        logger.info("ChromeDriver session closed")


def save_screenshot(driver: webdriver.Chrome, name: str) -> str:
    """
    Save a full-page PNG screenshot and return its absolute path.

    Args:
        driver: Active WebDriver instance.
        name: Base filename without extension.

    Returns:
        Absolute path string of the saved PNG file.
    """
    path = settings.SCREENSHOTS_DIR / f"{name}.png"
    driver.save_screenshot(str(path))
    logger.debug("Screenshot saved: %s", path)
    return str(path)


def _save_error_screenshot(driver: webdriver.Chrome) -> None:
    """Attempt to capture a screenshot on unexpected driver failure."""
    timestamp = int(time.time())
    try:
        path = settings.SCREENSHOTS_DIR / f"error_{timestamp}.png"
        driver.save_screenshot(str(path))
        logger.warning("Error screenshot saved: %s", path)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Could not save error screenshot: %s", exc)
