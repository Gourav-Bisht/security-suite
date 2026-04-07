"""
Application-wide configuration loaded from environment / .env file.

All modules import from here — never read os.environ directly elsewhere.
"""

import os
from pathlib import Path

from dotenv import load_dotenv

# Resolve the repo root so .env is found regardless of cwd
_REPO_ROOT = Path(__file__).resolve().parent.parent
_ENV_FILE = _REPO_ROOT / "config" / ".env"

# Load .env if present; silently skip if absent (CI may inject vars directly)
load_dotenv(dotenv_path=_ENV_FILE, override=False)


def _require(key: str) -> str:
    """Return an env var value, raising if it is unset or empty."""
    value = os.getenv(key, "").strip()
    if not value:
        raise EnvironmentError(
            f"Required environment variable '{key}' is not set. "
            f"Copy config/.env.example to config/.env and fill in the values."
        )
    return value


# ---------------------------------------------------------------------------
# Target
# ---------------------------------------------------------------------------
TARGET_URL: str = _require("TARGET_URL")

# ---------------------------------------------------------------------------
# Browser
# ---------------------------------------------------------------------------
HEADLESS: bool = os.getenv("HEADLESS", "true").lower() in {"1", "true", "yes"}
WINDOW_WIDTH: int = int(os.getenv("WINDOW_WIDTH", "1920"))
WINDOW_HEIGHT: int = int(os.getenv("WINDOW_HEIGHT", "1080"))
IMPLICIT_WAIT_SECONDS: int = int(os.getenv("IMPLICIT_WAIT_SECONDS", "10"))

# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------
REPORT_DIR: Path = Path(os.getenv("REPORT_DIR", str(_REPO_ROOT / "reports"))).resolve()
REPORT_DIR.mkdir(parents=True, exist_ok=True)

SCREENSHOTS_DIR: Path = REPORT_DIR / "screenshots"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# OWASP ZAP
# ---------------------------------------------------------------------------
ZAP_HOST: str = os.getenv("ZAP_HOST", "localhost")
ZAP_PORT: int = int(os.getenv("ZAP_PORT", "8090"))
ZAP_API_KEY: str = os.getenv("ZAP_API_KEY", "")

# ---------------------------------------------------------------------------
# Auth credentials (functional tests)
# ---------------------------------------------------------------------------
AUTH_USERNAME: str = os.getenv("AUTH_USERNAME", "admin")
AUTH_PASSWORD: str = os.getenv("AUTH_PASSWORD", "admin")
LOW_PRIV_USERNAME: str = os.getenv("LOW_PRIV_USERNAME", "user")
LOW_PRIV_PASSWORD: str = os.getenv("LOW_PRIV_PASSWORD", "user")

# ---------------------------------------------------------------------------
# Security test tuning
# ---------------------------------------------------------------------------
SQLI_TIME_THRESHOLD_SECONDS: float = float(
    os.getenv("SQLI_TIME_THRESHOLD_SECONDS", "5")
)
LOCKOUT_ATTEMPTS: int = int(os.getenv("LOCKOUT_ATTEMPTS", "5"))

# HTTP request timeout (seconds)
HTTP_TIMEOUT: int = int(os.getenv("HTTP_TIMEOUT", "15"))
