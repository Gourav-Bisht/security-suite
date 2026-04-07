"""
HTTP client built on requests.Session.

Provides a single shared session with:
  - Persistent cookie jar (survives redirects, shared across calls)
  - Custom security-testing User-Agent
  - Configurable timeouts
  - A structured HttpResponse namedtuple for clean downstream consumption

Usage:
    from core.http_client import HttpClient

    client = HttpClient()
    resp = client.get("http://target.local/login")
    print(resp.status, resp.headers.get("Set-Cookie"), resp.body[:200])

    # POST with form data
    resp = client.post("/login", data={"user": "admin", "pass": "admin"})

    # Inspect the raw requests.Response if needed
    print(resp.raw.history)
"""

from __future__ import annotations

import logging
from typing import Any, Optional
from urllib.parse import urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from config import settings

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Response wrapper
# ---------------------------------------------------------------------------


class HttpResponse:
    """
    Lightweight wrapper around requests.Response exposing the fields most
    useful for security testing without requiring callers to import requests.

    Attributes:
        status: HTTP status code (int).
        headers: Response headers dict (case-insensitive).
        body: Decoded response body text.
        url: Final URL after any redirects.
        elapsed_seconds: Total round-trip time in seconds.
        raw: The underlying requests.Response for advanced access.
    """

    __slots__ = ("status", "headers", "body", "url", "elapsed_seconds", "raw")

    def __init__(self, response: requests.Response) -> None:
        self.status: int = response.status_code
        self.headers: requests.structures.CaseInsensitiveDict = response.headers
        self.body: str = response.text
        self.url: str = response.url
        self.elapsed_seconds: float = response.elapsed.total_seconds()
        self.raw: requests.Response = response

    def __repr__(self) -> str:
        return (
            f"HttpResponse(status={self.status}, url={self.url!r}, "
            f"elapsed={self.elapsed_seconds:.3f}s)"
        )


# ---------------------------------------------------------------------------
# Session factory helpers
# ---------------------------------------------------------------------------

_DEFAULT_HEADERS: dict[str, str] = {
    "User-Agent": (
        "SecuritySuite/1.0 (automated security assessment; "
        "contact your security team if unexpected)"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
}


def _build_session(verify_ssl: bool, retries: int) -> requests.Session:
    """Create a requests.Session with retry logic and default headers."""
    session = requests.Session()
    session.headers.update(_DEFAULT_HEADERS)
    session.verify = verify_ssl

    retry_strategy = Retry(
        total=retries,
        backoff_factor=0.3,
        status_forcelist=[500, 502, 503, 504],
        allowed_methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"],
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    return session


# ---------------------------------------------------------------------------
# HttpClient
# ---------------------------------------------------------------------------


class HttpClient:
    """
    Stateful HTTP client for black-box security testing.

    Maintains a cookie jar across requests so authentication state is
    preserved between calls (login once, then probe authenticated endpoints).

    Args:
        base_url: Root URL prepended to relative paths. Defaults to settings.TARGET_URL.
        timeout: Request timeout in seconds. Defaults to settings.HTTP_TIMEOUT.
        verify_ssl: Verify TLS certificates. Defaults to False (common for lab targets).
        retries: Number of automatic retries on 5xx responses.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        timeout: Optional[int] = None,
        verify_ssl: bool = False,
        retries: int = 1,
    ) -> None:
        self.base_url: str = (base_url or settings.TARGET_URL).rstrip("/")
        self.timeout: int = timeout or settings.HTTP_TIMEOUT
        self._session: requests.Session = _build_session(verify_ssl, retries)

    # ------------------------------------------------------------------
    # Public request methods
    # ------------------------------------------------------------------

    def get(
        self,
        path: str,
        params: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
        allow_redirects: bool = True,
    ) -> HttpResponse:
        """
        Send a GET request.

        Args:
            path: Absolute URL or path relative to base_url.
            params: Query-string parameters.
            headers: Extra request headers (merged, not replaced).
            allow_redirects: Follow HTTP redirects (default True).

        Returns:
            HttpResponse wrapping the server response.
        """
        url = self._resolve(path)
        logger.debug("GET %s", url)
        resp = self._session.get(
            url,
            params=params,
            headers=headers,
            timeout=self.timeout,
            allow_redirects=allow_redirects,
        )
        return self._wrap(resp)

    def post(
        self,
        path: str,
        data: Optional[dict[str, Any]] = None,
        json: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
        allow_redirects: bool = True,
    ) -> HttpResponse:
        """
        Send a POST request.

        Args:
            path: Absolute URL or path relative to base_url.
            data: Form-encoded body (application/x-www-form-urlencoded).
            json: JSON body (sets Content-Type automatically).
            headers: Extra request headers.
            allow_redirects: Follow HTTP redirects (default True).

        Returns:
            HttpResponse wrapping the server response.
        """
        url = self._resolve(path)
        logger.debug("POST %s", url)
        resp = self._session.post(
            url,
            data=data,
            json=json,
            headers=headers,
            timeout=self.timeout,
            allow_redirects=allow_redirects,
        )
        return self._wrap(resp)

    def head(
        self,
        path: str,
        headers: Optional[dict[str, str]] = None,
        allow_redirects: bool = True,
    ) -> HttpResponse:
        """
        Send a HEAD request (headers only, no body).

        Args:
            path: Absolute URL or path relative to base_url.
            headers: Extra request headers.
            allow_redirects: Follow HTTP redirects (default True).

        Returns:
            HttpResponse wrapping the server response.
        """
        url = self._resolve(path)
        logger.debug("HEAD %s", url)
        resp = self._session.head(
            url,
            headers=headers,
            timeout=self.timeout,
            allow_redirects=allow_redirects,
        )
        return self._wrap(resp)

    # ------------------------------------------------------------------
    # Cookie / session helpers
    # ------------------------------------------------------------------

    def set_cookie(self, name: str, value: str, domain: Optional[str] = None) -> None:
        """Manually inject a cookie into the session jar."""
        self._session.cookies.set(name, value, domain=domain)

    def get_cookies(self) -> dict[str, str]:
        """Return the current session cookie jar as a plain dict."""
        return dict(self._session.cookies)

    def clear_cookies(self) -> None:
        """Wipe all cookies (e.g. to simulate a logged-out state)."""
        self._session.cookies.clear()

    def set_auth_header(self, token: str, scheme: str = "Bearer") -> None:
        """Persist an Authorization header for all subsequent requests."""
        self._session.headers["Authorization"] = f"{scheme} {token}"

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _resolve(self, path: str) -> str:
        """Return an absolute URL, joining with base_url if path is relative."""
        if path.startswith(("http://", "https://")):
            return path
        return urljoin(self.base_url + "/", path.lstrip("/"))

    @staticmethod
    def _wrap(response: requests.Response) -> HttpResponse:
        """Wrap a requests.Response and log the outcome."""
        wrapped = HttpResponse(response)
        logger.debug(
            "%d %s (%.3fs)", wrapped.status, wrapped.url, wrapped.elapsed_seconds
        )
        return wrapped

    def close(self) -> None:
        """Release the underlying connection pool."""
        self._session.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
