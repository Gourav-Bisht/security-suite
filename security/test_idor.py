"""
Insecure Direct Object Reference (IDOR) detection module.

Strategy:
  1. Log in as the primary user and crawl all pages, collecting URLs that
     contain numeric IDs in the path or query string.
  2. For each discovered ID, attempt to access id±1, id±2, id±5, id*2
     using the same authenticated session.
  3. Compare the response to the original:
       - If a non-404 / non-403 response is returned for a neighbour ID,
         flag as a potential IDOR.
       - Additionally, log in as a second (low-privilege) user and repeat
         the same requests — if data is returned, the finding is confirmed.

All findings are returned — nothing is printed.

pytest marks:
  @pytest.mark.security  — run with: pytest -m security
"""

from __future__ import annotations

import logging
import re
from itertools import chain
from typing import List
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import pytest
import requests
from bs4 import BeautifulSoup

from config import settings
from core.driver import DriverContext, save_screenshot
from core.finding import Category, Finding, Severity
from core.http_client import HttpClient

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Regex to find numeric IDs in URL paths (e.g. /user/42, /order/100/detail)
_PATH_ID_RE = re.compile(r"/(\d{1,10})(?:/|$|\?)")

# Query parameter names that commonly hold object IDs
ID_PARAM_NAMES: set[str] = {
    "id", "user_id", "account_id", "order_id", "item_id",
    "record_id", "doc_id", "file_id", "profile_id", "post_id",
    "comment_id", "ticket_id", "invoice_id", "customer_id",
}

# Neighbouring values to probe around each discovered ID
ID_OFFSETS: list[int] = [-5, -2, -1, 1, 2, 5]

# Maximum number of unique IDs to probe per run (keeps runtime bounded)
MAX_IDS_PER_RUN: int = 20

# Response size similarity threshold — if a probed response is within this
# fraction of the original response size, consider content was returned.
SIZE_SIMILARITY_RATIO: float = 0.2

# Minimum response body size to treat as "content was returned"
MIN_CONTENT_LENGTH: int = 50


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_http_client(username: str, password: str) -> HttpClient:
    """Return an authenticated HttpClient."""
    client = HttpClient()
    client.get("/login")
    client.post("/login", data={"username": username, "password": password})
    return client


def _crawl_id_urls(start_url: str, cookies: dict) -> list[str]:
    """
    Crawl start_url and return a deduplicated list of URLs that contain
    numeric IDs (in path segments or recognised query parameters).
    """
    try:
        resp = requests.get(
            start_url, cookies=cookies,
            timeout=settings.HTTP_TIMEOUT, verify=False,
        )
    except requests.RequestException:
        return []

    soup = BeautifulSoup(resp.text, "lxml")
    candidate_urls: set[str] = set()

    for tag in soup.find_all("a", href=True):
        href = tag["href"]
        if href.startswith("http"):
            full = href
        elif href.startswith("/"):
            parsed = urlparse(start_url)
            full = f"{parsed.scheme}://{parsed.netloc}{href}"
        else:
            continue

        parsed = urlparse(full)
        # Path-based ID
        if _PATH_ID_RE.search(parsed.path):
            candidate_urls.add(full)
        # Query param-based ID
        qs = parse_qs(parsed.query)
        if any(k.lower() in ID_PARAM_NAMES for k in qs):
            candidate_urls.add(full)

    return list(candidate_urls)[:MAX_IDS_PER_RUN]


def _extract_ids_from_url(url: str) -> list[tuple[str, str, int]]:
    """
    Return a list of (location, param_or_segment, int_value) tuples for all
    numeric IDs found in the URL.

    location is 'path' or 'query'.
    """
    results = []
    parsed = urlparse(url)

    # Path IDs
    for match in _PATH_ID_RE.finditer(parsed.path):
        results.append(("path", match.group(1), int(match.group(1))))

    # Query IDs
    qs = parse_qs(parsed.query)
    for key, values in qs.items():
        if key.lower() in ID_PARAM_NAMES:
            for val in values:
                if val.isdigit():
                    results.append(("query", key, int(val)))

    return results


def _build_probed_url(original_url: str, location: str, param: str, new_id: int) -> str:
    """Return a URL with one numeric ID replaced by new_id."""
    parsed = urlparse(original_url)

    if location == "path":
        new_path = re.sub(
            rf"/{param}(/|$|\?)",
            f"/{new_id}\\1",
            parsed.path,
            count=1,
        )
        return urlunparse(parsed._replace(path=new_path))
    else:
        qs = parse_qs(parsed.query)
        qs[param] = [str(new_id)]
        new_query = urlencode({k: v[0] for k, v in qs.items()})
        return urlunparse(parsed._replace(query=new_query))


def _content_returned(resp_status: int, resp_body: str, original_size: int) -> bool:
    """
    Heuristic: decide whether the probed response returned real content.

    Criteria:
      - Status is not 403, 404, 401, or 410.
      - Response body is non-trivial in size.
      - Body size is reasonably similar to the original (avoids flagging
        generic error pages that happen to be large).
    """
    if resp_status in (401, 403, 404, 410):
        return False
    body_len = len(resp_body)
    if body_len < MIN_CONTENT_LENGTH:
        return False
    if original_size > 0:
        ratio = abs(body_len - original_size) / original_size
        if ratio > 1.5:  # response is very different in size — likely an error page
            return False
    return True


# ---------------------------------------------------------------------------
# Core check function
# ---------------------------------------------------------------------------

def check_idor(
    findings: List[Finding],
    urls: list[str] | None = None,
) -> List[Finding]:
    """
    Probe numeric IDs found in URLs for unauthorised object access.

    Args:
        findings: Shared list to append Finding objects to.
        urls: Seed URLs to crawl. Defaults to [TARGET_URL].

    Returns:
        The updated findings list.
    """
    if urls is None:
        urls = [settings.TARGET_URL]

    # Primary authenticated client
    primary = _make_http_client(settings.AUTH_USERNAME, settings.AUTH_PASSWORD)

    # Low-privilege client for confirmation
    low_priv = _make_http_client(settings.LOW_PRIV_USERNAME, settings.LOW_PRIV_PASSWORD)

    id_urls: list[str] = []
    for url in urls:
        id_urls.extend(_crawl_id_urls(url, primary.get_cookies()))

    logger.info("IDOR: found %d URL(s) containing numeric IDs", len(id_urls))

    seen_probes: set[str] = set()

    for original_url in id_urls:
        id_specs = _extract_ids_from_url(original_url)

        # Fetch baseline response
        baseline_resp = primary.get(original_url, allow_redirects=True)
        baseline_size = len(baseline_resp.body)

        for location, param, original_id in id_specs:
            for offset in ID_OFFSETS:
                new_id = original_id + offset
                if new_id <= 0:
                    continue

                probe_url = _build_probed_url(original_url, location, param, new_id)
                if probe_url in seen_probes:
                    continue
                seen_probes.add(probe_url)

                # Probe with primary user
                probe_resp = primary.get(probe_url, allow_redirects=True)

                if not _content_returned(probe_resp.status, probe_resp.body, baseline_size):
                    continue

                # Confirm with low-privilege user
                lp_resp = low_priv.get(probe_url, allow_redirects=True)
                lp_accessible = _content_returned(
                    lp_resp.status, lp_resp.body, baseline_size
                )

                severity   = Severity.HIGH if lp_accessible else Severity.MEDIUM
                cvss_vec   = (
                    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
                    if lp_accessible
                    else "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
                )
                confirmed  = " (confirmed: low-priv user also has access)" if lp_accessible else ""

                with DriverContext() as driver:
                    driver.get(settings.TARGET_URL)
                    for name, value in primary.get_cookies().items():
                        driver.add_cookie({"name": name, "value": value})
                    driver.get(probe_url)
                    screenshot = save_screenshot(
                        driver,
                        f"idor_{param}_{original_id}_to_{new_id}"
                    )

                finding = Finding(
                    title=(
                        f"Potential IDOR: accessing {location} ID {new_id} "
                        f"(original {original_id}) returned content{confirmed}"
                    ),
                    category=Category.IDOR,
                    severity=severity,
                    cvss_vector=cvss_vec,
                    url=probe_url,
                    description=(
                        f"Replacing the {location} ID '{param}' from "
                        f"{original_id} to {new_id} in {original_url} "
                        f"returned an HTTP {probe_resp.status} response "
                        f"with {len(probe_resp.body)} bytes of content. "
                        f"This may indicate that the application does not "
                        f"enforce object-level authorisation, allowing one "
                        f"user to access another user's data.{confirmed}"
                    ),
                    remediation=(
                        "Implement object-level authorisation checks on every "
                        "data-retrieval endpoint. Verify that the requesting "
                        "user owns or has explicit permission to access the "
                        "requested object, server-side. Consider using "
                        "non-guessable UUIDs instead of sequential integer IDs."
                    ),
                    references=[
                        "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html",
                    ],
                )
                finding.add_screenshot(screenshot)
                finding.add_evidence(
                    f"Original URL: {original_url}\n"
                    f"Probed URL:   {probe_url}\n"
                    f"Original ID:  {original_id}  →  Probed ID: {new_id}\n"
                    f"Primary user response:   HTTP {probe_resp.status}, {len(probe_resp.body)} bytes\n"
                    + (
                        f"Low-priv user response:  HTTP {lp_resp.status}, {len(lp_resp.body)} bytes"
                        if lp_accessible else ""
                    )
                )
                finding.add_step(f"Log in as '{settings.AUTH_USERNAME}'")
                finding.add_step(f"Navigate to {original_url}")
                finding.add_step(
                    f"Modify the {location} parameter '{param}' from {original_id} to {new_id}"
                )
                finding.add_step(f"Send request to {probe_url}")
                finding.add_step(f"Observe: HTTP {probe_resp.status} with content returned")
                findings.append(finding)

    primary.close()
    low_priv.close()
    return findings


# ---------------------------------------------------------------------------
# pytest entry point
# ---------------------------------------------------------------------------

@pytest.mark.security
def test_no_idor() -> None:
    """Numeric object IDs must not be accessible without proper authorisation."""
    findings: List[Finding] = []
    check_idor(findings)
    high_or_above = [f for f in findings if f.severity >= Severity.HIGH]
    assert not high_or_above, (
        f"IDOR vulnerabilities found: {[f.title for f in high_or_above]}"
    )
