"""
Scan collector — runs all check modules and returns a deduplicated finding list.

Usage:
    from aggregator.collector import collect
    from aggregator.scorer import score_findings, summarise

    result = collect()
    score_findings(result.findings)
    summary = summarise(result.findings)
    print(summary)
    for err_label, err_msg in result.errors:
        print(f"[ERROR] {err_label}: {err_msg}")

Execution order:
  1. Functional checks (auth, session, access control) — fast, no heavy crawling
  2. Security checks (headers, misconfig, SQLi, XSS, CSRF, IDOR)

Each check function is isolated in its own try/except so a single failing
module never aborts the rest of the run.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from config import settings
from core.finding import Finding

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------

@dataclass
class ScanResult:
    """
    Output of a complete scan run.

    Attributes:
        findings: Deduplicated, severity-ordered list of Finding objects.
                  Call aggregator.scorer.score_findings() to populate cvss_score.
        errors: List of (module_label, exception_message) for modules that raised.
        duration_seconds: Wall-clock time for the entire collection phase.
    """

    findings: List[Finding]
    errors: List[tuple[str, str]] = field(default_factory=list)
    duration_seconds: float = 0.0

    def __str__(self) -> str:
        return (
            f"ScanResult(findings={len(self.findings)}, "
            f"errors={len(self.errors)}, "
            f"duration={self.duration_seconds:.1f}s)"
        )


# ---------------------------------------------------------------------------
# Check function registry
# ---------------------------------------------------------------------------
# Each entry is (label, callable, kwargs_factory).
# kwargs_factory is a zero-arg callable that returns the kwargs dict to pass
# alongside `findings` — allows url/urls to be resolved lazily at run-time.

_CheckEntry = tuple[str, Callable, Callable[[], dict]]


def _no_extra_kwargs() -> dict:
    return {}


def _url_kwarg() -> dict:
    return {"url": settings.TARGET_URL}


def _urls_kwarg() -> dict:
    return {"urls": [settings.TARGET_URL]}


def _build_registry() -> list[_CheckEntry]:
    """
    Import all check functions and return the ordered registry.

    Imports are deferred to here so that:
      a) ImportError for any single module does not prevent the rest from loading.
      b) The collector itself remains importable even during development when
         some modules are still stubs.
    """
    registry: list[_CheckEntry] = []

    def _try_register(label: str, module_path: str, fn_name: str, kwargs_fn: Callable) -> None:
        try:
            import importlib
            mod = importlib.import_module(module_path)
            fn  = getattr(mod, fn_name)
            registry.append((label, fn, kwargs_fn))
            logger.debug("Registered check: %s", label)
        except (ImportError, AttributeError) as exc:
            logger.warning("Could not register '%s' (%s.%s): %s", label, module_path, fn_name, exc)

    # --- Functional ---
    _try_register("auth.valid_login",    "functional.test_auth",    "check_valid_login",    _no_extra_kwargs)
    _try_register("auth.invalid_login",  "functional.test_auth",    "check_invalid_login",  _no_extra_kwargs)
    _try_register("auth.lockout",        "functional.test_auth",    "check_account_lockout", _no_extra_kwargs)
    _try_register("session.httponly",    "functional.test_session", "check_cookie_httponly", _no_extra_kwargs)
    _try_register("session.secure",      "functional.test_session", "check_cookie_secure",   _no_extra_kwargs)
    _try_register("session.samesite",    "functional.test_session", "check_cookie_samesite", _no_extra_kwargs)
    _try_register("access.low_priv",     "functional.test_access",  "check_admin_access_as_low_priv",       _no_extra_kwargs)
    _try_register("access.unauthed",     "functional.test_access",  "check_unauthenticated_admin_access",   _no_extra_kwargs)

    # --- Security ---
    _try_register("security.headers",   "security.test_headers",   "check_security_headers", _url_kwarg)
    _try_register("security.misconfig", "security.test_misconfig", "check_misconfig",         _url_kwarg)
    _try_register("security.sqli",      "security.test_sqli",      "check_sqli",              _urls_kwarg)
    _try_register("security.xss",       "security.test_xss",       "check_xss",               _urls_kwarg)
    _try_register("security.csrf",      "security.test_csrf",      "check_csrf",              _urls_kwarg)
    _try_register("security.idor",      "security.test_idor",      "check_idor",              _urls_kwarg)

    return registry


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def _dedup_key(finding: Finding) -> tuple[str, str]:
    """Canonical deduplication key: (normalised title, url)."""
    return (finding.title.lower().strip(), finding.url.rstrip("/"))


def _deduplicate(findings: List[Finding]) -> List[Finding]:
    """
    Remove duplicate findings that share the same (title, url) pair.

    The first occurrence is kept; subsequent duplicates are dropped.
    Findings are then sorted: Critical first, Info last; within the same
    severity, alphabetically by title for stable report ordering.
    """
    seen: dict[tuple[str, str], Finding] = {}
    for f in findings:
        key = _dedup_key(f)
        if key not in seen:
            seen[key] = f
        else:
            logger.debug("Dedup: dropping duplicate finding '%s' @ %s", f.title, f.url)

    from core.finding import Severity as _Sev
    _ORDER = {
        _Sev.CRITICAL: 0,
        _Sev.HIGH:     1,
        _Sev.MEDIUM:   2,
        _Sev.LOW:      3,
        _Sev.INFO:     4,
    }
    return sorted(
        seen.values(),
        key=lambda f: (_ORDER.get(f.severity, 99), f.title.lower()),
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def collect(
    urls: Optional[list[str]] = None,
    phases: Optional[list[str]] = None,
) -> ScanResult:
    """
    Run all registered check modules and return a deduplicated ScanResult.

    Args:
        urls: Seed URLs to pass to modules that accept a URL list.
              Overrides settings.TARGET_URL when provided.
        phases: Optional whitelist of phase prefixes to run, e.g.
                ["auth", "session"] or ["security"].
                If None, all registered checks are run.

    Returns:
        ScanResult with findings deduplicated and sorted by severity.
    """
    if urls:
        # Patch the module-level helper so _urls_kwarg() uses the override
        _original_target = settings.TARGET_URL
        # We can't monkey-patch settings easily, so we build kwargs inline
        _url_override  = urls[0] if urls else settings.TARGET_URL
        _urls_override = urls
    else:
        _url_override  = settings.TARGET_URL
        _urls_override = [settings.TARGET_URL]

    # Rebuild kwargs factories with the (possibly overridden) URLs
    def _url_kw()  -> dict: return {"url":  _url_override}
    def _urls_kw() -> dict: return {"urls": _urls_override}

    registry = _build_registry()

    # Replace the kwargs factories with the URL-aware versions
    resolved: list[tuple[str, Callable, Callable[[], dict]]] = []
    for label, fn, kw_fn in registry:
        if kw_fn is _url_kwarg:
            resolved.append((label, fn, _url_kw))
        elif kw_fn is _urls_kwarg:
            resolved.append((label, fn, _urls_kw))
        else:
            resolved.append((label, fn, kw_fn))

    # Apply phase filter
    if phases:
        resolved = [
            (label, fn, kw_fn)
            for label, fn, kw_fn in resolved
            if any(label.startswith(p) for p in phases)
        ]
        logger.info("Phase filter applied — running %d check(s): %s",
                    len(resolved), [l for l, *_ in resolved])

    raw_findings: List[Finding] = []
    errors: list[tuple[str, str]] = []
    start = time.monotonic()

    for label, fn, kw_fn in resolved:
        logger.info("Running check: %s", label)
        try:
            fn(raw_findings, **kw_fn())
            logger.info(
                "Completed: %s — total findings so far: %d", label, len(raw_findings)
            )
        except Exception as exc:  # noqa: BLE001
            msg = f"{type(exc).__name__}: {exc}"
            logger.error("Check '%s' raised: %s", label, msg)
            errors.append((label, msg))

    duration = time.monotonic() - start
    deduped = _deduplicate(raw_findings)

    logger.info(
        "Collection complete: %d raw → %d deduplicated findings in %.1fs "
        "(%d module error(s))",
        len(raw_findings), len(deduped), duration, len(errors),
    )

    return ScanResult(
        findings=deduped,
        errors=errors,
        duration_seconds=duration,
    )
