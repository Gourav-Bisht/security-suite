"""
Security Suite — CLI entry point.

Usage examples:

  # Full assessment against .env target, both PDFs
  python runner.py

  # Override target URL
  python runner.py --target http://myapp.local:8080

  # Run only functional + security phases, skip report
  python runner.py --phases functional security

  # Run everything, executive report only, custom output dir
  python runner.py --output /tmp/reports --format executive

  # Run only the security phase
  python runner.py --phases security

Phases (in execution order):
  functional  — auth, session, access-control checks
  security    — headers, misconfig, SQLi, XSS, CSRF, IDOR
  report      — generate PDF(s) from collected findings
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import List, Optional

# ---------------------------------------------------------------------------
# Logging setup — must happen before any project imports so every module
# picks up the configured handlers.
# ---------------------------------------------------------------------------

def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    fmt   = "%(asctime)s  %(levelname)-8s  %(name)s — %(message)s"
    datefmt = "%H:%M:%S"
    logging.basicConfig(level=level, format=fmt, datefmt=datefmt,
                        stream=sys.stdout)
    # Suppress noisy third-party loggers
    for noisy in ("selenium", "urllib3", "matplotlib", "PIL",
                  "webdriver_manager", "httpx"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


logger = logging.getLogger("runner")

# ---------------------------------------------------------------------------
# ANSI colour helpers (degrade gracefully on Windows)
# ---------------------------------------------------------------------------

_ANSI = sys.stdout.isatty() and os.name != "nt"

def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _ANSI else text

def bold(t):    return _c(t, "1")
def red(t):     return _c(t, "31")
def green(t):   return _c(t, "32")
def yellow(t):  return _c(t, "33")
def cyan(t):    return _c(t, "36")
def grey(t):    return _c(t, "90")

_SEV_COLOR = {
    "Critical": lambda t: _c(t, "1;31"),
    "High":     lambda t: _c(t, "31"),
    "Medium":   lambda t: _c(t, "33"),
    "Low":      lambda t: _c(t, "34"),
    "Info":     lambda t: _c(t, "90"),
}

def _sev(label: str) -> str:
    fn = _SEV_COLOR.get(label, lambda t: t)
    return fn(f"[{label:^8}]")


# ---------------------------------------------------------------------------
# Progress printer
# ---------------------------------------------------------------------------

def _banner() -> None:
    print()
    print(bold("╔══════════════════════════════════════════════════════╗"))
    print(bold("║      Web Application Security Assessment Suite       ║"))
    print(bold("╚══════════════════════════════════════════════════════╝"))
    print()


def _section(title: str) -> None:
    print()
    print(bold(cyan(f"▶  {title}")))
    print(grey("─" * 56))


def _ok(msg: str) -> None:
    print(f"  {green('✓')}  {msg}")


def _warn(msg: str) -> None:
    print(f"  {yellow('!')}  {msg}")


def _err(msg: str) -> None:
    print(f"  {red('✗')}  {msg}")


def _finding_line(f) -> None:
    from core.finding import Severity
    badge = _sev(f.severity.value)
    title = f.title if len(f.title) <= 70 else f.title[:67] + "…"
    print(f"    {badge}  {title}")


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

ALL_PHASES = ["functional", "security", "report"]

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python runner.py",
        description="Automated web application security assessment suite.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--target", "-t",
        metavar="URL",
        default=None,
        help="Target base URL (overrides TARGET_URL in .env)",
    )
    p.add_argument(
        "--phases", "-p",
        nargs="+",
        metavar="PHASE",
        choices=ALL_PHASES,
        default=ALL_PHASES,
        help=f"Phases to run: {ALL_PHASES}  (default: all)",
    )
    p.add_argument(
        "--output", "-o",
        metavar="DIR",
        default=None,
        help="Directory for PDFs and screenshots (overrides REPORT_DIR in .env)",
    )
    p.add_argument(
        "--format", "-f",
        choices=["executive", "technical", "both"],
        default="both",
        help="Which PDF report(s) to generate (default: both)",
    )
    p.add_argument(
        "--tester",
        default="Security Suite (automated)",
        help="Tester name embedded in the PDF reports",
    )
    p.add_argument(
        "--target-name",
        default=None,
        help="Human-readable application name for report cover page",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="Also save findings as JSON to <output>/findings.json",
    )
    p.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable DEBUG-level logging",
    )
    return p


# ---------------------------------------------------------------------------
# Phase runners
# ---------------------------------------------------------------------------

def _phase_functional(urls: list[str]) -> tuple:
    """
    Run functional checks (auth, session, access control).
    Returns (findings, errors).
    """
    from aggregator.collector import collect
    result = collect(
        urls=urls,
        phases=["auth", "session", "access"],
    )
    return result.findings, result.errors


def _phase_security(urls: list[str]) -> tuple:
    """
    Run security checks (headers, misconfig, SQLi, XSS, CSRF, IDOR).
    Returns (findings, errors).
    """
    from aggregator.collector import collect
    result = collect(
        urls=urls,
        phases=["security"],
    )
    return result.findings, result.errors


def _phase_all(urls: list[str]) -> tuple:
    """Run all phases in a single collect() call."""
    from aggregator.collector import collect
    result = collect(urls=urls)
    return result.findings, result.errors, result.duration_seconds


# ---------------------------------------------------------------------------
# Reporting phase
# ---------------------------------------------------------------------------

def _phase_report(
    findings,
    summary,
    report_format: str,
    target_name: str,
    tester: str,
) -> list[str]:
    """Build PDF(s) and return their paths."""
    paths = []

    if report_format in ("executive", "both"):
        from reporter.executive import build_executive_report
        path = build_executive_report(
            findings=findings,
            summary=summary,
            target_name=target_name,
            tester=tester,
        )
        paths.append(path)
        _ok(f"Executive report → {bold(path)}")

    if report_format in ("technical", "both"):
        from reporter.technical import build_technical_report
        path = build_technical_report(
            findings=findings,
            target_name=target_name,
            tester=tester,
        )
        paths.append(path)
        _ok(f"Technical report → {bold(path)}")

    return paths


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> int:
    """
    CLI entry point. Returns exit code (0 = success, 1 = findings detected,
    2 = configuration / runtime error).
    """
    parser = _build_parser()
    args   = parser.parse_args(argv)

    _configure_logging(args.verbose)
    _banner()

    # ------------------------------------------------------------------
    # Apply CLI overrides before any project module reads settings
    # ------------------------------------------------------------------
    if args.target:
        os.environ["TARGET_URL"] = args.target
        logger.debug("TARGET_URL overridden to: %s", args.target)

    if args.output:
        os.environ["REPORT_DIR"] = args.output
        logger.debug("REPORT_DIR overridden to: %s", args.output)

    # Now safe to import settings (it reads env vars once on import)
    try:
        from config import settings
    except EnvironmentError as exc:
        _err(str(exc))
        print()
        print("  Copy config/.env.example → config/.env and set TARGET_URL.")
        return 2

    target_name = args.target_name or settings.TARGET_URL
    urls        = [settings.TARGET_URL]

    print(f"  {bold('Target')}     : {cyan(settings.TARGET_URL)}")
    print(f"  {bold('Phases')}     : {', '.join(args.phases)}")
    print(f"  {bold('Report dir')} : {settings.REPORT_DIR}")
    print(f"  {bold('Format')}     : {args.format}")
    print(f"  {bold('Started')}    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    # ------------------------------------------------------------------
    # Collect findings across requested phases
    # ------------------------------------------------------------------
    all_findings: list = []
    all_errors:   list = []
    wall_start = time.monotonic()

    run_functional = "functional" in args.phases
    run_security   = "security"   in args.phases
    run_report     = "report"     in args.phases

    if run_functional and run_security:
        # Efficient: single collect() call for both
        _section("Running all assessment checks")
        try:
            findings, errors, duration = _phase_all(urls)
            all_findings = findings
            all_errors   = errors
        except Exception as exc:
            _err(f"Collection failed: {exc}")
            logger.exception("Unhandled error during collection")
            return 2

    elif run_functional:
        _section("Running functional checks")
        try:
            findings, errors = _phase_functional(urls)
            all_findings += findings
            all_errors   += errors
        except Exception as exc:
            _err(f"Functional phase failed: {exc}")
            logger.exception("Functional phase error")
            return 2

    elif run_security:
        _section("Running security checks")
        try:
            findings, errors = _phase_security(urls)
            all_findings += findings
            all_errors   += errors
        except Exception as exc:
            _err(f"Security phase failed: {exc}")
            logger.exception("Security phase error")
            return 2

    # ------------------------------------------------------------------
    # Score findings
    # ------------------------------------------------------------------
    if all_findings:
        from aggregator.scorer import score_findings, summarise
        score_findings(all_findings)
        summary = summarise(all_findings)
    else:
        from aggregator.scorer import ScanSummary, summarise
        from core.finding import Severity
        summary = summarise([])

    # ------------------------------------------------------------------
    # Print results summary
    # ------------------------------------------------------------------
    wall_elapsed = time.monotonic() - wall_start

    _section("Assessment Results")
    print(f"  Total findings  : {bold(str(summary.total))}")
    print(f"  Overall risk    : {_sev(summary.overall_risk.value)}")
    print(f"  CVSS max / avg  : {summary.cvss_max:.1f} / {summary.cvss_avg:.1f}")
    print(f"  Elapsed         : {wall_elapsed:.1f}s")

    if summary.by_severity:
        print()
        print(f"  {bold('By severity:')}")
        from core.finding import Severity
        for sev in (Severity.CRITICAL, Severity.HIGH,
                    Severity.MEDIUM, Severity.LOW, Severity.INFO):
            count = summary.by_severity.get(sev, 0)
            if count:
                print(f"    {_sev(sev.value)}  {count}")

    if all_findings:
        print()
        print(f"  {bold('Findings:')}")
        for f in all_findings:
            _finding_line(f)

    if all_errors:
        print()
        _warn(f"{len(all_errors)} module error(s) during scan:")
        for label, msg in all_errors:
            print(f"    {yellow(label)} — {grey(msg)}")

    # ------------------------------------------------------------------
    # JSON export
    # ------------------------------------------------------------------
    if args.json and all_findings:
        json_path = settings.REPORT_DIR / "findings.json"
        try:
            with open(json_path, "w", encoding="utf-8") as fh:
                json.dump(
                    [f.to_dict() for f in all_findings],
                    fh, indent=2, default=str,
                )
            _ok(f"JSON findings → {bold(str(json_path))}")
        except OSError as exc:
            _warn(f"Could not write JSON: {exc}")

    # ------------------------------------------------------------------
    # Report generation
    # ------------------------------------------------------------------
    if run_report:
        _section("Generating PDF reports")
        try:
            _phase_report(
                findings=all_findings,
                summary=summary,
                report_format=args.format,
                target_name=target_name,
                tester=args.tester,
            )
        except Exception as exc:
            _err(f"Report generation failed: {exc}")
            logger.exception("Report generation error")
            return 2
    else:
        print()
        _warn("Report phase skipped (not in --phases). Run with --phases report to generate PDFs.")

    # ------------------------------------------------------------------
    # Exit code
    # ------------------------------------------------------------------
    print()
    if summary.total == 0:
        print(green(bold("  ✓  No findings detected. Assessment complete.")))
        return 0
    else:
        from core.finding import Severity
        critical_count = summary.by_severity.get(Severity.CRITICAL, 0)
        high_count     = summary.by_severity.get(Severity.HIGH,     0)
        if critical_count or high_count:
            print(red(bold(
                f"  ✗  {summary.total} finding(s) detected "
                f"({critical_count} critical, {high_count} high). "
                "Immediate remediation required."
            )))
        else:
            print(yellow(bold(
                f"  !  {summary.total} finding(s) detected. "
                "Review the report and schedule remediation."
            )))
        return 1


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    sys.exit(main())
