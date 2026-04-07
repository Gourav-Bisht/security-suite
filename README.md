# Web Application Security Assessment Suite

An automated black-box and functional security testing framework for locally hosted web applications. The suite crawls the target, runs a battery of security and functional checks, scores every finding with CVSS v3.1, and compiles the results into dual-audience PDF reports — an executive summary and a full technical detail report.

---

## Project Roadmap

![Security Assessment Suite Roadmap](docs/roadmap.svg)

---

## Purpose

Manual security reviews are slow and inconsistent. This suite automates the most common OWASP Top 10 checks so a developer or security engineer can point it at any web application and get a structured, evidence-backed report in minutes.

**What it is:**
- A repeatable, scriptable security baseline for development and staging environments
- A learning tool for developers to understand common vulnerability classes
- A pre-release gate that returns exit code `1` when findings are detected (CI-friendly)

**What it is not:**
- A replacement for a full manual penetration test
- Authorised to run against systems you do not own or have explicit written permission to test

---

## Vulnerability Coverage

| Category | Module | Technique |
|---|---|---|
| SQL Injection | `security/test_sqli.py` | Error-based + time-based blind |
| Cross-Site Scripting | `security/test_xss.py` | Reflected + stored, DOM canary |
| CSRF | `security/test_csrf.py` | Token-stripped replay without Referer/Origin |
| IDOR | `security/test_idor.py` | Sequential ID enumeration, two-tier auth check |
| Security Headers | `security/test_headers.py` | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Misconfiguration | `security/test_misconfig.py` | 25 common sensitive paths (`.git`, `.env`, phpMyAdmin, backups, …) |
| Authentication | `functional/test_auth.py` | Valid login, invalid login rejection, account lockout |
| Session Management | `functional/test_session.py` | HttpOnly, Secure, SameSite cookie flags |
| Access Control | `functional/test_access.py` | RBAC — low-priv and unauthenticated admin access |

---

## Project Structure

```
security-suite/
├── config/
│   ├── settings.py          # All config loaded from .env
│   └── .env.example         # Template — copy to .env and fill in
├── core/
│   ├── driver.py            # Headless Chrome factory (Selenium)
│   ├── http_client.py       # requests.Session wrapper with cookie jar
│   └── finding.py           # Finding dataclass + Severity/Category enums
├── functional/
│   ├── test_auth.py         # Login, lockout checks
│   ├── test_session.py      # Cookie security flags
│   └── test_access.py       # Role-based access control
├── security/
│   ├── test_sqli.py         # SQL injection
│   ├── test_xss.py          # Cross-site scripting
│   ├── test_csrf.py         # CSRF token validation
│   ├── test_idor.py         # Insecure direct object reference
│   ├── test_headers.py      # HTTP security headers
│   └── test_misconfig.py    # Common sensitive path exposure
├── aggregator/
│   ├── collector.py         # Runs all checks, deduplicates findings
│   └── scorer.py            # CVSS v3.1 scoring + ScanSummary stats
├── reporter/
│   ├── charts.py            # Matplotlib severity + category charts
│   ├── executive.py         # Executive summary PDF (ReportLab)
│   └── technical.py         # Technical detail PDF (ReportLab)
├── recon/
│   ├── fingerprint.py       # (stub) Tech stack fingerprinting
│   └── sitemap.py           # (stub) URL inventory builder
├── runner.py                # CLI entry point
└── requirements.txt
```

---

## Requirements

- Python 3.11+
- Google Chrome (ChromeDriver is auto-downloaded by `webdriver-manager`)
- The target web application running and accessible

---

## Installation

```bash
# 1. Clone the repo
git clone <repo-url>
cd security-suite

# 2. Create a virtual environment
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure the target
cp config/.env.example config/.env
```

Edit `config/.env`:

```ini
# Required
TARGET_URL=http://localhost:8080

# Credentials for functional tests
AUTH_USERNAME=admin
AUTH_PASSWORD=yourpassword
LOW_PRIV_USERNAME=user
LOW_PRIV_PASSWORD=userpassword

# Optional tuning
HEADLESS=true
REPORT_DIR=./reports
SQLI_TIME_THRESHOLD_SECONDS=5
LOCKOUT_ATTEMPTS=5
```

---

## Usage

### Full assessment (all phases, both PDFs)

```bash
python runner.py
```

### Override target URL on the command line

```bash
python runner.py --target http://myapp.local:8080
```

### Run only security checks, skip functional and report

```bash
python runner.py --phases security
```

### Run functional + security, generate executive PDF only

```bash
python runner.py --phases functional security report --format executive
```

### Custom output directory + JSON export

```bash
python runner.py --output /tmp/pentest-2024 --json
```

### Full example with all flags

```bash
python runner.py \
  --target http://staging.myapp.com \
  --phases functional security report \
  --format both \
  --output ./reports/sprint-42 \
  --target-name "MyApp v2.3 (Staging)" \
  --tester "Alice Smith" \
  --json \
  --verbose
```

### All CLI flags

| Flag | Default | Description |
|---|---|---|
| `--target URL` | `.env TARGET_URL` | Base URL of the application under test |
| `--phases PHASE …` | `functional security report` | Phases to run (space-separated) |
| `--output DIR` | `.env REPORT_DIR` | Directory for PDFs and screenshots |
| `--format` | `both` | `executive`, `technical`, or `both` |
| `--target-name NAME` | target URL | Human-readable app name on PDF cover |
| `--tester NAME` | `"Security Suite (automated)"` | Tester name on PDF cover |
| `--json` | off | Also write `findings.json` to output dir |
| `--verbose` | off | Enable DEBUG-level logging |

---

## Running with pytest

Each module exposes standard pytest tests marked with `@pytest.mark.functional` or `@pytest.mark.security`.

```bash
# All tests
pytest

# Functional tests only
pytest -m functional

# Security tests only
pytest -m security

# With HTML report
pytest --html=reports/pytest_report.html
```

---

## Output

After a run the output directory contains:

```
reports/
├── executive_report.pdf     # Plain-English summary for stakeholders
├── technical_report.pdf     # Full finding detail for developers
├── findings.json            # Machine-readable findings (--json flag)
├── severity_chart.png       # Embedded in executive PDF
├── category_chart.png       # Embedded in executive PDF
└── screenshots/
    ├── sqli_login_username.png
    ├── xss_reflected_search_q.png
    └── ...
```

### Executive Report pages
1. **Cover** — target, date, tester, overall risk badge
2. **Executive Summary** — risk narrative, key metrics, severity bar chart
3. **Top 5 Findings** — severity badge, title, one-line impact
4. **Recommendations** — prioritised remediation grouped by severity

### Technical Report pages
- **One page per finding**: severity badge, CVSS score + vector, description, numbered steps to reproduce, evidence code blocks, screenshot, remediation, OWASP reference links
- **Appendix**: all raw HTTP evidence grouped by finding ID

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | No findings detected |
| `1` | One or more findings detected |
| `2` | Configuration or runtime error |

Exit code `1` makes the runner suitable as a CI gate:

```yaml
# GitHub Actions example
- name: Security assessment
  run: python runner.py --phases security report
  # Fails the build if any findings are detected
```

---

## CVSS Severity Thresholds

| Score | Severity |
|---|---|
| 9.0 – 10.0 | Critical |
| 7.0 – 8.9 | High |
| 4.0 – 6.9 | Medium |
| 0.1 – 3.9 | Low |
| 0.0 | Info |

---

## Configuration Reference

All settings are read from `config/.env`. Environment variables set in the shell take precedence.

| Variable | Default | Description |
|---|---|---|
| `TARGET_URL` | *(required)* | Base URL of the target application |
| `HEADLESS` | `true` | Run Chrome without a visible window |
| `REPORT_DIR` | `./reports` | Output directory for PDFs and screenshots |
| `AUTH_USERNAME` | `admin` | Username for functional auth tests |
| `AUTH_PASSWORD` | `admin` | Password for functional auth tests |
| `LOW_PRIV_USERNAME` | `user` | Low-privilege username for RBAC tests |
| `LOW_PRIV_PASSWORD` | `user` | Low-privilege password for RBAC tests |
| `SQLI_TIME_THRESHOLD_SECONDS` | `5` | Response delay threshold for time-based SQLi |
| `LOCKOUT_ATTEMPTS` | `5` | Failed logins before lockout is expected |
| `HTTP_TIMEOUT` | `15` | Request timeout in seconds |
| `ZAP_HOST` | `localhost` | OWASP ZAP daemon host |
| `ZAP_PORT` | `8090` | OWASP ZAP daemon port |
| `ZAP_API_KEY` | *(empty)* | OWASP ZAP API key |

---

## Adapting to Your Application

Most selectors and paths are defined as module-level constants and can be overridden without touching test logic:

| File | Constant | What to change |
|---|---|---|
| `functional/test_auth.py` | `LOGIN_PATH`, `SEL_USERNAME`, `SEL_PASSWORD` | Login form selectors |
| `functional/test_access.py` | `ADMIN_ROUTES` | Admin paths for your app |
| `security/test_idor.py` | `ID_PARAM_NAMES`, `MAX_IDS_PER_RUN` | ID parameter names |
| `security/test_misconfig.py` | `PROBE_TARGETS` | Paths to probe |
| `security/test_csrf.py` | `CSRF_TOKEN_NAMES` | CSRF field names |

---

## Ethical Use

This tool is intended for use **only** on systems you own or have explicit written authorisation to test. Unauthorised use against systems you do not control is illegal in most jurisdictions. The authors accept no liability for misuse.
