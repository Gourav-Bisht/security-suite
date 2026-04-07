# Getting Started — Step by Step Guide

---

## Step 1: Install Python 3.11

```bash
brew install python@3.11
```

Verify:
```bash
python3.11 --version
# Expected: Python 3.11.x
```

---

## Step 2: Create Virtual Environment

```bash
python3.11 -m venv /Users/gourav/Desktop/Projects/Git/.venv
```

---

## Step 3: Activate Virtual Environment

```bash
source /Users/gourav/Desktop/Projects/Git/.venv/bin/activate
```

You will see `(.venv)` at the start of your terminal prompt.

---

## Step 4: Install Dependencies

```bash
cd /Users/gourav/Desktop/Projects/Git/security-suite
pip install -r requirements.txt
```

Wait for all packages to install. This may take 2–3 minutes on first run.

---

## Step 5: Configure Target

Open `config/.env` and set your target:

```ini
TARGET_URL=https://your-target.com

# Only needed for functional tests (login/session/access checks)
AUTH_USERNAME=admin
AUTH_PASSWORD=yourpassword
LOW_PRIV_USERNAME=user
LOW_PRIV_PASSWORD=userpassword
```

> Only run this tool against applications you own or have explicit written permission to test.

---

## Step 6: Run the Suite

### Option A — Security checks only (no credentials needed)
```bash
python runner.py --phases security report --target-name "My App" --tester "Your Name"
```

### Option B — Full scan (needs credentials in .env)
```bash
python runner.py --phases functional security report --target-name "My App" --tester "Your Name"
```

### Option C — Override target on command line
```bash
python runner.py --target https://your-target.com --phases security report
```

---

## Step 7: View Reports

Reports are saved to `security-suite/reports/`:

```
reports/
├── executive_report.pdf   ← summary for stakeholders
├── technical_report.pdf   ← full detail for developers
├── severity_chart.png
├── category_chart.png
└── screenshots/
```

Open the PDFs to review findings, CVSS scores, and remediation steps.

---

---

# Possible Errors and Solutions

---

### Error: `zsh: command not found: python3.11`

**Cause:** Python 3.11 is not installed.

**Fix:**
```bash
brew install python@3.11
```

---

### Error: `zsh: command not found: pip`

**Cause:** macOS does not alias `pip` by default.

**Fix:** Use `pip3` or activate the venv first:
```bash
source /Users/gourav/Desktop/Projects/Git/.venv/bin/activate
pip install -r requirements.txt
```

---

### Error: `RecursionError: maximum recursion depth exceeded` (matplotlib)

**Cause:** matplotlib is not compatible with Python 3.14.

**Fix:** Use Python 3.11 (see Step 1 and Step 2 above).

---

### Error: `ERROR: Could not open requirements file: requirements.txt`

**Cause:** You are in the wrong directory.

**Fix:**
```bash
cd /Users/gourav/Desktop/Projects/Git/security-suite
pip install -r requirements.txt
```

---

### Error: `EnvironmentError: TARGET_URL is not set`

**Cause:** `config/.env` is missing or `TARGET_URL` is empty.

**Fix:**
```bash
cp config/.env.example config/.env
# Then edit config/.env and set TARGET_URL=https://your-target.com
```

---

### Error: `ModuleNotFoundError: No module named 'selenium'`

**Cause:** Virtual environment is not activated or dependencies not installed.

**Fix:**
```bash
source /Users/gourav/Desktop/Projects/Git/.venv/bin/activate
pip install -r requirements.txt
```

---

### Error: `SessionNotCreatedException: Message: session not created`

**Cause:** ChromeDriver version does not match installed Chrome version.

**Fix:** `webdriver-manager` auto-downloads the correct driver. Make sure Google Chrome is installed:
```bash
# Check Chrome is installed
/Applications/Google\ Chrome.app/Contents/MacOS/Google\ Chrome --version
```
If Chrome is missing, download it from https://www.google.com/chrome/

---

### Error: `ConnectionRefusedError` or `requests.exceptions.ConnectionError`

**Cause:** The target URL is unreachable or the app is not running.

**Fix:**
- Check the target URL is correct in `config/.env`
- Confirm the app is running and accessible in your browser
- If testing a local app, make sure the server is started

---

### Error: `SSL: CERTIFICATE_VERIFY_FAILED`

**Cause:** Self-signed or invalid SSL certificate on the target.

**Fix:** This is handled automatically — the suite ignores SSL errors for local/staging targets. If it still fails, check that `TARGET_URL` uses the correct protocol (`https://` vs `http://`).

---

### Error: `PermissionError: [Errno 13]` when writing reports

**Cause:** The `reports/` directory is not writable.

**Fix:**
```bash
chmod 755 /Users/gourav/Desktop/Projects/Git/security-suite/reports
```

---

### Error: `Report generation failed` in terminal

**Cause:** Usually a missing screenshot or bad data in a Finding.

**Fix:** Run with `--verbose` to see the full error:
```bash
python runner.py --phases security report --verbose
```

---

### Warning: `N module error(s) during scan`

**Cause:** One or more test modules failed (e.g. login form not found, no forms on page).

**This is not fatal** — the scan continues and other modules still run. Review the error labels printed in the terminal. Common causes:
- Login form selectors don't match your app → edit constants in `functional/test_auth.py`
- No forms found on target pages → SQLi/XSS/CSRF modules find nothing to test (expected for SPAs)

---

### Findings show 0 results unexpectedly

**Cause:** The app may use JavaScript rendering (SPA/React/Vue) — HTTP-only checks cannot see dynamic content.

**Fix:** Selenium-based checks (XSS, auth) handle JS rendering. For APIs, point the suite at an endpoint that returns HTML forms, or extend the modules for JSON/API targets.

---

## Quick Restart Checklist

Every new terminal session, run these two lines before anything else:

```bash
source /Users/gourav/Desktop/Projects/Git/.venv/bin/activate
cd /Users/gourav/Desktop/Projects/Git/security-suite
```

Then you are ready to run `python runner.py`.
