# Command Reference

## Setup

```bash
# Activate virtual environment
source /Users/gourav/Desktop/Projects/Git/.venv/bin/activate

# Go to project
cd /Users/gourav/Desktop/Projects/Git/security-suite
```

---

## Change Target

**In .env file:**
```bash
# Edit config/.env and set:
TARGET_URL=https://your-target.com
```

**On command line (one-time override):**
```bash
python runner.py --target https://your-target.com
```

---

## Run Commands

### Full scan (security + functional + both PDFs)
```bash
python runner.py
```

### Security checks only
```bash
python runner.py --phases security report
```

### Functional checks only (needs credentials in .env)
```bash
python runner.py --phases functional report
```

### Security + functional, executive PDF only
```bash
python runner.py --phases functional security report --format executive
```

### Security only, skip PDF
```bash
python runner.py --phases security
```

### Custom target + output folder
```bash
python runner.py --target https://your-target.com --output ./reports/run-01 --target-name "My App" --tester "Your Name"
```

### Save findings as JSON too
```bash
python runner.py --json
```

### Verbose / debug output
```bash
python runner.py --verbose
```

### Full example with all flags
```bash
python runner.py \
  --target https://www.yisocial.com \
  --phases functional security report \
  --format both \
  --output ./reports/yisocial \
  --target-name "YiSocial" \
  --tester "Gourav" \
  --json \
  --verbose
```

---

## Phases

| Phase | What it runs |
|---|---|
| `functional` | Login, session cookies, role-based access |
| `security` | Headers, misconfig, SQLi, XSS, CSRF, IDOR |
| `report` | Generate PDF report(s) |

---

## Report Formats

| Flag | Output |
|---|---|
| `--format both` | executive_report.pdf + technical_report.pdf |
| `--format executive` | executive_report.pdf only |
| `--format technical` | technical_report.pdf only |

---

## pytest (individual modules)

```bash
# All tests
pytest

# Security tests only
pytest -m security

# Functional tests only
pytest -m functional

# With HTML report
pytest --html=reports/pytest_report.html
```

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | No findings |
| `1` | Findings detected |
| `2` | Config / runtime error |
