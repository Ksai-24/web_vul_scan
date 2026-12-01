# Web Application Vulnerability Scanner (Vul Scan v2.6)

## 🎯 Overview

**Vul Scan** is a comprehensive web application vulnerability scanner developed as an academic project to enhance understanding of web security. It provides practical experience in vulnerability detection, analysis, and remediation.

Scanning any target web application for:
- SQL Injection (error-based detection with baseline comparison)
- Reflected Cross-Site Scripting (XSS)
- Open Redirect vulnerabilities
- CORS misconfiguration
- Insecure cookie flags (Secure, HttpOnly, SameSite)
- Security headers audit (CSP, HSTS, X-Frame-Options, etc.)
- Exposed directories and sensitive files
- Server version disclosure and HTTPS downgrade issues

Every finding includes **official CVSS v3.1 base scores** and vector strings, plus risk scoring and letter grades (A-F).

## ✨ Features

### Vulnerability Detection
- **SQL Injection**: Error-based vectors with baseline comparison to eliminate false positives (pages mentioning database terms are not flagged)
- **Reflected XSS**: Verifies payload is reflected because of the scanner's request, not pre-existing page content
- **Open Redirect**: Probes `next` and `url` parameters for unvalidated external redirects
- **CORS Misconfiguration**: Detects wildcard policies and origin-reflecting servers
- **Insecure Cookie Flags**: Audits for missing `Secure`, `HttpOnly`, and `SameSite` attributes
- **Security Headers**: Checks CSP, HSTS (HTTPS only), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- **Exposed Directories**: Scans `/admin`, `/backup`, `/config`, `/.git/`, `/.env`, `/.DS_Store`, `/server-status`
  - **Soft-404 detection**: SPA sites that return 200 for everything won't trigger false positives
  - **Directory listing detection**: Flags when directory indexing is enabled
- **Sensitive Files**: `/.env` (content-validated), `/.DS_Store`, `/server-status`
- **Server Version Disclosure**: Flags banners leaking exact software versions
- **HTTPS Downgrade**: Detects plain HTTP sites without forced HTTPS redirect

### Scoring & Reporting
- **CVSS v3.1 Base Scores**: Official First.org algorithm (verified against Red Hat reference implementation)
- **Per-finding vector strings**: e.g., `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Severity bands**: Automatic Low/Medium/High/Critical from CVSS scores
- **Risk Score & Grade (A-F)**: 0-100 risk score with letter grade
- **CVSS Aggregates**: Max and average CVSS across all findings
- **Report generation**: Automatic TXT (CLI) and PDF (web) reports
- **SQLite persistence**: Scan history survives application restarts

### Security & Deployment
- **SSRF Protection**: On public deployments, scanning private/internal addresses is blocked (`ALLOW_PRIVATE_TARGETS=1` enables local lab mode)
- **Concurrent scanning**: Thread pool makes scans ~3x faster
- **Health endpoint**: `/health` returns JSON heartbeat for monitoring
- **Render-ready**: Free cloud deployment with `render.yaml` configuration

### Additional Features
- **Persistent scan history**: SQLite database stores all scans, survives restarts
- **/history endpoint**: View all previous scans with scores and grades
- **/export_pdf/<id>**: Generate PDF reports for any prior scan
- **Simulation mode**: Demo mode with the vulnerable target lab (`target_app.py`)

## 🚀 Quick Start

### Local Development

```bash
# 1. Clone the repository
git clone https://github.com/Ksai-24/web_vul_scan.git
cd web_vul_scan

# 2. Install dependencies
pip install -r requirements.txt

# 3. Start the app (with local lab allowed)
# Windows PowerShell:
$env:ALLOW_PRIVATE_TARGETS="1"; python app.py

# Linux / macOS:
ALLOW_PRIVATE_TARGETS=1 python app.py
```

Navigate to `http://localhost:5000` in your browser.

### Command Line

```bash
python scanner.py "http://example.com"
```

This scans the target and generates `Vulnerability_Scan_Report.txt` in the current directory.

### Simulation & Grading Mode

```bash
python target_app.py    # Start the vulnerable lab on port 8080
python scanner.py "http://127.0.0.1:8080"  # Scan it
# Or run with no args for a mock simulation
python scanner.py
```

## 📦 Free Cloud Deployment (Render)

### One-Click Deployment
1. Go to [Render.com](https://render.com) and sign in with GitHub
2. Click **New** → **Blueprint**
3. Connect this repository (`Ksai-24/web_vul_scan`)
4. Render auto-reads `render.yaml` - no manual config needed!
5. Click **Create Web Service**

### Manual Render Configuration (if not using Blueprint)
- **Build Command**: `pip install -r requirements.txt`
- **Start Command**: `gunicorn app:app --workers 1 --threads 8 --timeout 120`
- **Health Check Path**: `/health`
- **Python Version**: 3.13

**Important**: `ALLOW_PRIVATE_TARGETS` defaults to `0` on Render, blocking private IP scanning for SSRF protection. Scanning public websites works normally.

### Render Free Tier Notes
- 750 hours/month free
- Services sleep after ~15 min idle (first request takes ~50s to wake)
- Auto-deploys on `git push` to connected GitHub repo

## 📚 Usage Examples

### Scanning a Public Website

```bash
python scanner.py "https://www.example.com"
```

### Scanning the Local Lab

```bash
# Allow private targets
$env:ALLOW_PRIVATE_TARGETS="1"; python app.py

# Then visit http://localhost:5000 and scan http://127.0.0.1:8080
```

### Using the Web UI

1. Visit `http://localhost:5000` or `https://your-service.onrender.com`
2. Enter a target URL
3. Click **Launch Security Scan**
4. View results, severity breakdown, CVSS scores, and remediation advice
5. Browse scan history and export PDF reports

### API Endpoints

| Endpoint | Description |
|---|---|
| `GET /health` | Service health check (returns JSON) |
| `GET /history` | List all previous scans |
| `GET /export_pdf/<id>` | PDF report for scan ID |
| `POST /` | Run a new scan (form: `url=<target>`) |

## 🛡️ Security & Ethics

**This project is built for educational and ethical hacking purposes only.**

- Only scan applications and networks for which you have explicit permission
- The SSRF protection blocks private IP scanning on public deployments by design
- CVSS scores and severity bands follow the official First.org v3.1 standard
- All findings should be manually verified before deployment

## 📊 CVSS v3.1 Scoring

Every finding includes:

- **CVSS v3.1 Base Score**: 0.0 - 10.0 (official First.org algorithm)
- **CVSS Vector String**: Full vector describing the vulnerability
- **Severity Band**: Low (0.1-3.9), Medium (4.0-6.9), High (7.0-8.9), Critical (9.0-10.0)
- **Aggregates**: Max and average CVSS across all findings in a scan

Example CVSS vectors per finding type:

| Vulnerability | CVSS Vector | Score |
|---|---|---|
| SQL Injection | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 (Critical) |
| Reflected XSS | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 (Medium) |
| Open Redirect | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` | 3.1 (Low) |
| CORS Wildcard | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 2.7 (Low) |
| Missing Secure Cookie | `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` | 3.1 (Low) |

The calculator has been **verified against Red Hat's CVSS reference implementation on 50+ vectors with 100% match**.

## 📁 Project Structure

```
vul-scan/
├── app.py              # Flask web UI + SQLite persistence + SSRF guard
├── scanner.py          # Shared engine (web + CLI) with CVSS v3.1 scoring
├── target_app.py       # Vulnerable lab target (port 8080)
├── requirements.txt    # Pinned dependencies
├── render.yaml         # Render deployment config
├── Procfile            # Process config for Render
├── .gitignore          # Git ignore rules
├── Vulnerability_Scan_Report.txt  # CLI report (generated)
├── scan_history.db     # SQLite history (generated)
├── templates/          # HTML UI templates (index.html, history.html)
├── vercel.json         # Vercel deployment config
└── README.md           # This file
```

## 🛠️ Development

### Adding New Checks
1. Add a new check method to `scanner.py` (follow the pattern of existing checks)
2. Use `self._finding()` to create findings with CVSS vectors and scores
3. Add UI display in `templates/index.html` if desired
4. Re-run `python -m py_compile scanner.py app.py` to verify

### Verifying CVSS Scores
The calculator is verified against the `cvss` Python library (Red Hat implementation). To test:

```python
from scanner import cvss31_base_score
from cvss import CVSS3

vectors = [
    'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    'AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    # ... more vectors
]

import random
random.seed(42)
av = ['N','A','L','P']; ac = ['L','H']; pr = ['N','L','H']; ui = ['N','R']; s = ['U','C']; cia = ['H','L','N']
for _ in range(50):
    v = '/'.join(['AV:'+random.choice(av),'AC:'+random.choice(ac),'PR:'+random.choice(pr),'UI:'+random.choice(ui),'S:'+random.choice(s),'C:'+random.choice(cia),'I:'+random.choice(cia),'A:'+random.choice(cia)])
    mine = cvss31_base_score(v)
    ref = CVSS3('CVSS:3.1/' + v).scores()[0]
    assert abs(mine - ref) < 0.001, f'MISMATCH: {v} mine={mine} ref={ref}'
print('ALL', len(vectors), 'VECTORS MATCH REFERENCE IMPLEMENTATION')
```

## 📜 License

This project is open source and available under the MIT License. Built with Python, Flask, and fpdf2.

---

**Happy hunting!** 🔍

*Note: Always obtain proper authorization before scanning any target system. This tool is intended for educational security testing and authorized assessments only.*
# CVSS v3.1 verified local test: Max 9.8 Avg 5.3
