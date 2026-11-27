# VulnSight — Full Project Manual

> **Version**: 0.1.0  
> **Last updated**: November 2026  
> **Purpose**: Local, low-impact web security assessment for authorized targets only.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Architecture](#2-architecture)
3. [Prerequisites & Installation](#3-prerequisites--installation)
4. [Running the Application](#4-running-the-application)
5. [How to Use the UI](#5-how-to-use-the-ui)
6. [API Reference](#6-api-reference)
7. [SQL Injection Module — Full Guide](#7-sql-injection-module--full-guide)
   - 7.1 [Passive Detection](#71-passive-detection-error-based)
   - 7.2 [Injection Point Discovery](#72-injection-point-discovery)
   - 7.3 [Active Error-Based Probing](#73-active-error-based-probing)
   - 7.4 [Time-Based Blind SQLi Probing](#74-time-based-blind-sqli-probing)
   - 7.5 [Manual Testing Guide](#75-manual-testing-guide)
   - 7.6 [Automatic Testing Guide](#76-automatic-testing-guide)
8. [All Other Checks](#8-all-other-checks)
9. [Running Tests](#9-running-tests)
10. [Linting & Code Quality](#10-linting--code-quality)
11. [Project File Map](#11-project-file-map)
12. [Glossary](#12-glossary)

---

## 1. Project Overview

VulnSight is a **local, Python-based web security scanner** designed to assess authorized targets without destructive or rate-violating probes. It runs as a FastAPI web application and exposes:

- A **browser UI** at `http://localhost:8000`
- A **REST API** at `http://localhost:8000/api/`
- A **Swagger/OpenAPI** docs page at `http://localhost:8000/docs`

### What it checks

| Category | Method |
|---|---|
| SQL Injection (passive) | Error pattern matching in response body |
| SQL Injection (active, error-based) | Sending `'`, `''`, `1 OR 1=1--` payloads |
| SQL Injection (active, time-based blind) | `SLEEP()` / `WAITFOR DELAY` / `pg_sleep()` payloads |
| XSS / Script Injection | Pattern scan in HTML `<script>` tags |
| Security Headers | Missing `X-Frame-Options`, `CSP`, `HSTS`, etc. |
| Cookies | Missing `HttpOnly`, `Secure`, `SameSite` flags |
| TLS / HTTPS | Certificate validity, protocol version |
| SSRF Indicators | Cloud metadata endpoint probes, URL params |
| Exposed Paths | `robots.txt`, `sitemap.xml`, `.env`, `backup.sql` etc. |
| Injection Point Discovery | Form fields and URL parameters surface for testing |

### Design constraints (by design)

- **No exploitation** — only detection payloads
- **Pinned DNS** — cannot be redirected to internal networks
- **Bounded reads** — max 64 KB response body
- **Budget limits** — total probe requests capped per scan
- **Opt-in active scanning** — passive by default

---

## 2. Architecture

```
vulnviaopencode/
├── app/
│   ├── main.py                  # FastAPI routes + request models
│   ├── database.py              # SQLite-backed scan history (SQLAlchemy)
│   ├── __init__.py
│   ├── scanner/
│   │   ├── engine.py            # Orchestrates all checks for one scan
│   │   ├── http_client.py       # SafeClient — pinned, bounded HTTP transport
│   │   ├── target_validation.py # URL allow/deny + DNS resolution
│   │   ├── sql_injection.py     # Passive + active SQLi (error + time-based)
│   │   ├── findings.py          # Finding dataclass + severity helpers
│   │   ├── headers.py           # HTTP security header checks
│   │   ├── cookies.py           # Cookie flag checks
│   │   ├── tls_checks.py        # TLS certificate inspection
│   │   ├── ssrf_indicators.py   # SSRF metadata + param detection
│   │   ├── exposed_paths.py     # Fixed-path probe classification
│   │   └── script_injection.py  # XSS / DOM script injection patterns
│   ├── static/
│   │   ├── app.js               # Dashboard JavaScript (fetch + render)
│   │   ├── style.css            # Styles (dark mode, glassmorphism)
│   │   └── sqli-cheatsheet.html # SQL injection manual reference
│   └── templates/
│       ├── index.html           # Main dashboard page
│       └── report.html          # Printable HTML report template
├── tests/
│   ├── test_api.py              # API route tests (FastAPI TestClient)
│   ├── test_engine.py           # Engine integration tests
│   ├── test_reports.py          # Report template tests
│   ├── test_scanner.py          # Scanner unit tests
│   ├── test_sqli_probe.py       # SQLi prober + URL redaction tests
│   └── test_vuln_checks.py      # Individual check unit tests
├── reports/
│   └── MANUAL.md                # This file
├── data/                        # SQLite database (auto-created)
├── requirements.txt             # Production dependencies
├── requirements-dev.txt         # Dev dependencies (includes pytest, ruff)
└── pyproject.toml               # Ruff and pytest configuration
```

### Request flow

```
Browser / curl
    |
    v
FastAPI (main.py)
    |-- POST /api/scans -----------------> engine.run_scan()
    |                                          |
    |                                   SafeClient.get()
    |                                          |  (pinned DNS, bounded)
    |                                   Target Server
    |                                          |
    |                                   checks (passive)
    |                                   +-- headers.py
    |                                   +-- cookies.py
    |                                   +-- sql_injection.py (passive)
    |                                   +-- script_injection.py
    |                                   +-- ssrf_indicators.py
    |                                   +-- exposed_paths.py
    |                                   +-- tls_checks.py
    |                                          |
    |                                   active probes (opt-in)
    |                                   +-- probe_injection_points()
    |                                   +-- probe_time_based()
    |                                          |
    |<-- JSON result <--------------------------+
    |
    v
database.save_scan()  -> SQLite
```

---

## 3. Prerequisites & Installation

### Requirements

- **Python 3.11+**
- **pip** or **uv** (uv recommended for speed)
- No external databases required (SQLite is embedded)

### Step 1 — Clone or navigate to the project

```bash
cd /home/swaroop/vulnviaopencode
```

### Step 2 — Create virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
```

### Step 3 — Install dependencies

```bash
# Production + dev dependencies
pip install -r requirements-dev.txt
```

Or with `uv` (faster):

```bash
uv pip install -r requirements-dev.txt
```

### Step 4 — Verify installation

```bash
python -c "from app.main import app; print('OK')"
```

Expected output: `OK`

---

## 4. Running the Application

### Start the development server

```bash
source .venv/bin/activate
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

| Flag | Meaning |
|---|---|
| `--host 0.0.0.0` | Listen on all interfaces (accessible from LAN) |
| `--port 8000` | Port (change if 8000 is in use) |
| `--reload` | Auto-restart on code changes (dev mode) |

### Access the app

| URL | Description |
|---|---|
| `http://localhost:8000` | Main dashboard |
| `http://localhost:8000/docs` | Interactive Swagger API docs |
| `http://localhost:8000/health` | Health check (`{"status":"ok"}`) |
| `http://localhost:8000/api/scans` | Scan history (JSON) |

### Stop the server

Press `Ctrl+C` in the terminal.

---

## 5. How to Use the UI

### Running a Scan

1. Open `http://localhost:8000` in your browser
2. Enter the **target URL** (e.g., `http://testphp.vulnweb.com/`)
3. Check **"I confirm I am authorized to assess this target"** (required)
4. Optional settings:
   - **Local lab mode** — disables DNS restrictions for `127.0.0.1`, `localhost`, `10.x.x.x`
   - **Path checks** — probes `robots.txt`, `.env`, backup files, etc.
   - **Active SQL injection check** — sends error-based payloads during the initial scan
5. Click **"Run assessment"**

### Reading Results

After scanning, the results panel shows:

- **TLS strip** — green lock (OK), yellow warning, red unlocked (no HTTPS)
- **Summary bar** — counts of Critical / High / Medium / Low / Info findings
- **Category filter tabs** — click to filter findings by type
- **Finding cards** — each shows severity, title, evidence, rationale, remediation
- **Injection Points panel** — table of discovered URL params and form fields

### SQL Injection Field Selection (Phase 2)

After a scan detects injection points:

1. The **Injection Points** panel shows a table of discovered parameters
2. Each row has a **checkbox** — tick the ones you want to test
3. Enable the **Time-based blind** toggle to also run timing analysis
4. Click **"Test Selected Fields"** (green button)
5. Results appear below — per-field status: `triggered` / `no-change` / `skipped`

### Exporting Results

After a scan, two export buttons appear:

| Button | Format |
|---|---|
| Download JSON | Full scan result as `.json` |
| Download HTML Report | Printable, escaped HTML report |

---

## 6. API Reference

### `GET /health`
Returns `{"status": "ok"}` — use for liveness probes.

### `GET /api/scans`
Returns array of recent scans (last 50).

### `POST /api/scans`
Run a new scan.

**Request body:**
```json
{
  "url": "https://example.com/search?q=test",
  "authorized": true,
  "local_lab": false,
  "path_checks": true,
  "active_sqli": false
}
```

**Response:** Full scan result JSON.

### `GET /api/scans/{scan_id}`
Retrieve one scan by ID.

### `POST /api/scans/{scan_id}/sqli-probe`
Run targeted SQLi probes on selected parameters from an existing scan.

**Request body:**
```json
{
  "authorized": true,
  "selected_params": ["id", "search"],
  "local_lab": false,
  "time_based": false
}
```

**Response:**
```json
{
  "scan_id": "...",
  "target": "https://example.com/",
  "probed_params": ["id", "search"],
  "results": [
    {
      "point": {"name": "id", "source": "URL parameter", ...},
      "payload": "'",
      "status": "triggered",
      "detail": "SQL error triggered by payload ...",
      "finding": { ... }
    }
  ]
}
```

**Statuses:**

| Status | Meaning |
|---|---|
| `triggered` | A new SQL error (or timing delay) was detected |
| `suspicious` | Timing delay detected but below high-confidence threshold |
| `no-change` | Payload sent, no new error or timing difference detected |
| `skipped` | Form field (POST) — out of automated scope |
| `not-selected` | Parameter not checked (user did not select it) |
| `error` | Network/HTTP error during probe |

### `GET /api/scans/{scan_id}/report.json`
Download scan as JSON attachment.

### `GET /api/scans/{scan_id}/report.html`
Download printable HTML report.

---

## 7. SQL Injection Module — Full Guide

### 7.1 Passive Detection (Error-Based)

**What it does**: Scans the original HTTP response body for patterns that look like database error messages leaked to the user.

**When it runs**: Always — every scan.

**Patterns detected** (examples):

| DB | Pattern |
|---|---|
| MySQL | `You have an error in your SQL syntax` |
| PostgreSQL | `ERROR: unterminated quoted string` |
| MSSQL | `Unclosed quotation mark after the character string` |
| SQLite | `SQLite3::query(): Unable to prepare statement` |
| Oracle | `ORA-01756` |
| Django | `django.db.utils.OperationalError` |
| SQLAlchemy | `sqlalchemy.exc.OperationalError` |
| Generic | `Database error`, `SQL query failed` |

**Severity**: High (specific DB error), Low (generic "database error").

---

### 7.2 Injection Point Discovery

**What it does**: Parses the HTML response to find form fields and URL parameters that may reach SQL queries.

Each point is classified by risk:
- `High` — name matches known high-risk patterns (`id`, `search`, `user`, `email`, etc.) **or** type is `password`/`hidden`
- `Medium` — otherwise

**Output** (`injection_points` array in results):
```json
[
  {
    "name": "id",
    "location": "https://example.com/product?id=1",
    "source": "URL parameter",
    "risk": "High",
    "note": "Parameter name suggests a database lookup"
  }
]
```

---

### 7.3 Active Error-Based Probing

**What it does**: Sends SQLi payloads to URL GET parameters and checks if a new SQL error appears.

**Payloads** (safe, non-destructive):

| Payload | Purpose |
|---|---|
| `'` | Single quote — triggers most basic syntax errors |
| `''` | Double single quote — tests escaping |
| `1 OR 1=1--` | Boolean tautology with comment |

**Limits**: Every resolved payload is sent to every selected parameter; no per-parameter cap or request throttle. The stop control remains active.

**Finding raised**: Severity High, Confidence High.

---

### 7.4 Time-Based Blind SQLi Probing

**What it does**: Sends time-delay payloads and measures response time. If the response takes significantly longer than baseline, the payload was interpreted by the database.

**When it runs**: When `time_based: true` is set in the probe request.

**Payloads**:

| Payload | DB Target |
|---|---|
| `1' AND SLEEP(2)--` | MySQL |
| `1; WAITFOR DELAY '0:0:2'--` | MSSQL |
| `1' AND pg_sleep(2)--` | PostgreSQL |
| `1 AND SLEEP(2)` | MySQL (no quote) |
| `' OR SLEEP(2)#` | MySQL (hash comment) |
| `1; SELECT pg_sleep(2)--` | PostgreSQL (stacked) |
| `1' AND 1=SLEEP(2)--` | MySQL (expression) |

**Detection thresholds**:

| Delta | Status | Confidence |
|---|---|---|
| ≥ 1800ms above baseline | `triggered` | High |
| 800ms – 1799ms above baseline | `suspicious` | Medium |
| < 800ms above baseline | `no-change` | — |

**Finding raised when triggered**:
- **Title**: `Time-based blind SQL injection confirmed on parameter 'X'`
- **Severity**: High
- **Evidence**: `Baseline: Xms, Probe: Yms, Delta: Zms, Payload: '...'`

**Why time-based matters**: Many production apps suppress SQL error output but are still vulnerable. Time-based blind injection works even when error messages are hidden.

---

### 7.5 Manual Testing Guide

Use the **Manual** flow when you want full control, or for POST form body injection.

**Step-by-step (UI)**:
1. Run a scan (passive, no active_sqli checkbox)
2. Review the **Injection Points** panel — note `High` risk params
3. Click the **SQLi Cheatsheet** link for payload reference
4. For GET params: check fields in UI → click "Test Selected Fields"
5. For POST params: use Burp Suite or curl manually

**Manual curl example**:
```bash
# Test a GET parameter
curl -v "https://target.com/product?id=1'"

# Check response for SQL errors
curl -s "https://target.com/product?id=1'" | grep -i "sql\|error\|warning"

# Time-based test (check if response takes ~2 extra seconds)
time curl -s "https://target.com/product?id=1' AND SLEEP(2)--"
```

---

### 7.6 Automatic Testing Guide

**Step-by-step (UI)**:

**Option A — Full auto during scan:**
1. Check **"Active SQL injection check"** before running
2. All detected GET parameters get probed automatically

**Option B — Selective after scan:**
1. Run scan first (passive)
2. Check specific params in the Injection Points panel
3. Toggle **Time-based blind** if wanted
4. Click **"Test Selected Fields"**
5. Wait (time-based probes can take 10-20s per parameter)

**Step-by-step (curl)**:
```bash
# 1. Run a scan
RESULT=$(curl -s -X POST http://localhost:8000/api/scans \
  -H "Content-Type: application/json" \
  -d '{"url":"http://testphp.vulnweb.com/artists.php?artist=1","authorized":true,"active_sqli":true}')

SCAN_ID=$(echo $RESULT | python3 -c "import sys,json; print(json.load(sys.stdin)['scan_id'])")

# 2. Run targeted probe with time-based enabled
curl -s -X POST http://localhost:8000/api/scans/$SCAN_ID/sqli-probe \
  -H "Content-Type: application/json" \
  -d '{"authorized":true,"selected_params":["artist"],"time_based":true}'
```

---

## 8. All Other Checks

### Security Headers (`headers.py`)

| Header | What's checked |
|---|---|
| `Content-Security-Policy` | Presence; flags `unsafe-inline`, `unsafe-eval` |
| `X-Frame-Options` | Must be `DENY` or `SAMEORIGIN` |
| `X-Content-Type-Options` | Must be `nosniff` |
| `Strict-Transport-Security` | Presence + `max-age` >= 1 year |
| `Referrer-Policy` | Presence |
| `Permissions-Policy` | Presence |

### Cookies (`cookies.py`)

Checks every `Set-Cookie` header for:
- Missing `HttpOnly` flag
- Missing `Secure` flag (on HTTPS targets)
- Missing or weak `SameSite`

### TLS (`tls_checks.py`)

- Protocol version (TLS 1.2 minimum recommended)
- Certificate expiry, self-signed certs, hostname mismatch

### SSRF Indicators (`ssrf_indicators.py`)

- Probes cloud metadata: `169.254.169.254/latest/meta-data/`
- Checks URL params for SSRF-susceptible names (`redirect`, `url`, `next`, etc.)

### Exposed Paths (`exposed_paths.py`)

| Path | Severity if found |
|---|---|
| `/.env` | Critical |
| `/backup.sql` | High |
| `/phpinfo.php` | High |
| `/.git/config` | High |
| `/admin/` | Medium |
| `/robots.txt` | Informational |

### Script Injection (`script_injection.py`)

- `eval(`, `document.write(`, `innerHTML =` in `<script>` blocks
- `javascript:` URLs
- Inline event handlers without CSP
- Server-side template syntax leaked into JS

---

## 9. Running Tests

```bash
cd /home/swaroop/vulnviaopencode
source .venv/bin/activate

# Full suite
python -m pytest tests/ -v

# Specific file
python -m pytest tests/test_sqli_probe.py -v

# With coverage
pip install pytest-cov
python -m pytest tests/ --cov=app --cov-report=html
```

Expected: **all 78 tests PASSED**

| File | Tests |
|---|---|
| `test_api.py` | API route responses, error handling |
| `test_engine.py` | Full scan integration, URL redaction |
| `test_reports.py` | HTML/JSON report rendering |
| `test_scanner.py` | Individual scanner modules |
| `test_sqli_probe.py` | SQLi probe + URL redaction |
| `test_vuln_checks.py` | Passive check units |

---

## 10. Linting & Code Quality

```bash
# Check
ruff check app/ tests/

# Auto-fix
ruff check --fix app/ tests/

# Format
ruff format app/ tests/
```

---

## 11. Project File Map

```
app/
  main.py                  Routes + Pydantic models
  database.py              SQLAlchemy scan persistence
  scanner/
    engine.py              run_scan() — orchestrates all checks
    http_client.py         SafeClient — DNS-pinned bounded HTTP
    target_validation.py   URL sanitisation + DNS resolution
    findings.py            Finding dataclass
    sql_injection.py       Passive + active (error + time-based) SQLi
    headers.py             HTTP security header analysis
    cookies.py             Cookie flag analysis
    tls_checks.py          TLS certificate inspection
    ssrf_indicators.py     SSRF detection
    exposed_paths.py       Fixed-path response classification
    script_injection.py    Script/DOM injection patterns
  static/
    app.js                 Dashboard UI logic
    style.css              CSS (dark mode, glassmorphism)
    sqli-cheatsheet.html   SQL injection manual reference
  templates/
    index.html             Dashboard HTML
    report.html            Printable report HTML

tests/                     All pytest tests
reports/
  MANUAL.md                This manual
data/                      SQLite DB (auto-created)
pyproject.toml             Ruff + pytest config
requirements.txt           Production deps
requirements-dev.txt       Dev deps
```

---

## 12. Glossary

| Term | Meaning |
|---|---|
| **SQL Injection** | Attack inserting SQL code into application inputs |
| **Error-based SQLi** | Detection via database error messages in responses |
| **Blind SQLi** | No error messages; detection via behavior difference |
| **Time-based blind SQLi** | Blind detection using `SLEEP()`/`WAITFOR DELAY` timing |
| **Injection point** | A form field or URL parameter that may reach a SQL query |
| **Passive scan** | No payloads sent; response body analysis only |
| **Active scan** | Payloads sent to target; opt-in |
| **Parameterised query** | Prepared statement — prevents SQLi |
| **DNS pinning** | Locking HTTP requests to the IP resolved at scan start |
| **SSRF** | Server-Side Request Forgery |
| **CSP** | Content Security Policy |
| **TLS** | Transport Layer Security — HTTPS encryption protocol |
| **Baseline** | The normal (unpayloaded) response used for comparison |
| **Budget** | Max probe requests allowed per scan |

---

*VulnSight is a tool for authorized security assessments only.*
