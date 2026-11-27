# VulnSight

**See vulnerabilities. Understand risk. Secure applications.**

VulnSight is a **local, authorized-only web security assessment tool**. You enter one URL, confirm that you own it or have written permission to test it, and VulnSight performs a fast, bounded first-pass check. It shows the results in a dashboard, lets you probe selected input fields with safe canary payloads, and produces HTML/JSON reports.

> **Important:** VulnSight is not a full penetration test, does not prove exploitability, and must only be used against systems you own or are explicitly authorized to assess. Every finding is marked **Needs Verification**.

Distributed under the [MIT License](LICENSE). Version: `0.1.0`.

---

## Contents

- [Why use it](#why-use-it)
- [What it checks](#what-it-checks)
- [Quick start](#quick-start)
- [Architecture](#architecture)
- [Using the dashboard](#using-the-dashboard)
- [API overview](#api-overview)
- [Storage model](#storage-model)
- [Payload library](#payload-library)
- [Detection and confidence](#detection-and-confidence)
- [Reports](#reports)
- [Tests and lint](#tests-and-lint)
- [Full documentation](#full-documentation)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [License](#license)

---

## Why use it

Security checks are often slow, risky, or hard to interpret. VulnSight is designed for a quick, safe first look:

- **Fast by default:** heavy checks are off, the engine has an 8-second stage budget, and the dashboard can open after 10 seconds while the request continues.
- **Bounded:** 5-second socket timeout, 64 KiB response cap, no redirect following, public-address validation, and pinned sockets.
- **Safe payloads:** small SQL quote-break markers and harmless XSS canaries. No destructive SQL, executable JavaScript, brute force, or exploitation.
- **Honest results:** findings carry severity, confidence, limitations, manual verification guidance, and `Needs Verification` status.
- **No storage by default:** results live in a process-local cache unless you explicitly tick **Store this assessment**.
- **Readable:** a plain-JavaScript dashboard plus standalone HTML and JSON reports.

---

## What it checks

| Area | When | Implementation |
|---|---|---|
| HTTP security headers | Initial passive scan | `app/scanner/headers.py` |
| Cookie attributes (values redacted) | Initial passive scan | `app/scanner/cookies.py` |
| Database error signatures in page text | Initial passive scan | `app/scanner/sql_injection.py`, `app/core/response_analyzer.py` |
| Dangerous script sinks, `javascript:` URLs, inline handlers | Initial passive scan | `app/scanner/script_injection.py` |
| TLS certificate / hostname validity | HTTPS only, if time remains | `app/scanner/tls_checks.py` |
| SSRF-style URL parameters and metadata paths | Opt-in `deep_checks` | `app/scanner/ssrf_indicators.py` |
| `robots.txt` / `sitemap.xml` exposure | Opt-in `deep_checks` + `path_checks` | `app/scanner/exposed_paths.py` |
| URL parameters and form field discovery | Static parser, or optional Playwright | `app/scanner/sql_injection.py`, `app/scanner/crawler.py` |
| Targeted error/union/boolean SQLi probes | Dashboard, after field selection | `app/scanner/sql_injection.py` |
| Targeted time-based SQLi probes | Dashboard toggle, GET fields only | `app/scanner/sql_injection.py` |
| Targeted reflected XSS canary probes | Dashboard, after field selection | `app/scanner/script_injection.py` |

**Built-in limits:** 1 main GET + up to 2 SSRF + up to 2 path requests per initial scan (`MAX_HTTP_REQUESTS = 5`); at most 5 SQLi payloads per probe run; XSS probes use batches of 5 with a maximum of 3 batches (15 payloads).

---

## Quick start

### Requirements

- Python 3.11+ (Python 3.13.5 was used during development).
- A modern browser for the dashboard.
- Optional: Playwright Chromium for JavaScript-heavy field discovery.

Runtime dependencies are declared in `requirements.txt`: FastAPI, Uvicorn, Pydantic, SQLAlchemy, Jinja2, and Playwright. Development tools are in `requirements-dev.txt`: pytest and Ruff. No Docker, database server, Node build step, or `.env` file is required.

### Linux / macOS

```bash
cd /path/to/Vulnsight-main
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
```

Optional browser discovery:

```bash
playwright install chromium
```

### Windows PowerShell

```powershell
cd C:\path\to\Vulnsight-main
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
playwright install chromium
```

If PowerShell blocks activation, call `.venv\Scripts\python.exe -m pip ...` directly instead of changing the machine-wide execution policy.

### Run

```bash
./start.sh
# or, without auto-reload:
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level warning
```

Open <http://127.0.0.1:8000/>. Interactive API docs are at <http://127.0.0.1:8000/docs>. The API binds to `127.0.0.1` only; do not expose it publicly.

### Optional local practice target

In a second terminal:

```bash
python local_test_server.py 8080
```

Then in VulnSight use:

```text
http://127.0.0.1:8080/?id=1&search=foo&redirect=/home
```

Tick **Local lab mode** and **I am authorized**. Leave **Store this assessment** off unless you want to keep the result.

---

## Architecture

```mermaid
flowchart TD
    U["Operator"] --> FE["Dashboard: index.html + app.js<br/>served by FastAPI StaticFiles"]
    FE -->|JSON over HTTP| API["FastAPI app/main.py<br/>127.0.0.1:8000"]
    API --> ENG["Scan engine<br/>app/scanner/engine.py"]
    ENG --> TV["Target validation + SafeClient<br/>pinned, bounded, no redirects"]
    TV --> T["Authorized target"]
    ENG --> DET["Passive modules<br/>headers, cookies, TLS, SQLi, XSS, SSRF, paths"]
    API --> PROBE["Probe endpoints<br/>sqli-probe / xss-probe"]
    PROBE --> T
    API --> CACHE["_EPHEMERAL_SCANS<br/>default, 25 entries"]
    API --> DB["SQLite data/vulnsight.db<br/>opt-in"]
    API --> RPT["report.html / report.json"]
```

### Folder map

```text
app/
  main.py                 FastAPI routes, Pydantic models, storage decisions
  database.py             SQLite engine, ScanRecord, CRUD helpers
  core/
    payload_manager.py    File-backed payload library, cache, hot reload
    payload_usage.py      Session/per-scan payload counters
    response_analyzer.py  Baseline comparison, error/timing/union/XSS logic
    scan_control.py       Cooperative stop flag
  scanner/
    engine.py             run_scan orchestration, 8-second budget
    target_validation.py  URL rules and public-address checks
    http_client.py        SafeClient, ScanResponse, HeaderCollection
    crawler.py            Optional Playwright field discovery
    headers.py            Header findings
    cookies.py            Cookie findings with redacted values
    exposed_paths.py      robots.txt / sitemap.xml classification
    ssrf_indicators.py    SSRF parameter and metadata probes
    tls_checks.py         Certificate/hostname inspection
    sql_injection.py      Passive SQLi + active SQLi probes
    script_injection.py   Passive script checks + batched XSS probes
    findings.py           Finding dataclass and severity summary
  templates/              Dashboard and HTML report
  static/                 Plain CSS and JavaScript
tests/                    10 test files, 133 tests
DOCUMENTATION/             Complete source-verified documentation
payload/                   Curated payload text files
payods/                    Extended payload text files
data/                      Local SQLite database (created on startup, git-ignored)
reports/                   Older project notes (partially stale)
local_test_server.py       Practice target on 127.0.0.1:8080
start.sh                   Loopback launcher
```

The scan runs synchronously inside the HTTP request; there is no queue or background worker. The UI's 10-second dashboard shell is client-side only and does not cancel the request.

---

## Using the dashboard

1. **Enter one complete URL** (`http://` or `https://`) and tick **I am authorized**.
2. **Local lab mode** is only for loopback practice targets.
3. **Discover Fields** (optional) calls `POST /api/crawl` and shows a read-only field table with `F###` IDs. It sends no payloads.
4. **Run Assessment** calls `POST /api/scans`. If results take longer than 10 seconds, a warning shell opens and is replaced when the response arrives.
5. **Read the dashboard:** severity cards, finding cards with evidence/remediation, notices, TLS strip, download links, payload usage, and two field-selector panels.
6. **Probe selected fields:** tick fields (or add a manual `M###` field), choose SQLi or XSS, optionally enable time-based SQLi, then press the probe button and confirm once.
7. **Open the report** as HTML or download JSON from the result page.

**Default options:** `deep_checks=False`, `path_checks=False`, `active_sqli=False`, `store=False`. The deep-check and active-SQLi checkboxes are disabled in the shipped UI; active probing is intentionally deferred to the dashboard.

---

## API overview

Base URL: `http://127.0.0.1:8000`. Requests use JSON. There is no API key or login; authorization is an operator confirmation field and is required on scan, crawl, and probe requests.

| Method | Route | Purpose |
|---|---|---|
| GET | `/` | Render dashboard with stored history |
| GET | `/health` | `{"status": "ok"}` |
| GET | `/api/scans` | List stored scans (max 25) |
| DELETE | `/api/scans` | Clear stored history only |
| POST | `/api/scans` | Run one bounded assessment |
| POST | `/api/crawl` | Discovery-only Playwright crawl |
| POST | `/api/scans/{scan_id}/sqli-probe` | Targeted SQLi probes |
| POST | `/api/scans/{scan_id}/xss-probe` | Targeted XSS canary probes |
| GET | `/api/scans/{scan_id}` | One enriched result |
| GET | `/api/scans/{scan_id}/report.json` | JSON download |
| GET | `/api/scans/{scan_id}/report.html` | HTML report |
| GET | `/api/payloads` | Payload statistics and categories |
| POST | `/api/payloads/reload` | Reread payload files from disk |
| POST | `/api/scans/stop` | Set cooperative stop flag |

FastAPI also exposes `/docs`, `/redoc`, and `/openapi.json`. Common errors: `400` authorization not confirmed, `404` scan not found, `422` invalid body / blocked target / scope violation, `500` unexpected probe or crawl failure, `503` Playwright unavailable.

Example quick scan body:

```json
{
  "url": "http://127.0.0.1:8080/?id=1&search=foo",
  "authorized": true,
  "local_lab": true,
  "path_checks": false,
  "deep_checks": false,
  "active_sqli": false,
  "use_browser": false,
  "sqli_categories": [],
  "store": false
}
```

---

## Storage model

| Store | When | Capacity / lifetime |
|---|---|---|
| `_EPHEMERAL_SCANS` | Default (`store=False`) | 25 entries, process-local, lost on restart |
| SQLite `data/vulnsight.db` | Opt-in (`store=True`) | Persists until `DELETE /api/scans` or file removal |

The SQLite database has one table, `scans`, with four columns: `scan_id` (primary key), `timestamp_utc`, `hostname`, and `result_json`. There is no migration framework. `DELETE /api/scans` clears stored rows but does **not** purge the ephemeral cache.

Privacy behavior: the stored `scanned_url` drops the query string and fragment; cookie values are redacted. Response snippets in probe rows may still contain content echoed by the target, so reports should be handled as sensitive documents.

---

## Payload library

`app/core/payload_manager.py` loads `.txt` files from three roots:

| Root | Role |
|---|---|
| `payload/` | Small curated baseline library |
| `payods/` | Extended categorized library |
| `PayloadsAllTheThings/` | Optional third-party research corpus |

Each file is `<root>/<vulnerability>/<category>.txt`, one payload per line; blank lines and `#` comments are ignored. Files are cached by path, modification time, and size. Use `POST /api/payloads/reload` or the dashboard **Reload from disk** button after edits.

Probes never send the whole library: SQLi resolves at most 5 payloads, and XSS sends at most 15 canaries in batches of 5. Built-in fallback payloads exist if the files are unavailable.

---

## Detection and confidence

- **Passive** checks observe one response and report missing/weak controls or suspicious text.
- **Active** probes capture a clean baseline, send a small number of safe payloads, and compare results. A new DB error, union-like output, boolean divergence, reflected canary, or measured delay becomes a result row — still marked **Needs Verification**.
- **Severity:** Critical, High, Medium, Low, Informational.
- **Confidence:** derived from detection strength; repeatable timing and executable XSS reflection score higher.
- **Status:** every `Finding` defaults to `Needs Verification` with `limitations` and `manual_verification` text.

`score_confidence()` precedence in `app/core/response_analyzer.py`: repeatable confirmed timing → `Confirmed`; new DB error or executable XSS → High; boolean/union anomaly → Medium; otherwise Low.

---

## Reports

- `GET /api/scans/{scan_id}/report.json` returns a downloadable JSON attachment.
- `GET /api/scans/{scan_id}/report.html` renders an escaped, printable HTML report with findings, evidence, checks performed/skipped, TLS details, manual testing points, SQLi/XSS probe tables (including the XSS **Batch** column), payload usage, errors, and the disclaimer.

There is no canvas report, consolidated-report endpoint, or PDF export in the current source.

---

## Tests and lint

Tests use mocked HTTP clients, patched sockets, and in-memory data; they do not require a live target.

```bash
python -m pytest -q
ruff check app/ tests/
node --check app/static/app.js   # optional JS syntax check
```

Current status: **133 collected, 133 passed**. Configuration is in `pyproject.toml` (pytest `testpaths=["tests"]`, Ruff line length 100, Python 3.11 target).

---

## Full documentation

A complete, source-verified guide is in [`DOCUMENTATION/README.md`](DOCUMENTATION/README.md):

- 67 Markdown files across 12 numbered folders.
- Beginner explanation followed by exact implementation details on every topic page.
- 27 Mermaid architecture and workflow diagrams.
- 45 implementation-based interview questions in [`DOCUMENTATION/12_PROJECT_REFERENCE/interview_preparation.md`](DOCUMENTATION/12_PROJECT_REFERENCE/interview_preparation.md).

Start there for architecture, API contracts, database schema, scanner methodology, security controls, troubleshooting, and developer guides. Older files in `reports/` and the original build prompt describe an earlier stage and are not authoritative when they conflict with source or this documentation.

---

## Limitations

- No authentication, users, roles, CORS, rate limiting, or multi-user support.
- No background worker, queue, scheduling, or WebSocket updates.
- No crawling of linked pages; redirects are reported but not followed.
- Passive checks inspect at most the first 64 KiB of one response body.
- XSS reflection does not prove script execution; no browser executes the canary payload.
- Time-based SQLi is GET-only; POST timing probes are skipped.
- No blind/OOB SSRF, second-order XSS, credential testing, or exploitation.
- The 8-second budget gates stages but does not abort a request already in flight.
- `app/extensions/` contains stale `.pyc` bytecode with no `.py` sources and is not imported; sqlmap/brute-force features mentioned there are not implemented.
- No Docker, CI workflow, Makefile, or deployment service files are included.

See [`DOCUMENTATION/10_SECURITY_AND_LIMITATIONS/known_limitations.md`](DOCUMENTATION/10_SECURITY_AND_LIMITATIONS/known_limitations.md) for the complete, source-verified list.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| Import errors on start | Activate `.venv` and install `requirements-dev.txt` |
| Port 8000 busy | Stop the existing process or use `--port 8010`, keeping `--host 127.0.0.1` |
| `/api/crawl` returns 503 | Run `pip install 'playwright>=1.49' && playwright install chromium` |
| Local target rejected | Tick **Local lab mode** only for your own loopback fixture |
| Stale dashboard | Hard-reload; asset versions are `?v=24` in `index.html` |
| 404 on report | Re-run the scan; ephemeral results expire after 25 newer results or a restart |
| Scope violation on probe | Selected field actions must stay on the scanned hostname |
| Dashboard opens before data | Expected: the fetch continues and results replace the shell |

More details: [`DOCUMENTATION/09_INSTALLATION_AND_USAGE/troubleshooting.md`](DOCUMENTATION/09_INSTALLATION_AND_USAGE/troubleshooting.md).

---

## License

MIT — see [LICENSE](LICENSE).
