# External Tools

## Beginner explanation

Some parts of VulnSight are not written by the project itself. They are separate tools installed alongside it: a hidden browser for reading JavaScript-heavy pages, a server to run the Python app, a test runner, and a practice website included with the project. Payload text collections are reference data, not running software.

## Technical explanation

### Uvicorn

Runs the FastAPI application. `start.sh` invokes:

```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Verification runs in this workspace used `--log-level warning` and no reload. Binding to `127.0.0.1` keeps the app off the network by default.

### Playwright + Chromium

- Python package `playwright` is a declared dependency; the Chromium browser binary is installed separately with `playwright install chromium`.
- `app/scanner/crawler.py` lazily imports `sync_playwright`; `ImportError` raises `PlaywrightUnavailable`, which the API maps to HTTP 503 with the install command.
- Launch options: `headless=True`, `args=["--no-sandbox", "--disable-dev-shm-usage"]`, `ignore_https_errors=True`, custom user agent.
- Engine calls it with `timeout_ms=5000`, `wait_until="domcontentloaded"`. The standalone `/api/crawl` route accepts `timeout_ms` 3000..60000 (default 15000) and uses the crawler's default `wait_until="networkidle"` with a fallback to `domcontentloaded` on timeout.
- It sends **no payloads**; it only reads DOM fields and inline script text.

### SQLite

- Embedded database engine, no separate server process.
- File: `data/vulnsight.db`; created on first import by `Base.metadata.create_all(engine)`.
- Can be inspected with the `sqlite3` command-line tool if installed (not a project dependency).

### Node.js (verification only)

`node --check app/static/app.js` was used to syntax-check the browser JavaScript. Node.js is not needed to run VulnSight; this documentation does not list it as a requirement.

### Local practice server

`local_test_server.py` is a small `http.server`-based app on `127.0.0.1:8080` that returns the same practice page for every GET and a fixed "OK - form submitted" response for POST. It intentionally omits several protective headers so that header checks have something to report. It is not part of `app.main:app`.

### Payload corpora (data, not tools)

| Directory | Role |
|---|---|
| `payload/` | Small curated SQL/XSS text files |
| `payods/` | Larger extended text files, including `union_based_extended.txt` and `form_post_xss.txt` |
| `PayloadsAllTheThings/` | Third-party knowledge base; `app/core/payload_manager.py` classifies its `.txt` files into categories |

`app/core/payload_manager.py` treats these as roots, caches them by file signature, and exposes counts through `/api/payloads`. Only a small, capped subset is ever sent by probes.

### Tools explicitly absent from active code

- **sqlmap**: stale bytecode strings exist in `app/extensions/__pycache__/sqlmap_integration.cpython-313.pyc`, but no `.py` source exists and nothing imports it. Do not describe sqlmap integration as a feature.
- **Nmap, ZAP, Burp, nuclei**: no references in application source.
- **Docker / Compose / CI**: no files present.

### Unverified runtime facts

Whether Chromium is actually installed in a given environment, and whether it launches successfully in a sandbox, cannot be determined from source. The API returns 503 with an install hint when the Playwright package is missing.
