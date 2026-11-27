# Debugging Guide

## Beginner explanation

When something misbehaves, first reproduce it with the smallest possible input. Then decide whether the bug is in the browser, the API, the scanner, or storage. This page gives source-based starting points for each.

## Technical explanation

### Locate the layer

| Symptom | Start here | Tool |
|---|---|---|
| Button does nothing / stale layout | `app/static/app.js`, `index.html` asset `?v=` | browser console, `node --check` |
| 400/404/422/500 JSON error | `app/main.py` handler | `curl`, `/docs` |
| Wrong finding or missing finding | `app/scanner/*.py`, `app/core/response_analyzer.py` | unit test with fake client |
| Wrong payload count or batch | `app/core/payload_usage.py`, `script_injection.py` | `tests/test_payload_usage.py` |
| Result vanished | `_EPHEMERAL_SCANS` vs DB store decision | `app/main.py:402-405` |
| Crawl fails | `app/scanner/crawler.py` error strings / 503 | server log, Playwright install |

### Useful commands

```bash
source .venv/bin/activate
python -m pytest -q
python -m pytest tests/test_sqli_probe.py -q
node --check app/static/app.js
ruff check app/ tests/
curl -s http://127.0.0.1:8000/openapi.json | python -m json.tool | head -60
```

### Debugging specific mechanisms

**Initial scan too slow.** Read `engine.run_scan()` lines 68 (deadline), 184-197 (TLS), 203-216 (SSRF), 221-240 (paths), 138-143 (Playwright). Remember the deadline is a gate, not an abort. Confirm `deep_checks`/`path_checks` are false in the request.

**UI says dashboard open but no data.** Check that `fetch()` was not aborted (it never is) and that `resultGeneration` still matches. `showDashboardFallback()` only writes a shell; `renderResult()` replaces it when JSON arrives. Look for an error notice from `data.errors`.

**Probe hits wrong field.** The API prefers `selected_field_ids` over `selected_params`. Check the audit log line `sqli-probe START: ... testing=[...]` or `xss-probe START: ...`, which prints exact field IDs and permitted hostname.

**Scope violation.** `_enforce_scope()` rejects absolute `location` values whose hostname differs from `permitted_scope`. Relative paths are allowed. Check manual field `action`/`route` values.

**Wrong payload count.** `count_sent_payloads()` ignores rows with status `skipped` or `not-selected` and empty payloads. `_with_payload_context()` reconciles stored counters with recomputed counts using `max(...)`.

**XSS batch confusion.** `XSS_BATCH_SIZE = 5`, `XSS_MAX_BATCHES = 3`, `MAX_XSS_PROBE_PAYLOADS = 15`. The first 5 are always recorded; follow-up batches run only when no reflection was seen. Batch metadata lives in `batch`, `batch_size`, and `batch_note` on each row.

**Stored vs ephemeral.** Check `payload.store`. `_load_result()` prefers the DB. `DELETE /api/scans` only clears the DB. Restarting the server clears `_EPHEMERAL_SCANS` and the stop flag.

**Playwright issues.** `crawl_page()` lazily imports `sync_playwright`; missing package raises `PlaywrightUnavailable` (503 in API, error string in engine). Navigation first tries `wait_until` then falls back to `domcontentloaded`; errors are returned in `CrawlResult.errors`.

### Testing without a network

All tests use fake clients, monkeypatched sockets, or in-memory SQLite. If you need to test a new request path, follow the patterns in `tests/test_engine.py` (fake `client.get`), `tests/test_sqli_probe.py` (fake responses), and `tests/test_api.py` (FastAPI test client or direct handler calls).

### What not to debug by guessing

Do not infer behavior from `README.md` or `reports/*.md`; they are stale. Use the source file that owns the behavior, then confirm with a test. See [references.md](../12_PROJECT_REFERENCE/references.md).
