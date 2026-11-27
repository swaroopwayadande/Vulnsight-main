# Troubleshooting

## Beginner explanation

This page collects the common "why is it not working?" answers: browser build errors, empty results, missing browser discovery, wrong checkboxes restored, and port conflicts.

## Technical explanation

### Symptom → cause → fix

| Symptom | Likely cause | Fix |
|---|---|---|
| `ModuleNotFoundError` on start | venv not activated or dependencies missing | `source .venv/bin/activate && pip install -r requirements.txt` |
| Port 8000 already in use | Another uvicorn instance | Stop it with `Ctrl+C` or choose another port in `start.sh` |
| `/api/crawl` returns 503 | Playwright package or Chromium missing | `pip install 'playwright>=1.49' && playwright install chromium` |
| Crawl error string in scan result | Chromium launch/navigation failed | Check the `errors` list; static field parsing is used as fallback |
| Scan stuck >10 s | Normal: UI shell opens but request continues | Wait for the result; do not assume failure |
| \"No stored assessment...\" loop | Older UI version or stale cached `app.js` | Hard-reload; confirm `?v=24` in `index.html` |
| Empty findings on a site with protections | Expected: passive checks only flag missing/weak controls | Run a local lab target to see findings |
| Private target rejected | `local_lab` not enabled | Tick **Local lab mode** for loopback only |
| \"Scope violation\" on probe | Field action points to a different hostname | Use fields from the same host; do not hand-edit cross-host actions |
| 422 validation error | Body field names/types do not match Pydantic model | Compare with `api_endpoints.md` / `/docs` |
| 404 on report | Scan ID not in DB or ephemeral cache | Re-run the scan; ephemeral scans expire after 25 newer ones or restart |
| Stored scan disappeared | `DELETE /api/scans` or DB file removed | Re-run with **Store this assessment** ticked |
| UI looks old after JS edit | Browser cache | Hard-reload and bump `?v=` in `index.html` |
| Heavy checkbox reappears on refresh | Browser form restoration | `app.js` clears five checkboxes on load; if not, verify `?v=24` asset is served |

### Diagnostics

```bash
# Syntax-check browser JavaScript
node --check app/static/app.js

# Run all tests
python -m pytest -q

# Lint
ruff check app/ tests/

# Inspect the database
python -c "import sqlite3; c=sqlite3.connect('data/vulnsight.db'); print(c.execute('PRAGMA table_info(scans)').fetchall())"

# Check the API directly
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8000/openapi.json | python -m json.tool | head -40
```

### Reading server errors

FastAPI errors have `{"detail": "..."}`. Pydantic validation errors have a `detail` array with `loc`, `msg`, and `type`. Probe failures include the exception type and message. Check the uvicorn terminal for the traceback.

### Known non-bugs

- Query strings are intentionally removed from stored `scanned_url`.
- Cookie values are intentionally redacted.
- Deep checks and active SQLi checkboxes are intentionally disabled in the UI.
- The 10-second dashboard shell does not mean the scan was cancelled.
- `DELETE /api/scans` does not clear ephemeral results; this is source-verified behavior.
- `app/extensions/` contains stale `.pyc` files with no source; it is not a feature.

### When something is genuinely broken

Capture the exact URL, request body, response status/body, and the uvicorn terminal output. Check whether the behavior is covered by a test; if not, add a focused test before changing code. See [debugging_guide.md](../11_DEVELOPER_DOCUMENTATION/debugging_guide.md).
