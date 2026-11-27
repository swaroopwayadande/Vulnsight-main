# Configuration Explanation

## Beginner explanation

VulnSight has no settings file. Its behavior comes from three places: checkboxes in the web form, constants written in the Python source, and a couple of fixed paths. This page lists them all so you know where to look when you want to change something.

## Technical explanation

### User-facing configuration (`app/templates/index.html`, `app/static/app.js`)

| Control | ID | Default | Effect |
|---|---|---|---|
| URL | `url` | empty | Target of the scan |
| Authorization | `authorized` | unchecked, required | API returns 400 if false |
| Local lab mode | `local-lab` | unchecked, reset on load | Allows loopback targets |
| Deep checks | `deep-checks` | unchecked, **disabled** | Backend-only flag; quick UI cannot enable |
| Active SQLi | `active-sqli` | unchecked, **disabled** | Deferred to dashboard in current design |
| Use browser | `use-browser` | unchecked, reset on load | Playwright field discovery |
| Store assessment | `store-scan` | unchecked, reset on load | Decides DB vs ephemeral cache |
| Time-based SQLi | `inj-time-based-toggle` | off | Enables timing probe on dashboard |
| Payload categories | generated checkboxes | unchecked | Passed as `categories` lists |

### Hardcoded backend constants

| Constant | Value | File |
|---|---|---|
| `VERSION` | `"0.1.0"` | `app/scanner/engine.py:26` |
| `MAX_HTTP_REQUESTS` | 5 | `engine.py:32` |
| `_SSRF_PROBE_BUDGET` | 2 | `engine.py:35` |
| `_PATH_BUDGET` | 2 | `engine.py:37` |
| `scan_deadline` | `time.monotonic() + 8` | `engine.py:68` |
| `_EPHEMERAL_LIMIT` | 25 | `app/main.py:43` |
| `SEVERITY_LEVELS` | Critical, High, Medium, Low, Informational | `app/main.py:38` |
| `SAFE_PATHS` | `/robots.txt`, `/sitemap.xml` | `app/scanner/exposed_paths.py:5` |
| `SafeClient` defaults | `timeout=5`, `max_bytes=65536` | `app/scanner/http_client.py:36` |
| `MAX_PROBE_PAYLOADS` | 5 | `app/scanner/sql_injection.py:355` |
| `_TIME_HIGH_CONFIDENCE_DELTA` | 1.8 (seconds) | `sql_injection.py:980` |
| `_TIME_MED_CONFIDENCE_DELTA` | 0.8 (seconds) | `sql_injection.py:981` |
| `XSS_BATCH_SIZE` | 5 | `app/scanner/script_injection.py:346` |
| `XSS_MAX_BATCHES` | 3 | `script_injection.py:347` |
| `MAX_XSS_PROBE_PAYLOADS` | 15 | `script_injection.py:348` |
| `_CANARY` | `vulnsight-xss-canary` | `script_injection.py:351` |
| `DEFAULT_PAYLOAD_ROOTS` | `payload`, `payods`, `PayloadsAllTheThings` | `app/core/payload_manager.py:40` |
| `_TIME_HIGH_CONFIDENCE_DELTA_MS` | 1800.0 | `app/core/response_analyzer.py:391` |
| `_TIME_MED_CONFIDENCE_DELTA_MS` | 800.0 | `response_analyzer.py:392` |
| `DATA_DIR` | project root `/data` | `app/database.py:11` |
| Bind host/port | `127.0.0.1:8000` | `start.sh:41-44` |

### Hardcoded frontend constants

| Constant | Value | Meaning |
|---|---|---|
| `SCAN_UI_TIMEOUT_MS` | 10000 | Dashboard fallback deadline |
| `SCAN_STAGES` | 5 synthetic labels | Progress bar stages at 1400 ms intervals |
| Asset versions | `?v=24` | Cache busting for `app.js` and `style.css` |

### File-based configuration

- `requirements.txt` / `requirements-dev.txt` — dependency version ranges.
- `pyproject.toml` — pytest and Ruff settings.
- `.gitignore` — ignores venv, caches, `.env`, `data/*.db`, generated reports.
- Payload files under `payload/`, `payods/`, `PayloadsAllTheThings/` — data, not settings; edits are picked up by `/api/payloads/reload`.
- SQLite file `data/vulnsight.db` — saved assessments only when `store=True`.

### What is *not* configurable

There is no environment variable, settings file, CLI flag (other than the local test server port), user account, or runtime toggle for host/port, timeout, time budget, payload roots, or storage path. Changing them requires editing code and restarting the server. See [environment_variables.md](environment_variables.md).

### Safe change examples

```python
# Make the quick scan wall clock stricter
scan_deadline = time.monotonic() + 8   # engine.py:68 -> e.g. 6

# Change how many XSS payloads per batch
XSS_BATCH_SIZE = 5                     # script_injection.py:346
```

After changing a constant, update the matching documentation and tests; for example, changing `XSS_BATCH_SIZE` affects `tests/test_payload_usage.py` and the Batch column explanation in `report.html`.
