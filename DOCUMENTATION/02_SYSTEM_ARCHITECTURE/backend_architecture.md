# Backend Architecture

## Beginner explanation

The backend is the part that runs on the computer hosting VulnSight. It receives requests from the browser, checks that the operator confirmed authorization, calls the scanner, decides whether to remember the result, and prepares the answer. It is written in Python using FastAPI.

## Technical explanation

### Application object

`app/main.py:173-180` creates:

```python
app = FastAPI(
    title="VulnSight",
    description="Local, low-impact web security assessment for authorized targets",
    version="0.1.0",
)
app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")
templates = Jinja2Templates(directory=APP_DIR / "templates")
```

There is no CORS middleware and no authentication layer. Logging is configured at `INFO` with the format `%(asctime)s [%(levelname)s] %(name)s: %(message)s`; the API logger is `vulnsight.api`.

### Module-level state

| Name | Location | Purpose |
|---|---|---|
| `SEVERITY_LEVELS` | `app/main.py:38` | Ordered tuple Critical → Informational |
| `_EPHEMERAL_SCANS` | `app/main.py:42` | `dict[scan_id, result]` for non-stored scans |
| `_EPHEMERAL_LIMIT` | `app/main.py:43` | 25 entries; oldest evicted by insertion order |
| `log` | `app/main.py:36` | API logger |
| `_STOP_REQUESTED`, `_STOP_LOCK` | `app/core/scan_control.py` | Thread-safe cooperative stop flag |
| `_SESSION`, `_BY_SCAN`, `_LOCK` | `app/core/payload_usage.py` | Payload usage counters |
| `_PAYLOAD_MANAGER` | `app/core/payload_manager.py:285` | Singleton payload library with mtime-based cache |

There is no module-level "current scan" object. The active scan is identified by a path parameter and by client-side state in `app.js`.

### Request models

Defined with Pydantic v2 in `app/main.py`:

- `ScanRequest` (`L183-213`): `url` (1..2048), `authorized`, `local_lab=False`, `path_checks=False`, `deep_checks=False`, `active_sqli=False`, `use_browser=False`, `sqli_categories=[]`, `store=False`.
- `ManualFieldDescriptor` (`L216-230`): `field_id`, `name`, `route=""`, `method="GET"`, `action=""`, `input_type="text"`.
- `SqliProbeRequest` (`L232-265`): `authorized`, `selected_field_ids`, `selected_params`, `manual_fields`, `manual_values`, `local_lab=False`, `time_based=False`, `categories=[]`.
- `XssProbeRequest` (`L268-297`): same selection fields, `local_lab=False`, `categories=[]`; no `time_based`.
- `CrawlRequest` (`L300-306`): `url`, `authorized`, `local_lab=False`, `timeout_ms` 3000..60000 default 15000.

FastAPI automatically returns 422 when these models fail validation. No custom validators are defined.

### Helper functions

| Function | Lines | Role |
|---|---|---|
| `_vulnerability_summary` | 60-70 | Counts SQL vs XSS findings by substring in finding IDs |
| `_severity_summary` | 73-80 | Counts severity strings |
| `_load_result` | 46-48 | DB first, then `_EPHEMERAL_SCANS` |
| `_cache_ephemeral` | 51-57 | Insert and evict oldest while over 25 |
| `_result_identity`, `_finding_identity` | 83-98 | Dedupe keys for probe merges |
| `_finalise_probe` | 101-149 | Merge results/findings, recompute summary, save or cache |
| `_with_payload_context` | 152-170 | Recompute `payloads_used` and fill `payload_usage`/`vulnerabilities` |
| `_enforce_scope` | 309-339 | Reject absolute locations whose hostname differs from the scan's permitted scope |

### Route groups

1. **UI and health:** `GET /`, `GET /health`.
2. **History:** `GET /api/scans`, `DELETE /api/scans`, `GET /api/scans/{scan_id}`.
3. **Scanning:** `POST /api/scans`, `POST /api/crawl`, `POST /api/scans/stop`.
4. **Probing:** `POST /api/scans/{scan_id}/sqli-probe`, `POST /api/scans/{scan_id}/xss-probe`.
5. **Reporting:** `GET /api/scans/{scan_id}/report.json`, `GET /api/scans/{scan_id}/report.html`.
6. **Payload library:** `GET /api/payloads`, `POST /api/payloads/reload`.

FastAPI also exposes `/docs`, `/redoc`, and `/openapi.json` automatically.

### Error policy

Authorization failures return 400. Target validation and scope failures return 422 with the exception text. Missing scans return 404. Playwright absence returns 503 with an install command. Unexpected crawl/probe failures return 500 with the exception type and message. Non-fatal time-based probe failures are returned as a result row with `status="error"` rather than failing the request.

See [api_endpoints.md](../07_API_DOCUMENTATION/api_endpoints.md) for the full route table and [application_execution_flow.md](application_execution_flow.md) for ordering.
