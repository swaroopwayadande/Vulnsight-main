# API Request Lifecycle

## Beginner explanation

Every API request follows the same path: the server checks the message format, checks permission, does the work, decides whether to save anything, and sends a reply. Errors are returned as a status number plus a short explanation.

## Technical explanation

### Generic lifecycle

```mermaid
flowchart TD
    A["HTTP request arrives"] --> B["Route matching"]
    B --> C["Pydantic validates body/params"]
    C -->|invalid| E1["422 validation error"]
    C --> D["Authorization check"]
    D -->|authorized false| E2["400 authorization error"]
    D --> F["Handler logic"]
    F --> G{"TargetError / scope?"}
    G -->|yes| E3["422 with message"]
    G -->|no| H{"Unexpected exception?"}
    H -->|yes| E4["500 with type + message"]
    H -->|no| I["Build response body"]
    I --> J["JSON or HTML response"]
```

### Route-specific details

| Route | Special steps after validation |
|---|---|
| `POST /api/scans` | `reset_stop()` → `run_scan()` → `reset_scan_usage` → count payloads → save or cache |
| `POST /api/crawl` | `crawl_page()` → map `PlaywrightUnavailable` to 503 → other errors to 500 |
| `POST /sqli-probe` | load result → check selection and URL → `_enforce_scope` → create `SafeClient` → probe → optional time-based probe → `_finalise_probe` |
| `POST /api/scans/{scan_id}/xss-probe` | same, without time-based step |
| `GET /api/scans/{scan_id}` | `_load_result()` → 404 if `None` → `_with_payload_context()` |
| `GET /report.json` | same lookup, returns attachment response |
| `GET /api/scans/{scan_id}/report.html` | same lookup, Jinja `TemplateResponse` |
| `GET /api/payloads` | `get_payload_statistics()` + `get_payload_usage()` |
| `POST /api/payloads/reload` | `reload_payloads()` + stats |
| `POST /api/scans/stop` | `request_stop()` only |
| `DELETE /api/scans` | `clear_scans()` only; does not touch ephemeral cache |

### Error construction

`HTTPException(status_code, detail)` is used directly. FastAPI converts it to `{"detail": "..."}`. Pydantic validation errors produce FastAPI's standard 422 array of error objects, which `formatApiError()` in `app.js` can render.

Logging: informational lines for probe start (`vulnsight.api`) and warnings for scope violations. There is no request-ID or structured audit log.

### Synchronous behavior

Handlers are ordinary `def` functions, not `async def`. FastAPI runs them in a thread pool. The scan itself is synchronous within that worker; there is no queue. The UI's 10-second fallback is independent of this lifecycle.

### Example successful lifecycle

1. `POST /api/scans` with `authorized: true`, `store: false`.
2. Pydantic builds `ScanRequest`; `url` length within 1–2048.
3. `run_scan()` returns a dict with `scan_id` and findings.
4. `_cache_ephemeral()` adds it to `_EPHEMERAL_SCANS`.
5. Response JSON includes result plus `payloads_used`, `payload_usage`, and `vulnerabilities`.

See [error_codes_and_handling.md](../07_API_DOCUMENTATION/error_codes_and_handling.md) for every status code.
