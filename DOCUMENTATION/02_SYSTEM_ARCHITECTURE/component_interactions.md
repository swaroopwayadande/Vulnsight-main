# Component Interactions

## Beginner explanation

This page describes who talks to whom. The browser never reads the database directly. The scanner never writes the dashboard directly. Everything passes through the API, which acts as the single coordinator.

## Technical explanation

### Interaction map

```mermaid
sequenceDiagram
    actor U as Operator
    participant JS as app.js
    participant API as app/main.py
    participant ENG as engine.py
    participant MOD as scanner modules
    participant T as Target
    participant ST as DB / ephemeral cache

    U->>JS: enter URL + confirm authorization
    JS->>API: POST /api/scans (JSON)
    API->>API: ScanRequest validation + authorized check
    API->>ENG: run_scan(...)
    ENG->>T: bounded GET (no redirect follow)
    ENG->>MOD: passive checks
    MOD-->>ENG: Finding objects
    ENG->>MOD: optional SSRF/path checks
    ENG->>T: optional Playwright crawl
    ENG-->>API: result dict
    API->>ST: save_scan if store=True else _cache_ephemeral
    API-->>JS: result JSON
    JS->>JS: renderResult + build selectors
    U->>JS: select fields, click probe
    JS->>API: POST /api/scans/{scan_id}/sqli-probe or /api/scans/{scan_id}/xss-probe
    API->>API: _enforce_scope + authorize
    API->>MOD: probe_injection_points / probe_xss_points
    MOD->>T: safe canary payloads in batches
    MOD-->>API: result rows
    API->>ST: _finalise_probe merge
    API-->>JS: results + usage
    JS->>JS: per-payload tables + usage strip
```

### Detailed edges

| From | To | Mechanism | Notes |
|---|---|---|---|
| `index.html` | `app.js` | DOM events | Form submit, button clicks, checkbox changes |
| `app.js` | `app/main.py` | `fetch()` with JSON | 10 distinct call sites mapped in [frontend_to_backend_communication.md](../05_APPLICATION_WORKFLOW/frontend_to_backend_communication.md) |
| `app/main.py` | `run_scan()` | Direct Python call | Synchronous, inside the request |
| `engine.py` | `http_client.SafeClient` | `get()` / `post()` | Size-limited, timeout-bounded, redirects not followed |
| `engine.py` | detection modules | Function calls | Each returns findings or structured results |
| `engine.py` | `crawler.crawl_page()` | Optional call | Only when `use_browser=True` |
| `app/main.py` | `app/database.py` | `save_scan`, `get_scan`, `list_scans`, `clear_scans` | Only when persistence is requested or an existing DB scan is probed |
| `app/main.py` | `_EPHEMERAL_SCANS` | dict operations | Default result store |
| `app/main.py` | probe modules | `probe_injection_points`, `probe_xss_points` | After field selection |
| Probe modules | `response_analyzer` | Comparison helpers | Error/boolean/time/union classification |
| `app/main.py` | `report.html` | Jinja2 `TemplateResponse` | On report link click |
| `scan_control` | probe loops | `is_stop_requested()` | Cooperative, checked between sends |

### What does not happen

- No component pushes updates to the browser (no WebSocket/SSE).
- The 10-second fallback is purely client-side; the server is unaware of it.
- `POST /api/scans/stop` does not cancel an in-flight initial scan; it only flips a flag read by probe loops.
- `DELETE /api/scans` does not clear the in-memory ephemeral cache.
- The crawler does not inject its fields into the current dashboard; its "use for assessment" button starts a new scan with browser discovery enabled.

### Coupling notes for maintainers

- `app.js` must stay in sync with Pydantic field names; there is no generated client.
- Changing result keys (for example `injection_points` or `batch`) requires updating both `buildResultHTML` and `report.html`.
- Changing the number of payload batches requires updating `XSS_BATCH_SIZE`, tests in `tests/test_payload_usage.py`, and the explanatory text in `report.html`.
- Asset query strings in `index.html` must be bumped after JS/CSS edits.

See [application_execution_flow.md](application_execution_flow.md) for the chronological view.
