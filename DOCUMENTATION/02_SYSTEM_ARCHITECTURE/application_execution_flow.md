# Application Execution Flow

## Beginner explanation

This is the step-by-step story of one assessment, from typing a URL to reading a report. Think of it as ordering food: you tell the waiter what you want, the kitchen checks what is safe to say about it, the waiter brings a plate, and you decide whether to ask for a second, more specific taste test.

## Technical explanation

### Phase 1 — Startup

1. Uvicorn imports `app.main:app`.
2. `app/database.py` creates `data/` if needed, creates the SQLite engine, and calls `Base.metadata.create_all(engine)`.
3. `app/main.py` mounts `/static`, creates `Jinja2Templates`, and registers routes.
4. `GET /` renders `index.html` with `history=list_scans()`.

### Phase 2 — Submit

1. User types a URL and ticks **I am authorized**.
2. `app.js:289-395` validates authorization, non-empty URL, and `http://` or `https://` scheme.
3. `scanInFlight` guard blocks double submits; `resultGeneration` is incremented.
4. JSON body is built with `url`, `authorized`, `local_lab`, `path_checks`, `deep_checks`, `active_sqli`, `use_browser`, `sqli_categories`, `store`.
5. `POST /api/scans` is sent with an `AbortController` signal that is never actually aborted.
6. UI disables submit, shows spinner and staged progress, shows a running notice, and shows the stop button.

### Phase 3 — Server-side scan

1. Pydantic validates `ScanRequest` (invalid → 422).
2. `authorized=False` → 400 with the authorization message.
3. `reset_stop()` clears the cooperative stop flag.
4. `run_scan()` starts; an 8-second `scan_deadline` is set.
5. `validate_target()` rejects bad schemes, embedded credentials, and private/loopback addresses unless `local_lab=True`.
6. `SafeClient.get()` fetches the target with a timeout; redirects are not followed; 5xx produces an error string in the result.
7. Passive checks run (headers, cookies, reflected SQL/XSS indicators).
8. TLS inspection runs only for HTTPS and only if time remains.
9. SSRF and robots/sitemap checks run only if `deep_checks` is true and time remains; otherwise they are recorded in `checks_skipped`.
10. Active SQLi during the initial scan is deliberately recorded as skipped.
11. Optional Playwright crawl (5 s, `domcontentloaded`) discovers fields; static parsing is the fallback.
12. Result dict is assembled with `scan_id`, timestamp, redacted URL, summary, findings, injection points, errors, TLS data, and disclaimer.

### Phase 4 — Store and respond

1. `reset_scan_usage(scan_id)` and payload counters are recorded.
2. If `store=True` → `save_scan()`; otherwise → `_cache_ephemeral()`.
3. JSON response returns to `app.js`.

### Phase 5 — Browser rendering

1. If 10 seconds passed with no response, `showDashboardFallback()` already opened a warning shell. A successful response now replaces it via `renderResult()`.
2. A failed response replaces the shell with an error notice.
3. `renderResult()` builds severity cards, finding cards, errors, download links, injection-point selectors, XSS selectors, and a payload usage strip.
4. `refreshHistory()` and `loadPayloadLibrary()` update the sidebar.

### Phase 6 — Discovery and probing

1. **Discover Fields** (optional) → `POST /api/crawl` → read-only field table; "Run assessment with these fields" sets `use-browser` and starts a new scan.
2. User ticks fields in the SQLi or XSS panel and clicks the probe button.
3. `app.js` confirms once per rendered result, then POSTs selected field IDs, manual descriptors, `local_lab`, and categories.
4. API re-checks authorization, loads the result, verifies at least one field and a recorded URL, enforces hostname scope, and creates an HTTP client.
5. Probe modules send safe payloads. XSS uses batches of 5 (max 3 batches); SQLi resolves at most 5 payloads per run.
6. `_finalise_probe()` deduplicates results and findings, recomputes summary/vulnerabilities/usage, and writes back to DB or ephemeral cache.
7. Browser renders per-payload tables and updated usage.

### Phase 7 — Reporting

`GET /api/scans/{scan_id}/report.html` or `.json` reads the result via `_load_result()`, enriches it with `_with_payload_context()`, and renders/downloads it.

```mermaid
flowchart TD
    A["User submits form"] --> B["Client validation"]
    B --> C["POST /api/scans"]
    C --> D["Pydantic + authorization gate"]
    D --> E["run_scan: 8s budget"]
    E --> F["Passive checks + findings"]
    F --> G{"deep_checks<br/>and time left?"}
    G -->|yes| H["SSRF + robots/sitemap"]
    G -->|no| I["record in checks_skipped"]
    H --> J["Optional Playwright crawl"]
    I --> J
    J --> K["Result dict"]
    K --> L{"store?"}
    L -->|yes| M["SQLite scans table"]
    L -->|no| N["_EPHEMERAL_SCANS"]
    M --> O["JSON response"]
    N --> O
    O --> P["renderResult + selectors"]
    P --> Q{"User selects fields?"}
    Q -->|yes| R["Probe endpoints"]
    R --> S["_finalise_probe merge"]
    S --> P
    Q -->|no| T["HTML / JSON report"]
```

See [scan_execution_lifecycle.md](../05_APPLICATION_WORKFLOW/scan_execution_lifecycle.md) for scanner internals.
