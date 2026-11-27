# Complete System Architecture

## Beginner explanation

VulnSight has four main parts, like a small restaurant:

- The **web page** (frontend) is the menu and the table where you place an order.
- The **API** is the waiter: it carries your order to the kitchen and brings the answer back.
- The **scan engine** is the kitchen: it does the actual checking.
- The **database and in-memory cache** are the storage room: they keep results if you explicitly ask them to.

Everything runs on one computer (`127.0.0.1`) in the default setup. There is no separate server, no user accounts, and no cloud service.

## Technical explanation

```mermaid
flowchart TD
    U["User / authorized operator"] -->|browser| FE["Frontend: index.html + app.js<br/>served by FastAPI StaticFiles"]
    FE -->|fetch JSON| API["Backend API: app/main.py<br/>FastAPI on 127.0.0.1:8000"]
    API -->|validate| VAL["Pydantic models<br/>ScanRequest, probe requests"]
    API -->|run scan| ENG["Scan engine<br/>app/scanner/engine.py"]
    ENG -->|HTTP GET / POST| T["Authorized target website"]
    ENG -->|optional browser| CR["Playwright crawler<br/>app/scanner/crawler.py"]
    ENG -->|detect| MOD["Detection modules<br/>headers, cookies, TLS, SQLi, SSRF, paths"]
    API -->|probe endpoints| PR["Active probes<br/>sql_injection.py, script_injection.py"]
    PR -->|safe canary payloads| T
    API -->|store=False| EP["_EPHEMERAL_SCANS<br/>process-local dict, max 25"]
    API -->|store=True| DB["SQLite: data/vulnsight.db<br/>table scans"]
    API -->|Jinja2| RP["report.html / report.json"]
    FE -->|render dashboard| RES["Findings + field selectors<br/>in #result"]
```

### Layers and their source of truth

| Layer | Main files | Responsibility |
|---|---|---|
| Presentation | `app/templates/index.html`, `app/static/app.js`, `app/static/style.css` | Form, dashboard, selectors, notices, history, report links |
| HTTP interface | `app/main.py` | Routes, request validation, authorization gate, scope checks, result assembly |
| Orchestration | `app/scanner/engine.py` | Runs checks in order, enforces an 8-second budget, records skipped checks |
| Detection | `app/scanner/headers.py`, `cookies.py`, `tls_checks.py`, `sql_injection.py`, `script_injection.py`, `ssrf_indicators.py`, `exposed_paths.py`, `findings.py` | Turns observed responses into `Finding` objects |
| Transport | `app/scanner/http_client.py`, `app/scanner/target_validation.py` | Bounded sockets, redirects not followed, private-target blocking |
| Discovery | `app/scanner/crawler.py` | Optional Playwright rendering for JavaScript-heavy pages |
| Shared services | `app/core/payload_manager.py`, `payload_usage.py`, `response_analyzer.py`, `scan_control.py` | Payload library, accounting, comparison logic, cooperative stop flag |
| Persistence | `app/database.py`, `data/vulnsight.db`, `_EPEMERAL_SCANS` in `app/main.py` | Optional durable history and default transient results |
| Reporting | `app/templates/report.html`, `app/main.py` routes | Human-readable HTML report and JSON download |
| Tests | `tests/*.py` | 133 collected tests covering all of the above |

### Important architectural decisions visible in the code

1. **Synchronous request handling.** `POST /api/scans` calls `run_scan()` directly inside the request. There is no task queue or background worker process in `app/main.py`. The UI opens a dashboard shell after 10 seconds while the same HTTP request continues.
2. **Fast default.** `ScanRequest.deep_checks` and `path_checks` default to `False`, and `app/static/app.js` disables the corresponding checkboxes. SSRF and robots/sitemap probes are opt-in.
3. **No storage by default.** `ScanRequest.store` defaults to `False`; results go into `_EPHEMERAL_SCANS` (25-entry, process-local). Only `store=True` calls `save_scan()`.
4. **Deferred active probing.** `active_sqli` is accepted by the API but the engine records it as skipped during the initial scan. Real probing happens later through `/api/scans/{scan_id}/sqli-probe` and `/api/scans/{scan_id}/xss-probe` after the user selects fields.
5. **Bounded work.** Engine budget 8 seconds, `MAX_HTTP_REQUESTS = 5`, browser crawl 5 seconds with `domcontentloaded`, SQLi payload cap 5, XSS batches of 5 up to 3 batches.
6. **Single-process stop control.** `POST /api/scans/stop` sets a process-wide flag read by probe loops; it does not abort the browser's `fetch`.

### What is absent (verified)

- No authentication, users, roles, or sessions.
- No CORS or custom middleware.
- No message queue, scheduler, or background worker framework.
- No Docker/CI/deployment configuration.
- No frontend build step or `node_modules` directory.
- No consolidated-report or canvas-report feature in the audited source tree.

See [architecture_diagrams.md](architecture_diagrams.md) for all diagrams and [application_execution_flow.md](application_execution_flow.md) for the ordered runtime story.
