# API Overview

## Beginner explanation

An API is a menu of actions the browser can ask the server to perform. VulnSight's API speaks JSON: the browser sends a small JSON message, and the server sends a JSON answer. The dashboard itself also comes from the API as an HTML page.

## Technical explanation

### Base URL and style

- Base URL: `http://127.0.0.1:8000` (loopback only via `start.sh`).
- Framework: FastAPI, version `0.1.0` (`app/main.py:173-180`).
- Content type for requests: `application/json`.
- Automatic interactive docs: `/docs`, `/redoc`, machine schema `/openapi.json`.
- There is no API key, token, cookie session, or CORS middleware.

### Route inventory (14 custom routes)

| Group | Routes |
|---|---|
| UI / health | `GET /`, `GET /health` |
| History | `GET /api/scans`, `DELETE /api/scans`, `GET /api/scans/{scan_id}` |
| Scanning | `POST /api/scans`, `POST /api/crawl` |
| Probing | `POST /api/scans/{scan_id}/sqli-probe`, `POST /api/scans/{scan_id}/xss-probe` |
| Reporting | `GET /api/scans/{scan_id}/report.json`, `GET /api/scans/{scan_id}/report.html` |
| Payloads | `GET /api/payloads`, `POST /api/payloads/reload` |
| Stop | `POST /api/scans/stop` |

Handler functions are ordinary `def` (not `async def`) and therefore run in FastAPI's thread pool. There is no background task queue.

### Request models

All bodies are Pydantic v2 `BaseModel` subclasses in `app/main.py`: `ScanRequest` (L183), `ManualFieldDescriptor` (L216), `SqliProbeRequest` (L232), `XssProbeRequest` (L268), `CrawlRequest` (L300). Invalid bodies produce FastAPI's standard `422` validation response before handler code runs.

### Common behaviors

- **Authorization gate.** Scan, crawl, and probe handlers check `payload.authorized` first and return `400` when false.
- **Target gate.** `validate_target()` is called by `run_scan()` and `crawl_target()`; `TargetError` is mapped to `422`.
- **Scope gate.** Probe handlers call `_enforce_scope(injection_points, permitted_hostname)` and return `422` if any absolute field location targets a different hostname.
- **Result lookup.** `GET` detail/report routes and probes use `_load_result()` (DB first, then `_EPHEMERAL_SCANS`) and return `404` when nothing is found.
- **Storage policy.** Only `POST /api/scans` with `store=True` writes to SQLite. The default uses the process-local `_EPHEMERAL_SCANS` dict.
- **Stop control.** `POST /api/scans/stop` sets a process-wide cooperative flag read by probe loops; it does not cancel an in-flight HTTP request.

### Response shapes at a glance

| Route | Success response |
|---|---|
| `GET /` | rendered `index.html` with a `history` list |
| `GET /health` | `{"status": "ok"}` |
| `GET /api/scans` | list of stored scan dicts (max 25) |
| `DELETE /api/scans` | `{"ok": true}` |
| `POST /api/scans` | full result dict including `scan_id`, `findings`, `injection_points`, `payloads_used` |
| `POST /api/crawl` | `url`, `page_title`, `final_url`, `field_count`, `fields`, `api_hints`, `errors` |
| `POST /.../sqli-probe` | `scan_id`, `target`, `probed_field_ids`, `probed_params`, `results`, `time_based_results`, usage metadata |
| `POST /.../xss-probe` | same without `time_based_results` |
| `GET /api/scans/{scan_id}` | enriched result dict |
| `GET /.../report.json` | same JSON with `Content-Disposition: attachment` |
| `GET /.../report.html` | rendered `report.html` |
| `GET /api/payloads` | payload statistics, totals, categories, usage |
| `POST /api/payloads/reload` | `ok`, `reloaded`, counts, statistics, usage |
| `POST /api/scans/stop` | `{"ok": true, "stop_requested": true}` |

### How to explore it safely

Start the app, open <http://127.0.0.1:8000/docs>, and use the FastAPI forms. For local practice, supply `local_lab: true` and the demo target on port 8080. Do not point the API at systems you do not own or have written permission to assess.

See [api_endpoints.md](api_endpoints.md) for every route's exact contract.
