# API Endpoints

## Beginner explanation

This table is the full menu. Each row says what you send and what you get back. Everything is local to `127.0.0.1:8000`.

## Technical explanation

### 1. `GET /` — dashboard

- Handler: `dashboard(request: Request)` at `app/main.py:343`.
- Renders `index.html` with `context={"history": list_scans()}`.
- No request body. Returns HTML.

### 2. `GET /health` — health check

- Handler: `health()` at `app/main.py:353`.
- Returns `{"status": "ok"}`. No database or target access.

### 3. `GET /api/scans` — stored history

- Handler: `history()` at `app/main.py:359`.
- Returns `list_scans()` (up to 25 rows, newest first by `timestamp_utc`).
- Ephemeral scans are not listed.

### 4. `DELETE /api/scans` — clear stored history

- Handler: `clear_history()` at `app/main.py:365`.
- Calls `clear_scans()` and returns `{"ok": true}`.
- Does **not** clear `_EPHEMERAL_SCANS`.

### 5. `POST /api/scans` — run one assessment

- Handler: `create_scan(payload: ScanRequest)` at `app/main.py:372`.
- Body fields: `url` (1..2048), `authorized` (required), `local_lab=False`, `path_checks=False`, `deep_checks=False`, `active_sqli=False`, `use_browser=False`, `sqli_categories=[]`, `store=False`.
- Flow: authorization check → `reset_stop()` → `run_scan(...)` with `path_checks=payload.path_checks or payload.deep_checks` → payload counters → `save_scan()` if `store` else `_cache_ephemeral()` → return result.
- Errors: `400` unauthorized, `422` `TargetError`, FastAPI `422` for invalid body.
- Response: full result dict (see `api_overview.md`).

### 6. `POST /api/crawl` — discovery only

- Handler: `crawl_target(payload: CrawlRequest)` at `app/main.py:410`.
- Body: `url`, `authorized`, `local_lab=False`, `timeout_ms=15000` (3000..60000).
- Flow: authorization → `validate_target()` → `crawl_page()` → response.
- Errors: `400` unauthorized, `422` target error, `503` Playwright missing, `500` other crawl failure.
- Response keys: `url`, `page_title`, `final_url`, `field_count`, `fields`, `api_hints`, `errors`.
- No payloads are injected.

### 7. `POST /api/scans/{scan_id}/sqli-probe` — targeted SQLi

- Handler: `run_sqli_probe(scan_id, payload: SqliProbeRequest)` at `app/main.py:462`.
- Body: `authorized`, `selected_field_ids=[]`, `selected_params=[]`, `manual_fields=[]`, `manual_values={}`, `local_lab=False`, `time_based=False`, `categories=[]`.
- Flow: authorization → load result → selection check → recorded URL check → `reset_stop()` → synthesize manual `M###` points → `_enforce_scope()` → `SafeClient` → `probe_injection_points()` → optional `probe_time_based()` → serialize findings → `_finalise_probe()`.
- Errors: `400` unauthorized, `404` scan missing, `422` no field selected / no URL / scope violation / client creation failure, `500` probe failure. Time-based failure is non-fatal and returned as an error row.
- Response: `scan_id`, `target`, `probed_field_ids`, `probed_params`, `results`, `time_based_results`, plus usage metadata from `_finalise_probe()`.

### 8. `POST /api/scans/{scan_id}/xss-probe` — targeted XSS

- Handler: `run_xss_probe(scan_id, payload: XssProbeRequest)` at `app/main.py:694`.
- Body: same selection fields as SQLi, without `time_based`.
- Flow mirrors SQLi but calls `probe_xss_points()` and merges into `xss_probe_results`.
- Errors: `400`, `404`, `422`, `500` as above.
- Response: `scan_id`, `target`, `probed_field_ids`, `probed_params`, `results`, usage metadata.

### 9. `GET /api/scans/{scan_id}` — one result

- Handler: `scan_details(scan_id)` at `app/main.py:884`.
- `_load_result()` → `404` if missing → `_with_payload_context()` → enriched dict.

### 10. `GET /api/scans/{scan_id}/report.json` — JSON download

- Handler: `report_json(scan_id)` at `app/main.py:893`.
- Adds `Content-Disposition: attachment; filename="vulnsight-{scan_id}.json"`.

### 11. `GET /api/scans/{scan_id}/report.html` — HTML report

- Handler: `report_html(scan_id, request)` at `app/main.py:903`.
- Renders `report.html` with `context={"report": _with_payload_context(result)}`. Jinja2 autoescaping is active.

### 12. `GET /api/payloads` — payload library status

- Handler: `payload_status()` at `app/main.py:916`.
- Returns statistics plus `payload_count`, `sqli_total`, `xss_total`, `categories_by_vulnerability`, and `usage`.

### 13. `POST /api/payloads/reload` — reload payload files

- Handler: `payload_reload()` at `app/main.py:936`.
- Calls `reload_payloads()` and returns `ok`, `reloaded`, `payload_count`, `statistics`, `usage`.

### 14. `POST /api/scans/stop` — cooperative stop

- Handler: `scan_stop()` at `app/main.py:950`.
- Calls `request_stop()`; returns `{"ok": true, "stop_requested": true}`.
- Read by probe loops between sends. Does not abort the browser's `fetch()` or an in-flight request.

### Automatic routes

FastAPI also serves `/docs`, `/redoc`, and `/openapi.json` without custom handlers.

### Route ordering note

`GET /api/scans/{scan_id}` is registered before `POST /api/scans/stop`, but they use different HTTP methods, so the literal stop path is not shadowed for POST requests. There is no custom `GET /api/scans/stop` route.

See [error_codes_and_handling.md](error_codes_and_handling.md) and [request_response_examples.md](request_response_examples.md).
