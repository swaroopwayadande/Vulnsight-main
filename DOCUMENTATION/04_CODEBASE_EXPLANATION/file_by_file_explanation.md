# File-by-File Explanation

## Beginner explanation

Each file below has one job. This page says what the job is, what would break if the file disappeared, and gives a small example of its role. Caches and generated files are skipped.

## Technical explanation

### Entry points and infrastructure

#### `app/main.py`
- **Purpose:** FastAPI application, all routes, request models, storage decisions, report endpoints.
- **Contains:** `ScanRequest`, `CrawlRequest`, `SqliProbeRequest`, `XssProbeRequest`, `ManualFieldDescriptor`; helpers `_load_result`, `_cache_ephemeral`, `_finalise_probe`, `_with_payload_context`, `_enforce_scope`; 14 custom routes plus FastAPI's automatic `/docs`, `/redoc`, `/openapi.json`.
- **Communicates with:** `app/database.py`, `app/scanner/engine.py`, `app/scanner/crawler.py`, probe functions, `app/core/*`, templates.
- **If missing:** nothing can be served; `start.sh` fails immediately.
- **Example:** `POST /api/scans` receives `{"url": ..., "authorized": true, "store": false}` and returns the scan result.

#### `app/database.py`
- **Purpose:** SQLite persistence for opt-in stored scans.
- **Contains:** `DATA_DIR`, `engine`, `SessionLocal`, `Base`, `ScanRecord`, `_json_default`, `save_scan`, `get_scan`, `list_scans`, `clear_scans`.
- **Communicates with:** `app/main.py`, `data/vulnsight.db`.
- **If missing:** imports in `main.py` fail; no history and no stored results.
- **Example:** `save_scan(result)` upserts one row keyed by `scan_id`.

#### `start.sh`
- **Purpose:** Local developer launcher.
- **Contains:** venv activation, uvicorn version check, `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload`.
- **If missing:** the app can still be launched manually with the documented uvicorn command.

#### `local_test_server.py`
- **Purpose:** Practice target that echoes a form and omits protective headers.
- **Contains:** `do_GET`, `do_POST`, bind `127.0.0.1`, default port 8080.
- **If missing:** no local lab target; external authorized targets can still be used.

### Core services

#### `app/core/payload_manager.py`
- **Purpose:** Load and classify payload text files with a cache and hot reload.
- **Key symbols:** `Payload`, `PayloadManager`, `canonical_vulnerability`, `load_all_payloads`, `load_payloads_by_type`, `load_payloads_by_category`, `get_payload_statistics`, `reload_payloads`, `DEFAULT_PAYLOAD_ROOTS`.
- **Communicates with:** `payload/`, `payods/`, `PayloadsAllTheThings/`, `/api/payloads`, probe modules.
- **If missing:** category-based probes and the payload sidebar cannot work; built-in fallback payloads still exist in the scanner modules.
- **Example:** `load_payloads_by_category("error_based", "sqli")` returns classified entries.

#### `app/core/payload_usage.py`
- **Purpose:** Count how many payloads were actually sent, per vulnerability and per scan.
- **Key symbols:** `count_sent_payloads`, `record_payload_usage`, `reset_scan_usage`, `get_payload_usage`.
- **If missing:** usage pills and report counters would be wrong; scans still run.
- **Example:** rows with status `skipped` or `not-selected` are not counted.

#### `app/core/response_analyzer.py`
- **Purpose:** Compare baseline vs probe responses and score confidence.
- **Key symbols:** `ResponseSnapshot`, `ResponseComparison`, `DetectedError`, `BooleanDetection`, `TimeDetection`, `UnionDetection`, `find_new_error`, `detect_boolean_based`, `assess_time_delay`, `detect_union_based`, `analyze_xss_response`, `score_confidence`.
- **Communicates with:** `sql_injection.py`, `script_injection.py`.
- **If missing:** active probing could not classify results.
- **Example:** a 2-second delay above the 1.8 s threshold becomes `confirmed`.

#### `app/core/scan_control.py`
- **Purpose:** Thread-safe cooperative stop flag.
- **Key symbols:** `reset_stop`, `request_stop`, `is_stop_requested`.
- **If missing:** `/api/scans/stop` has no effect; probe loops lose their stop check.

### Scanner modules

#### `app/scanner/engine.py`
- **Purpose:** Orchestrate one quick assessment.
- **Key symbols:** `run_scan`, `VERSION`, `MAX_HTTP_REQUESTS`, `_SSRF_PROBE_BUDGET`, `_PATH_BUDGET`, `out_of_time`.
- **Communicates with:** every other scanner module plus `http_client.py`.
- **If missing:** `/api/scans` cannot produce results.
- **Example:** with default flags, SSRF and path checks are added to `checks_skipped`, not executed.

#### `app/scanner/target_validation.py`
- **Purpose:** Normalize URLs and block non-public targets.
- **Key symbols:** `TargetError`, `validate_target`, `resolve_addresses`, `validate_redirect`.
- **If missing:** private-network scanning would be possible; `SafeClient` would fail on import dependency.
- **Example:** `http://127.0.0.1/` without `local_lab` raises `TargetError`.

#### `app/scanner/http_client.py`
- **Purpose:** Bounded, pinned-address HTTP transport that never follows redirects.
- **Key symbols:** `SafeClient`, `ScanResponse`, `HeaderCollection`.
- **If missing:** no target requests can be sent.
- **Example:** `client.get(url)` returns status, headers, and at most 64 KiB of body.

#### `app/scanner/crawler.py`
- **Purpose:** Optional Playwright render-only field discovery.
- **Key symbols:** `crawl_page`, `CrawlResult`, `PlaywrightUnavailable`, `_extract_api_hints`, `_risk`.
- **If missing:** browser discovery unavailable; static field parsing still works.
- **Example:** returns fields `F001`, `F002` with source, method, location, and risk.

#### `app/scanner/findings.py`
- **Purpose:** Common finding shape.
- **Key symbols:** `Severity`, `Finding`, `severity_summary`.
- **If missing:** every detection module loses its output type.
- **Example:** `Finding(...).to_dict()` produces the JSON stored in reports.

#### `app/scanner/headers.py`, `cookies.py`, `exposed_paths.py`, `ssrf_indicators.py`, `tls_checks.py`
- **Purpose:** Passive checks. See [scanner_modules.md](../06_SCANNER_DOCUMENTATION/scanner_modules.md) for exact conditions.
- **If missing:** that category of finding disappears; the rest of the scan continues.

#### `app/scanner/sql_injection.py`
- **Purpose:** Passive error detection, field discovery, error/union/boolean/time-based active probes.
- **Key symbols:** `check_sql_injection`, `find_injection_points`, `probe_injection_points`, `probe_time_based`, `MAX_PROBE_PAYLOADS`.
- **If missing:** no SQLi findings or SQLi dashboard probes.

#### `app/scanner/script_injection.py`
- **Purpose:** Passive script-sink detection and batched XSS canary probes.
- **Key symbols:** `check_script_injection`, `probe_xss_points`, `_batched_payloads`, `XSS_BATCH_SIZE`, `XSS_MAX_BATCHES`.
- **If missing:** no XSS findings or XSS dashboard probes.

### Frontend and templates

#### `app/static/app.js`
- **Purpose:** All browser behavior.
- **Key symbols:** `renderResult`, `buildResultHTML`, `buildInjectionPointsPanel`, `buildXssPanel`, `attachInjectionPanelListeners`, `attachXssPanelListeners`, `buildPerPayloadResults`, `renderCrawlPanel`, `showDashboardFallback`, `refreshHistory`.
- **If missing:** the page renders but nothing works.

#### `app/templates/index.html`
- **Purpose:** Form, sidebar, history, empty dashboard, result container.
- **Key IDs:** `scan-form`, `url`, `authorized`, `local-lab`, `use-browser`, `store-scan`, `deep-checks`, `active-sqli`, `crawl-btn`, `result`, `history`.
- **If missing:** `GET /` has no template to render.

#### `app/templates/report.html`
- **Purpose:** Standalone HTML report with findings, probe tables, payload usage, errors.
- **If missing:** `/api/scans/{scan_id}/report.html` fails; JSON report still works.

#### `app/static/style.css`
- **Purpose:** Colors, layout, badges, notices, responsive rules.
- **If missing:** the app works but is unstyled.

### Tests

Each `tests/test_*.py` file is described in [development_workflow.md](../11_DEVELOPER_DOCUMENTATION/development_workflow.md) and [debugging_guide.md](../11_DEVELOPER_DOCUMENTATION/debugging_guide.md). They use fake clients and monkeypatched sockets; no test needs a live target.
