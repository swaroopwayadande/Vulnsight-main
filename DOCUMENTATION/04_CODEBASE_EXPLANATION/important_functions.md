# Important Functions

## Beginner explanation

These are the named pieces of code that do the real work. If you only read ten functions, read these.

## Technical explanation

### API and orchestration

| Function | Signature / location | What it does |
|---|---|---|
| `create_scan` | `create_scan(payload: ScanRequest)` in `app/main.py:371` | Validates authorization, calls `run_scan`, records usage, saves or caches the result |
| `crawl_target` | `crawl_target(payload: CrawlRequest)` in `app/main.py:409` | Discovery-only crawl; maps Playwright absence to 503 |
| `run_sqli_probe` | `run_sqli_probe(scan_id: str, payload: SqliProbeRequest)` in `app/main.py:461` | Scope check, baseline + bounded SQLi probes, merge results |
| `run_xss_probe` | `run_xss_probe(scan_id: str, payload: XssProbeRequest)` in `app/main.py:693` | Scope check, batched XSS canary probes, merge results |
| `_load_result` | `_load_result(scan_id)` in `app/main.py:46` | DB first, ephemeral cache second |
| `_cache_ephemeral` | `_cache_ephemeral(scan_id, result)` in `app/main.py:51` | Insert with 25-entry FIFO eviction |
| `_finalise_probe` | `_finalise_probe(scan_id, *, vulnerability, result_key, results, used)` in `app/main.py:101` | Dedupe and merge probe rows/findings, recompute summary, persist only if already stored |
| `_with_payload_context` | `_with_payload_context(result)` in `app/main.py:152` | Recompute `payloads_used` and fill usage/vulnerability fields |
| `_enforce_scope` | `_enforce_scope(injection_points, permitted_hostname)` in `app/main.py:309` | Rejects absolute field locations outside the scan hostname |
| `run_scan` | `run_scan(raw_url, *, local_lab, path_checks, deep_checks, active_sqli, use_browser, sqli_categories)` in `app/scanner/engine.py:40` | Full quick assessment; returns the result dict |

### Validation and transport

| Function | Location | What it does |
|---|---|---|
| `validate_target` | `app/scanner/target_validation.py:32` | URL syntax, scheme, credentials, hostname, public-address checks |
| `resolve_addresses` | `app/scanner/target_validation.py:13` | DNS lookup with local-lab-aware safety check on every record |
| `SafeClient._request` | `app/scanner/http_client.py:47` | Pinned socket, 5 s timeout, 64 KiB cap, no redirects |
| `crawl_page` | `app/scanner/crawler.py:142` | Playwright field discovery; returns `CrawlResult` |

### Detection and probing

| Function | Location | What it does |
|---|---|---|
| `check_headers` | `app/scanner/headers.py:18` | Missing/weak header findings |
| `check_cookies` | `app/scanner/cookies.py:6` | Missing Secure/HttpOnly/SameSite findings with values redacted |
| `check_sql_injection` | `app/scanner/sql_injection.py:265` | One finding if new DB error signatures appear in static body |
| `check_script_injection` | `app/scanner/script_injection.py:110` | Dangerous sinks, `javascript:` URLs, inline handlers, template snippets |
| `check_ssrf_indicators` | `app/scanner/ssrf_indicators.py:66` | URL-like parameter names and up to 2 metadata path probes |
| `classify_path_response` | `app/scanner/exposed_paths.py:8` | Informational finding when robots/sitemap returns 200 |
| `inspect_tls` | `app/scanner/tls_checks.py:10` | Certificate/hostname/expiry status dict |
| `probe_injection_points` | `app/scanner/sql_injection.py:439` | Baseline + up to 5 payloads per selected field |
| `probe_time_based` | `app/scanner/sql_injection.py:987` | GET-only timing probe with 1800/800 ms thresholds |
| `probe_xss_points` | `app/scanner/script_injection.py:420` | 5-payload batches, max 3 batches, reflection findings |
| `_batched_payloads` | `app/scanner/script_injection.py:552` | Generator that completes a batch before deciding to continue |
| `find_new_error` | `app/core/response_analyzer.py:233` | Highest-severity DB error present in probe but not baseline |
| `detect_boolean_based` | `app/core/response_analyzer.py:357` | Divergence between true/false response similarity |
| `assess_time_delay` | `app/core/response_analyzer.py:407` | Classifies delay as no-anomaly/suspicious/confirmed |
| `detect_union_based` | `app/core/response_analyzer.py:462` | Low-confidence union-like digit runs |
| `analyze_xss_response` | `app/core/response_analyzer.py:505` | Reflection context, executability, confidence, status |
| `score_confidence` | `app/core/response_analyzer.py:623` | Overall confidence precedence |
| `count_sent_payloads` | `app/core/payload_usage.py:36` | Counts rows that actually sent a payload |
| `reload_payloads` | `app/core/payload_manager.py:285` module wrapper | Force reread of payload files |
| `reset_stop`, `request_stop`, `is_stop_requested` | `app/core/scan_control.py` | Cooperative stop flag |

### Browser functions (most important)

| Function | Location | What it does |
|---|---|---|
| `showDashboardFallback` | `app/static/app.js:63` | Opens 10-second dashboard shell without aborting the request |
| `renderResult` | `app/static/app.js:398` | Replaces `#result` HTML and wires all dashboard handlers |
| `buildInjectionPointsPanel` | `app/static/app.js:560` | SQLi selector table with manual add |
| `buildXssPanel` | `app/static/app.js:1073` | XSS selector table with manual add |
| `buildPerPayloadResults` | `app/static/app.js:1818` | Groups probe rows by field with expandable tables |
| `renderCrawlPanel` | `app/static/app.js:1668` | Read-only discovered-field table |

See [important_classes.md](important_classes.md) for the data structures these functions produce.
