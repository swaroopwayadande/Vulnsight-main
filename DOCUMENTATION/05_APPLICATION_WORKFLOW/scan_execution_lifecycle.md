# Scan Execution Lifecycle

## Beginner explanation

This is the detailed life of one scan inside the engine. It starts with checking that the address is allowed, fetches the page once, looks for clues, optionally lists input fields, and then builds the result. Slow checks are skipped if the internal clock says time is running out.

## Technical explanation

### Ordered stages in `engine.run_scan()`

| Step | Lines | Action |
|---|---|---|
| 1 | 64 | `reset_stop()` |
| 2 | 68 | `scan_deadline = time.monotonic() + 8`; `out_of_time()` checks it |
| 3 | 69-72 | `validate_target()`, `urlsplit()`, build origin-only `report_target`, create `SafeClient` |
| 4 | 75-96 | Declare `checks_performed`; add SSRF/path names or skip strings based on flags |
| 5 | 106-115 | `client.get(target)`; if status ≥ 500 append an error string |
| 6 | 117-127 | `check_headers()`, determine `has_csp`, `check_cookies()` |
| 7 | 130 | `check_sql_injection()` on the body |
| 8 | 132-167 | Field discovery: Playwright crawl (5 s, `domcontentloaded`) or static `find_injection_points()` |
| 9 | 170-177 | `check_script_injection()`; report unfollowed redirect |
| 10 | 184-197 | TLS inspection if HTTPS and time remains; otherwise skip string |
| 11 | 203-216 | SSRF indicators if `deep_checks` and time remains; budget 2 |
| 12 | 221-240 | `robots.txt` / `sitemap.xml` if deep+path and time remains |
| 13 | 247-259 | `active_sqli` recorded as skipped; no probes sent |
| 14 | 262-286 | Redact query string, build result dict |

```mermaid
flowchart TD
    A["reset_stop + 8s deadline"] --> B["validate target"]
    B --> C["GET target (5s, 64KiB, no redirects)"]
    C --> D["headers + cookies + passive SQLi"]
    D --> E["field discovery: Playwright or static"]
    E --> F["passive script checks"]
    F --> G{"HTTPS and time?"}
    G -->|yes| H["TLS"]
    G -->|no| I["skip TLS"]
    H --> J{"deep and time?"}
    I --> J
    J -->|yes| K["SSRF indicators"]
    J -->|no| L["skip SSRF"]
    K --> M{"paths and time?"}
    L --> M
    M -->|yes| N["robots + sitemap"]
    M -->|no| O["skip paths"]
    N --> P["result dict"]
    O --> P
```

### Time budget detail

`out_of_time()` is checked before TLS, SSRF, each path request, and the path loop. It is **not** checked around the main GET, the Playwright crawl, or TLS once started. A stage started just before the deadline can run beyond 8 seconds; real wall-clock behavior is *unverified* statically.

### Request budget

`MAX_HTTP_REQUESTS = 5` is implemented as 1 main GET + up to 2 SSRF probes + up to 2 path checks. It is a design constant, not a live counter. Probe endpoints and `/api/crawl` issue additional requests outside this budget.

### Result keys produced

`scan_id`, `timestamp_utc`, `target` (origin + `/`), `scanned_url` (path kept, query removed), `hostname`, `permitted_scope`, `tool_version`, `checks_performed`, `checks_skipped`, `summary`, `findings`, `injection_points`, `api_hints`, `browser_crawl`, `sqli_probe_results`, `errors`, `tls`, `disclaimer`.

### Failure handling

Target errors become HTTP 422 in the API. Transport exceptions during the main GET are converted to an error string. Browser crawl failures degrade to static parsing with an error string. Playwright absence produces its own error string in the result (engine path) or HTTP 503 (standalone crawl route).

See [detection_logic.md](../06_SCANNER_DOCUMENTATION/detection_logic.md) for what each check looks for.
