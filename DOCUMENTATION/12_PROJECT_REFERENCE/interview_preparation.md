# Interview Preparation — 45 Implementation-Based Questions

## Beginner explanation

Each question below has a short answer you could say out loud, followed by the exact source detail an interviewer will expect. All answers come from the current source tree, not the older `README.md` or `reports/` files.

## Technical explanation

### A. Project and architecture (1–8)

**1. What is VulnSight in one sentence?**
- Simple: A local website checker that shows possible security issues and writes a report.
- Technical: A FastAPI app (`app/main.py`, version `0.1.0`) with a plain JS dashboard (`app/static/app.js`), a bounded scan engine (`app/scanner/engine.py::run_scan`), optional SQLite storage (`app/database.py`), and safe canary probes.

**2. How many layers does the app have?**
- Simple: Browser, API, scanner, storage.
- Technical: Presentation (`index.html`, `app.js`, `style.css`), HTTP interface (`app/main.py`), orchestration (`engine.py`), detection (`app/scanner/*.py`), transport (`http_client.py`, `target_validation.py`), shared services (`app/core/*.py`), persistence (`app/database.py` + `_EPHEMERAL_SCANS`), and reporting (`report.html` / `report.json`).

**3. Where does the app listen?**
- Simple: Only on your own computer at port 8000.
- Technical: `start.sh` runs `uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload`.

**4. Is the scan synchronous or backgrounded?**
- Simple: It runs during the request; the dashboard just opens early.
- Technical: `create_scan()` is a normal `def` handler calling `run_scan()` directly. The 10-second `showDashboardFallback()` is client-side only; no queue or worker exists.

**5. What are the main request models?**
- Simple: Rules for what a request may contain.
- Technical: Pydantic v2 models in `app/main.py`: `ScanRequest` (L183), `ManualFieldDescriptor` (L216), `SqliProbeRequest` (L232), `XssProbeRequest` (L268), `CrawlRequest` (L300).

**6. How many custom routes exist?**
- Simple: Fourteen, plus FastAPI's docs pages.
- Technical: `GET /`, `GET /health`, `GET/DELETE /api/scans`, `POST /api/scans`, `POST /api/crawl`, two probe POSTs, `GET /api/scans/{scan_id}`, two report GETs, `GET /api/payloads`, `POST /api/payloads/reload`, `POST /api/scans/stop`; plus `/docs`, `/redoc`, `/openapi.json`.

**7. What version is reported?**
- Simple: 0.1.0.
- Technical: `version="0.1.0"` in `app/main.py:173-180` and `VERSION = "0.1.0"` in `engine.py:26`; result key `tool_version`.

**8. Is there authentication, CORS, or a queue?**
- Simple: No.
- Technical: No auth middleware, no CORS middleware, no queue/worker in `app/main.py`; only an operator checkbox gate.

### B. API and request lifecycle (9–15)

**9. What happens on `POST /api/scans`?**
- Simple: It checks permission, scans, counts payloads, then saves or caches.
- Technical: `create_scan()` checks `authorized`, `reset_stop()`, calls `run_scan()` (with `path_checks=payload.path_checks or payload.deep_checks`), `reset_scan_usage`, counts SQLi payloads, calls `save_scan()` if `store` else `_cache_ephemeral()`, returns the result.

**10. What error code is returned without authorization?**
- Simple: 400.
- Technical: Each of the four authorized-gated handlers raises `HTTPException(400, detail=...)` with a route-specific message.

**11. How does the API find an old result?**
- Simple: It looks in the database, then memory.
- Technical: `_load_result(scan_id)` = `get_scan(scan_id) or _EPHEMERAL_SCANS.get(scan_id)` (`app/main.py:46-48`).

**12. What does `POST /api/crawl` return?**
- Simple: A list of input fields without testing them.
- Technical: `crawl_target()` returns `url`, `page_title`, `final_url`, `field_count`, `fields`, `api_hints`, `errors`; `PlaywrightUnavailable` maps to 503.

**13. What do probe endpoints return?**
- Simple: Rows showing what happened for each payload.
- Technical: SQLi returns `results` and `time_based_results`; XSS returns `results`; both include `scan_id`, `target`, `probed_field_ids`, `probed_params`, and `_finalise_probe()` usage metadata.

**14. How is scope enforced during probes?**
- Simple: The API refuses fields that point to another host.
- Technical: `_enforce_scope(injection_points, permitted_hostname)` (L309) checks absolute `location` values, raises 422 with a `Scope violation: ...` detail, and logs a warning.

**15. Does `/api/scans/stop` cancel a request?**
- Simple: No, it asks probe loops to stop.
- Technical: `scan_stop()` calls `request_stop()`, which sets `_STOP_REQUESTED` under a lock in `app/core/scan_control.py`; probe loops check `is_stop_requested()` between sends.

### C. Engine and targets (16–23)

**16. What does `run_scan()` return?**
- Simple: A dictionary of findings, fields, errors, and metadata.
- Technical: Keys are `scan_id`, `timestamp_utc`, `target`, `scanned_url`, `hostname`, `permitted_scope`, `tool_version`, `checks_performed`, `checks_skipped`, `summary`, `findings`, `injection_points`, `api_hints`, `browser_crawl`, `sqli_probe_results`, `errors`, `tls`, `disclaimer`.

**17. What is the time budget?**
- Simple: Eight seconds for slow stages.
- Technical: `scan_deadline = time.monotonic() + 8` at `engine.py:68`; `out_of_time()` gates TLS, SSRF, and path checks, but does not abort a started request or Playwright crawl.

**18. What is `MAX_HTTP_REQUESTS = 5`?**
- Simple: A plan for at most five initial requests.
- Technical: 1 main GET + `_SSRF_PROBE_BUDGET = 2` + `_PATH_BUDGET = 2`. It is a design constant, not a live counter; probes send more requests.

**19. How are private targets blocked?**
- Simple: Only public addresses are allowed unless local lab mode is on.
- Technical: `validate_target()` rejects localhost without `local_lab`, checks literal IPs with `is_global`, and `resolve_addresses()` checks every DNS record; local lab allows loopback + global but still blocks RFC1918/link-local.

**20. How does `SafeClient` prevent DNS rebinding?**
- Simple: It connects to the address it checked.
- Technical: `SafeClient._request()` resolves addresses with `resolve_addresses()` and uses `PinnedHTTPConnection`/`PinnedHTTPSConnection` to `sock.connect(sockaddr)` to `records[0]`.

**21. Are redirects followed?**
- Simple: No; they are reported as unassessed.
- Technical: `ScanResponse.is_redirect = 300 <= status_code < 400`; the engine appends a warning string. `validate_redirect()` exists but is unused.

**22. What are the transport limits?**
- Simple: 5 seconds and 64 KB per response.
- Technical: `SafeClient(local_lab=False, timeout=5, max_bytes=65536)`; `response.read(max_bytes + 1)` raises `ValueError` if larger; TLS uses `ssl.create_default_context()`.

**23. How is the stored URL privacy-safe?**
- Simple: The query part is removed.
- Technical: `safe_scanned_url = urlunsplit((scheme, netloc, path, "", ""))`; cookie values are redacted in `cookies.py`.

### D. Detection modules (24–31)

**24. Which headers are checked?**
- Simple: CSP, nosniff, Referrer-Policy, Permissions-Policy, HSTS, framing.
- Technical: `check_headers()` in `headers.py` produces IDs `header.content-security-policy`, `header.x-content-type-options`, `header.referrer-policy`, `header.permissions-policy`, `header.strict-transport-security`, `header.framing`; HSTS needs positive decimal `max-age`.

**25. How are cookies checked safely?**
- Simple: Missing flags are reported; values are hidden.
- Technical: `check_cookies()` flags missing Secure (HTTPS only), HttpOnly for session-like names (`session`, `auth`, `token`, `sid`), missing/invalid SameSite, and `SameSite=None` without Secure. Evidence says `value redacted`.

**26. How does passive SQLi detection work?**
- Simple: It looks for database error text in the page.
- Technical: `check_sql_injection()` searches `response_analyzer._COMPILED` regexes over the first 64 KiB, picks the highest `_SEV_RANK`, and returns one `vuln.sql-injection-exposure` finding.

**27. What passive script checks exist?**
- Simple: Dangerous JS patterns and `javascript:` links.
- Technical: `check_script_injection()` finds sinks (`eval(`, `document.write(`, `.innerHTML=`, `new Function(`), `javascript:` attributes, inline `on*` handlers without CSP, and template markers in scripts; four finding IDs.

**28. What does the SSRF module do?**
- Simple: Looks for URL-like parameters and tries a couple of cloud metadata paths.
- Technical: `check_ssrf_indicators()` uses a body regex for parameters such as `url`/`redirect`/`next`/`callback`, then at most 2 GETs to six configured metadata paths; 200 + regex gives High, 200 alone gives Medium/Low confidence.

**29. What does `robots.txt` checking produce?**
- Simple: An informational note if the file is public.
- Technical: `classify_path_response()` in `exposed_paths.py` returns `path.robots.txt` or `path.sitemap.xml` only for status 200, with content type and body size in evidence.

**30. Is TLS a finding?**
- Simple: No, it is shown as a status block.
- Technical: `inspect_tls()` returns a dict with `used`, `ok`, `certificate_valid`, `expired`, `hostname_match`, subject, `notAfter`, `tls_version` or a detail string.

**31. How does Playwright discovery work?**
- Simple: It opens a hidden browser and lists fields.
- Technical: `crawl_page()` lazily imports `sync_playwright`, launches headless Chromium with `--no-sandbox`, extracts URL params/forms/orphans/contenteditables into `F###` fields, finds up to 50 API hints, and sends no payloads. Engine uses `timeout_ms=5000`, `wait_until="domcontentloaded"`.

### E. Active probing (32–39)

**32. When do active probes run?**
- Simple: Only after you select fields in the dashboard.
- Technical: Probe endpoints load the scan, require `selected_field_ids` or `selected_params`, enforce scope, create `SafeClient`, then call `probe_injection_points()` / `probe_xss_points()`.

**33. What payloads does SQLi probing use by default?**
- Simple: Five small markers, not destructive commands.
- Technical: `_PROBE_PAYLOADS` contains five `(value, description)` pairs: single quote, doubled quote, `1 AND 1=2--`, `1' AND '1'='2`, and backslash; `MAX_PROBE_PAYLOADS = 5`. Categories resolve from `payload_manager` with a built-in fallback.

**34. How is an SQLi error finding triggered?**
- Simple: A new database error appears that was not in the clean page.
- Technical: `find_new_error(baseline_text, test_text)` requires a compiled pattern in the probe text and not in the baseline; `probe_injection_points()` creates `vuln.sql-injection-active-probe` (High/High, `Needs Verification`).

**35. What are the SQLi time thresholds?**
- Simple: About 1.8 s is strong, 0.8 s is suspicious.
- Technical: `_TIME_HIGH_CONFIDENCE_DELTA = 1.8`, `_TIME_MED_CONFIDENCE_DELTA = 0.8` seconds; `assess_time_delay()` uses 1800/800 ms; `probe_time_based()` is GET-only and builds findings `vuln.sql-injection-time-based`.

**36. How does XSS batching work?**
- Simple: Try 5 harmless markers; only try more if nothing reflected.
- Technical: `_batched_payloads()` yields 5 items per batch for at most 3 batches (`XSS_BATCH_SIZE = 5`, `XSS_MAX_BATCHES = 3`, `MAX_XSS_PROBE_PAYLOADS = 15`); it stops after a batch where `state["confirmed"]` is True and checks the stop flag between yields.

**37. What is a canary?**
- Simple: A harmless marker used to see if text comes back unchanged.
- Technical: `_CANARY = "vulnsight-xss-canary"`; `_XSS_PROBE_PAYLOADS` include `<vulnsight-xss-canary>` and breakout variants. `_reflected_unescaped()` requires the token in probe text and absent from baseline.

**38. How is XSS confidence decided?**
- Simple: Reflection in an executable-looking context is stronger.
- Technical: `analyze_xss_response()` sets context (`javascript`, `html`, `attribute`), `executable_context`, and confidence: High for raw+executable, Medium for raw, else Low; status stays `Needs Verification`.

**39. How are probe results merged into a scan?**
- Simple: Duplicates are removed and summaries are recalculated.
- Technical: `_finalise_probe()` dedupes rows by `_result_identity = (field_id, payload, status)` and findings by `_finding_identity = (id, url, parameter, payload)`, recomputes summary/vulnerabilities, and writes to DB only if `get_scan(scan_id)` is not None.

### F. Storage, UI, security, and tests (40–45)

**40. Where do results live by default?**
- Simple: In server memory, up to 25 results, lost on restart.
- Technical: `_EPHEMERAL_SCANS` in `app/main.py:42` with `_EPHEMERAL_LIMIT = 25` and FIFO eviction in `_cache_ephemeral()`.

**41. What is the SQLite schema?**
- Simple: One table with four columns.
- Technical: `ScanRecord` maps to `scans` with `scan_id` PK, `timestamp_utc`, `hostname`, `result_json` (TEXT, serialized with `_json_default`); `Base.metadata.create_all(engine)` runs at import.

**42. What does `DELETE /api/scans` clear?**
- Simple: Stored history only.
- Technical: `clear_history()` calls `clear_scans()` (`query(ScanRecord).delete()`). It does not purge `_EPHEMERAL_SCANS`.

**43. What happens in the browser at 10 seconds?**
- Simple: A warning shell opens, but the request continues.
- Technical: `SCAN_UI_TIMEOUT_MS = 10000`; `showDashboardFallback()` writes a notice into `#result`, does not abort the `AbortController`, does not call stop, and does not re-enable submit. `renderResult()` replaces it when JSON arrives.

**44. How is XSS/escaping handled in the UI?**
- Simple: Text is escaped before it is inserted into the page.
- Technical: `esc()` escapes `&`, `<`, `>`, and `"`; Jinja autoescaping protects `index.html` history and `report.html`. `esc()` does not escape single quotes, but generated attributes use double quotes.

**45. How is the project tested and what is unverified?**
- Simple: 133 automated tests use fake targets; real-world exploitability is not proven.
- Technical: `tests/` has 10 files, `pyproject.toml` sets pytest/Ruff options, last full run was `133 passed`. Unverified: real wall-clock budget under load, Chromium availability in a given sandbox, real target behavior, payload effectiveness, and DB row contents.

### Interview tips

- Always distinguish **passive** (first scan) from **active** (dashboard probes).
- Always say findings are `Needs Verification`, not proven exploits.
- Quote exact constants when asked about speed or safety: 8 s, 5 s, 64 KiB, 5, 5×3, 25.
- If a question mentions canvas reports, sqlmap, background workers, or authentication, explain that those are absent in current source.
