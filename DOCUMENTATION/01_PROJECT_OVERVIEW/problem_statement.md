# Problem Statement

## Beginner explanation

Checking a website for security problems is difficult for three reasons: it can take a long time, it can be risky if the tests are too aggressive, and the results are hard to read. VulnSight was built to make a *first pass* that is quick, safe, and understandable.

Another problem discovered while building it was that browsers remember checkbox settings. A test run with heavy options enabled could be restored on the next page load, making the next "quick" scan take minutes. The current code explicitly clears those checkboxes on load.

## Technical explanation

### Problems and the source-level response

| Problem observed | Evidence in code | How it is addressed |
|---|---|---|
| Scans appeared to hang for minutes | Active SQLi had no payload cap; browser restore re-enabled heavy flags | `MAX_PROBE_PAYLOADS = 5` in `sql_injection.py`; `app.js:1602-1607` clears five checkboxes on load; heavy checkboxes are `disabled` in `index.html:56,61` |
| Initial assessment exceeded the UI window | SSRF/path/TLS stages could run long | `scan_deadline = time.monotonic() + 8` in `engine.py`; skip strings recorded in `checks_skipped`; Playwright crawl 5 s with `domcontentloaded` |
| Dashboard did not open within 10 s | UI waited for the network response | `SCAN_UI_TIMEOUT_MS = 10000` and `showDashboardFallback()` open a shell without aborting the fetch (`app.js:349-355,63-76`) |
| Repeated "No stored assessment..." loop | Fallback treated absence of results as an error | Fallback now writes a neutral warning notice and no global stop is sent |
| Results were stored when the user only wanted to test | `save_scan()` was called by default | `ScanRequest.store=False`; `_EPHEMERAL_SCANS` used by default; `_finalise_probe` does not persist ephemeral scans |
| Field discovery was unclear | No bridge between crawl results and dashboard selectors | `POST /api/crawl` shows fields; its button sets `use-browser` and starts a scan whose `injection_points` populate both selector panels |
| XSS probing sent too much at once | Payload library has thousands of entries | `XSS_BATCH_SIZE = 5`, `XSS_MAX_BATCHES = 3`, 15 payload ceiling, first batch always recorded in the report with a Batch column |
| Findings were hard to trust | Raw matches without context | `Finding` includes rationale, evidence, impact, remediation, confidence, limitations, status `Needs Verification` |
| Reports were scattered | No single consolidated view in current source | `report.html` renders findings, manual testing points, probe result tables, payload usage, errors, and TLS in one page |

### Non-problems (clarified)

- "No frontend rebuild" — the project serves `app.js` and `style.css` directly. Changes require a `?v=` bump, not a bundler.
- "Consolidated report" — no such feature exists in the audited source. The HTML report is the consolidated artifact; do not claim a canvas report.
- "Background worker" — none. The 10-second shell is a UI illusion, not a background job.

### Remaining tension

The backend still accepts `deep_checks`, `path_checks`, `active_sqli`, and `sqli_categories` for API clients, but the shipped UI disables the first two flags' checkboxes and defers SQLi to the dashboard. This is intentional for safety and speed, but it means API users can request work the UI cannot. See [known_limitations.md](../10_SECURITY_AND_LIMITATIONS/known_limitations.md).
