# Glossary

## Beginner explanation

Security tools use a lot of special words. This page explains the words used in VulnSight's code and interface in ordinary language, then points to the real implementation.

## Technical explanation

| Term | Simple meaning | Where it appears |
|---|---|---|
| Frontend | The part you see and click in the browser | `index.html`, `app.js`, `style.css` |
| Backend | The program running on the server that does the work | `app/main.py`, `app/scanner/` |
| API | A formal way for the browser to ask the backend for something, like a waiter taking orders | FastAPI routes in `main.py` |
| HTTP request | A message a browser or tool sends to a website asking for a page or sending data | `SafeClient.get()` / `.post()` |
| HTTP response | The website's reply, including a status number and page content | `ScanResponse` |
| Payload | A small test string sent to an input field to see how the site reacts | `app/core/payload_manager.py` |
| Canary | A harmless marker string used to see whether text is reflected unchanged | `_XSS_PROBE_PAYLOADS` |
| Baseline | A clean copy of the page used for comparison before sending payloads | `_baseline_for`, `_measure_baseline` |
| Injection point | An input location such as a URL parameter or form field | `find_injection_points()`, `injection_points` result key |
| Field ID | A label such as `F001` (found) or `M002` (manual) used to select a field | `app/scanner/crawler.py`, `app.js` |
| Finding | A structured note about a possible security issue | `Finding` dataclass |
| Severity | How serious a finding looks: Critical, High, Medium, Low, Informational | `findings.py` |
| Confidence | How sure the automated check is | `Finding.confidence`, `score_confidence()` |
| Needs Verification | Label meaning a human must confirm the issue | `Finding.status` default |
| False positive | A warning that turns out not to be a real problem | [false_positive_handling.md](../06_SCANNER_DOCUMENTATION/false_positive_handling.md) |
| XSS | Cross-Site Scripting: a site reflects input so it can run as script in a browser | `script_injection.py` |
| SQLi | SQL Injection: input changes a database query in an unintended way | `sql_injection.py` |
| SSRF | Server-Side Request Forgery: a server can be tricked into fetching an internal address | `ssrf_indicators.py` |
| CSP | Content Security Policy: a header that limits what scripts may run | `headers.py` |
| HSTS | HTTP Strict Transport Security: a header requiring HTTPS | `headers.py` |
| SameSite | A cookie rule controlling when a cookie is sent | `cookies.py` |
| TLS | The encryption used by HTTPS | `tls_checks.py` |
| Redirect | A reply telling the browser to go to another address | Not followed; reported as unassessed |
| Crawler | A tool that reads a page and lists its fields | `crawler.py` |
| Playwright | A library that drives a real browser without showing a window | `crawler.py` |
| Database | A structured store that survives restarts | `data/vulnsight.db` |
| Ephemeral | Temporary; kept only while the server process runs | `_EPHEMERAL_SCANS` |
| Cache | A temporary shortcut store to avoid repeated work | payload manager `_signature()` |
| JSON | A text format used to exchange data between browser and backend | All `/api/` calls |
| Jinja2 | A template engine that fills placeholders with data to make HTML | `report.html`, `index.html` |
| Uvicorn | The program that runs the FastAPI app | `start.sh` |
| Scope | The set of hosts a scan is allowed to touch | `permitted_scope`, `_enforce_scope()` |
| Local lab mode | Explicit opt-in that permits loopback test targets | `local_lab` flag |
| Cooperative stop | A flag checked between actions, not a hard cancel | `scan_control.py` |
| Batch | A small group of payloads (5 for XSS) | `XSS_BATCH_SIZE` |
| Time budget | A deadline that causes slow stages to be skipped | `scan_deadline` in `engine.py` |
| Cache busting | Changing `?v=24` so browsers reload changed files | `index.html` asset links |

Unfamiliar term not listed? Search the source with `grep -R "term" app/` and update this page if you add one.
