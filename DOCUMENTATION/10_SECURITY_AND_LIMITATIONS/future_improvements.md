# Future Improvements

## Beginner explanation

These are ideas for later, not features that exist today. Each one starts from a gap that can be verified in the current source.

## Technical explanation

### Candidate improvements

| Idea | Current gap | Where to change | Complexity |
|---|---|---|---|
| Replace the 10-second shell with a real background task | Scan runs synchronously in the request (`create_scan`); UI fallback is cosmetic | `app/main.py`, `app/static/app.js` | High |
| Make stop cancel in-flight work | `scan_control` is a cooperative flag only | `app/core/scan_control.py`, probe loops | Medium |
| Add authentication before exposing beyond loopback | No auth/session code | `app/main.py`, templates | Medium |
| Make the 8-second budget a hard deadline | `out_of_time()` gates stages but does not abort started requests | `app/scanner/engine.py` | Medium |
| Track HTTP requests with a live counter | `MAX_HTTP_REQUESTS` is a design constant | `app/scanner/http_client.py`, `engine.py` | Low |
| Fix UI/copy inconsistencies | "browser session" vs server cache; "read-only" vs probes; 7 vs 8 column table; XSS manual values ignored | `app/static/app.js`, `app/templates/index.html` | Low |
| Remove dead code | `validate_redirect`, `_CONFIDENCE_ORDER`, dead patch scaffolding, `active_sqli` no-op branch | scanner modules, `app.js` | Low |
| Add strict CSP and CSRF defense if deployed | No CSP headers or CSRF tokens served by the app | `app/main.py`, templates | Medium |
| Improve XSS context proof | Canary reflection does not execute; encoded helper branch unreachable | `app/core/response_analyzer.py`, `script_injection.py` | High |
| Add POST support to time-based probing | POST points skipped | `app/scanner/sql_injection.py` | Medium |
| Add retention/cleanup policy for SQLite | No automatic retention | `app/database.py`, maybe an API endpoint | Low |
| Add coverage for ephemeral cache clearing | `DELETE /api/scans` only clears DB | `app/main.py`, `tests/test_api.py` | Low |
| Add a real consolidated report if requested | Only HTML/JSON report exists today | new template + route | Medium |
| Pin exact dependency versions | Only ranges declared | `requirements*.txt`, lock file | Low |

### Suggested order

1. Low-risk correctness fixes (copy text, table columns, dead code, ephemeral clear behavior, live request counter).
2. Tests for each fixed behavior; keep the suite network-free.
3. UI/API consistency (XSS manual values, asset version bumps).
4. Larger changes (real async tasks, hard deadlines, authentication) only with a clear deployment requirement.

### Guiding principle

The current design favors safety and speed over completeness. Any improvement should preserve: authorized-only intent, no destructive payloads, public-target blocking by default, bounded requests, and `Needs Verification` findings.

### Documentation rule

If an improvement is implemented, update the matching file in this folder in the same change: architecture, API, scanner, data, security, and interview docs as relevant. Do not leave stale claims behind.

See [known_limitations.md](known_limitations.md) for the verified baseline.
