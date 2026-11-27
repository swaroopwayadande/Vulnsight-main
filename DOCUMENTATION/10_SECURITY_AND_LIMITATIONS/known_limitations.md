# Known Limitations

## Beginner explanation

This is the honest list of what VulnSight cannot do. It is a quick, bounded first-pass tool, not a full penetration test.

## Technical explanation

### Functional limits

- **No authentication/session support.** Logged-in areas are out of scope unless the exact supplied URL is reachable.
- **One page per quick scan.** No link following; redirects are reported but not assessed.
- **Field discovery is optional.** Without Playwright or with `use_browser=False`, only static HTML parsing is used.
- **POST timing probes skipped.** `probe_time_based()` only probes GET points.
- **No blind/OOB detection.** No DNS callbacks, no out-of-band SSRF, no second-order XSS verification.
- **Payload caps.** SQLi uses at most 5 payloads per run; XSS at most 15, despite large payload libraries.
- **TLS check is shallow.** It reports certificate validity and hostname match as a dict; no grade, cipher, or protocol analysis.
- **SSRF budget is 2.** Only two of the six configured metadata paths can be tried per scan.
- **No exploit proof.** XSS reflection is not executed in a browser; SQLi findings need manual verification.

### Architectural limits

- No background worker or queue; scans and probes run inside their HTTP request.
- 8-second deadline is a gate between stages, not a hard abort of a started request or Playwright navigation.
- `MAX_HTTP_REQUESTS = 5` is a design constant for the initial scan, not a live counter; probes send extra requests.
- `_EPHEMERAL_SCANS` is process-local, capped at 25, and not cleared by `DELETE /api/scans`.
- `list_scans()` sorts ISO timestamp text lexicographically; it assumes uniform formatting.
- No user accounts, so results are shared by every caller of the loopback API.

### UI caveats (source-verified)

- Text says assessments "stay in this browser session" but they actually live in the server process cache.
- Text says "Read-only checks" while dashboard probes do send payloads after confirmation.
- Manual SQLi rows have 7 cells but the automatic table header has 8 columns.
- The XSS panel always sends `manual_values: {}` even though the backend accepts manual values.
- Dead patch scaffolding at `app.js:1953-1975` overrides nothing.
- Deep checks and active SQLi checkboxes are disabled; API clients can still request those flags.

### Detection cautions

- `_reflected_unescaped()` contains an unreachable "encoded" sub-branch because it returns early when the token is absent; encoded-only XSS relies on hard-coded prefix strings.
- `ResponseComparison.error_resolved` is effectively always false for an introduced error because `DetectedError.seen_in_baseline` defaults to False and `find_new_error()` only reports new errors.
- `_measure_baseline()` docstring says "median" but the code computes the arithmetic mean of two samples.
- `_CONFIDENCE_ORDER` in `response_analyzer.py` is defined but unused.
- `validate_redirect()` exists but is not called.

### Legacy artifacts

- `app/extensions/` contains 11 `.pyc` files with no `.py` sources and no imports. Strings mention CLI, login brute force, payload chain, and sqlmap, but these are stale bytecode, not features.
- `README.md` and files in `reports/` describe an earlier stage and contain stale test counts and feature claims. This documentation follows source.
- No Docker, CI, Makefile, service unit, consolidated report, or canvas report exists in the audited tree.

### Unverified runtime facts

- Real wall-clock behavior of the 8-second budget under load.
- Whether Chromium is installed and launches in a given sandbox.
- Payload effectiveness against any specific application.
- Contents of the single row observed in `data/vulnsight.db` at audit time.

See [future_improvements.md](future_improvements.md) for possible next steps.
