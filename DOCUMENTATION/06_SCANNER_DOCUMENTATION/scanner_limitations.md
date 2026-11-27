# Scanner Limitations

## Beginner explanation

VulnSight is a first-pass assistant, not a complete security audit. It looks at one page unless you explicitly ask for more, sends only a few safe strings, and never executes payloads in a browser. Anything it says should be confirmed by a person.

## Technical explanation

### Scope and coverage limits

- One main GET per quick scan; no link following; redirects reported but not assessed.
- `robots.txt` / `sitemap.xml` and SSRF checks are opt-in via `deep_checks`.
- Browser crawling is optional and capped at 5 seconds; static parsing misses JavaScript-generated fields.
- Form discovery covers the fetched page only.
- Time-based SQLi is GET-only; POST points get `status="skipped"`.
- No authentication/session handling; logged-in areas are out of scope unless reachable by the exact URL supplied.

### Detection limits

- Passive SQL/XSS checks are pattern-based and inspect at most 64 KiB of body.
- XSS reflection does not prove execution; `executable_context` is a heuristic.
- `analyze_xss_response()` has a static unreachable "encoded helper" branch (`_reflected_unescaped` returns early), so encoded-only cases rely on hard-coded prefix strings.
- No second-order/stored XSS verification.
- No blind SQLi, out-of-band SQLi, or DNS-based detection.
- No SSRF blind techniques; only 2 metadata probes are attempted.
- TLS check returns a dict, not a finding; no cipher/protocol grading.
- `validate_redirect()` exists but is unused; safety comes from never following redirects.

### Performance and architecture limits

- `scan_deadline` (8 s) gates stages but does not abort a started request or Playwright navigation.
- `MAX_HTTP_REQUESTS = 5` is a design constant, not a live counter; probe endpoints issue additional requests.
- No queue or worker; a long probe still occupies its HTTP request.
- `_EPHEMERAL_SCANS` holds at most 25 results and is process-local; `DELETE /api/scans` does not clear it.
- `list_scans()` sorts ISO timestamp strings lexicographically, assuming consistent format.
- `_body_text()` uses `errors="replace"`; invalid UTF-8 bytes are silently replaced.

### Safety limits

- No destructive payloads, no executable scripts, no file writes from payloads.
- No credentials embedded in URLs; private addresses blocked unless `local_lab=True`.
- Certificate verification enabled; connection pinned to first validated address.
- Reports may still contain sensitive data echoed by the target; handle them carefully.

### Source-level observations that may change later

- `app/extensions/` contains stale `.pyc` files for extended modes (CLI, login brute force, payload chain, sqlmap) with no `.py` sources and no imports. These are **not** features.
- No consolidated/canvas report feature exists in the audited tree.
- README and older reports contain stale feature and test-count claims; this documentation follows the source.

### Unverified

Runtime wall-clock accuracy of the 8-second budget, Chromium availability, real target responses, and payload effectiveness against any specific application cannot be established from source alone.

See [future_improvements.md](../10_SECURITY_AND_LIMITATIONS/future_improvements.md) for possible next steps.
