# False Positive Handling

## Beginner explanation

A false positive is a warning that looks real but is not. VulnSight reduces these by comparing against a clean baseline, using small payload sets, keeping findings at "Needs Verification", and writing down limitations. It does not pretend to be perfect.

## Technical explanation

### Mechanisms that reduce false positives

1. **Baseline comparison.** `find_new_error()` requires a database error pattern in the probe response **and not** in the baseline. `analyze_xss_response()` requires the canary to be present in the test response and absent from the baseline.
2. **Duplicate suppression.** `_finalise_probe()` dedupes result rows by `(field_id, payload, status)` and findings by `(id, url, parameter, payload)`.
3. **Status vocabulary.** Rows can be `no-change`, `encoded`, `not-selected`, `skipped`, or `error`, so a non-trigger is recorded honestly rather than hidden.
4. **Confidence scoring.** Union indicators are Low; boolean anomalies Medium; timing needs a repeatable delay to reach `Confirmed` in `score_confidence()`.
5. **Limitations text.** Every `Finding` includes a limitations field.
6. **Needs Verification status.** Default on all findings.
7. **CSP-aware downgrade.** Inline handlers and script sinks are downgraded when a CSP is present (`check_script_injection`).
8. **Cookie value redaction.** Prevents accidental reporting of secrets as evidence.

### Known false-positive sources

| Situation | Why it can mislead |
|---|---|
| Application deliberately prints SQL errors in a debug page | Passive check reports exposure; it is still a real information exposure, but not proof of injection |
| Third-party JavaScript uses `eval` or `.innerHTML` safely | Passive script sink finding may be benign |
| Page reflects input into a non-executable text node | XSS probe may classify as reflected but context is not executable; `executable_context=False` and confidence drops |
| Timing delay caused by network jitter | `probe_time_based` can mark suspicious at ≥800 ms; only repeatable ≥1800 ms reaches high confidence |
| Metadata-like content on a public path | SSRF metadata check can produce Medium "soft" finding without a regex match |
| robots.txt simply exists | Informational by design, not a vulnerability |
| Header missing because a proxy strips it | Finding is about the observed response, not the origin server's configuration |

### Known false-negative sources

- Only one page is fetched in the quick scan; issues on other pages are missed.
- Deep checks and active probes are opt-in.
- No blind/out-of-band SSRF detection.
- No DOM XSS proof (no browser executes the canary payload).
- POST timing probes are skipped.
- XSS uses at most 15 payloads; payload libraries are much larger.

### Human verification guidance

For each finding, open the reported URL/parameter, reproduce the request, and check whether the behavior is intentional and exploitable in context. Reports contain `manual_verification` text to help with this.

See [scanner_limitations.md](scanner_limitations.md) for the complete boundary.
