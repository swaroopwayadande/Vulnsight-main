# Result Processing

## Beginner explanation

Once the scanner has observations, they must be turned into a consistent shape: the same fields for every finding, counts by severity, and extra numbers showing how many test strings were really sent. This page explains that cleanup step.

## Technical explanation

### Finding normalization

`Finding` (`app/scanner/findings.py`) guarantees every finding has:

- Identity: `id`, `title`, `category`, `severity`.
- Explanation: `rationale`, `evidence`, `impact`, `remediation`.
- Trust: `confidence`, `limitations`, `status="Needs Verification"`.
- Probe context: `vulnerability`, `parameter`, `method`, `url`, `payload`, baseline/test status, length, time, `technique`, `manual_verification`.

`severity_summary()` counts the five allowed severities. `app/main.py` also has `_severity_summary()` and `_vulnerability_summary()` (SQL vs XSS by substring in the finding ID) for API-level recounts.

### Probe result merge

`_finalise_probe()` in `app/main.py:101-149`:

1. Records payload usage and fetches current usage.
2. Builds a vulnerability summary from findings inside the incoming rows.
3. Loads the existing result via `_load_result()`.
4. Dedupes rows by `_result_identity = (point.field_id, payload, status)`.
5. Dedupes findings by `_finding_identity = (id, url, parameter, payload)`.
6. Recomputes `summary` and `vulnerabilities`.
7. Writes back with `save_scan()` only if the scan already exists in the DB; otherwise `_cache_ephemeral()`.

```mermaid
flowchart LR
    P["Probe rows"] --> D["dedupe by field+payload+status"]
    F["Probe findings"] --> DF["dedupe by id+url+parameter+payload"]
    D --> M["merge into stored result"]
    DF --> M
    M --> S["recompute summary + vulnerabilities"]
    S --> W{"already in DB?"}
    W -->|yes| DB["save_scan"]
    W -->|no| EP["_cache_ephemeral"]
```

### Payload accounting

`count_sent_payloads()` counts rows with a non-empty `payload` whose status is not `skipped` or `not-selected`. `record_payload_usage()` updates session and per-scan counters; `replace_scan=True` resets the scan bucket before setting it. `_with_payload_context()` recomputes `payloads_used` from the stored `sqli_probe_results` and `xss_probe_results` and reconciles usage with `max(...)`.

### Display processing in the browser

- `renderResult()` prepends warning notices for `data.errors`.
- `buildResultHTML()` renders TLS strip, severity cards, findings, download links, usage strip, selector panels, and disclaimer.
- `buildPerPayloadResults()` groups rows by `point.field_id`, auto-expanding groups containing triggered/reflected/suspicious/requires-verification rows.
- `updateUsageDisplay()` refreshes usage pills after a probe.
- `esc()` escapes `&`, `<`, `>`, and `"` in user-influenced strings.

### Data that is deliberately not shown

Cookie values are redacted by `check_cookies()`. Query strings are removed from `scanned_url` in the engine. TLS subject/certificate details are shown, but no private key material exists anywhere.

See [data_flow.md](../08_DATABASE_AND_DATA/data_flow.md) for the storage side of this pipeline.
