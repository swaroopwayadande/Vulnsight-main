# Error Codes and Handling

## Beginner explanation

When something goes wrong, the API sends a number and a short message. The dashboard reads that message and shows it as a notice. This page lists every number VulnSight produces and what it means.

## Technical explanation

### Status codes in source

| Code | Meaning | Where it is raised |
|---|---|---|
| `200` | Success | all successful handlers |
| `400` | Authorization not confirmed | `create_scan`, `crawl_target`, `run_sqli_probe`, `run_xss_probe` |
| `404` | Scan not found | `scan_details`, `report_json`, `report_html`, both probe handlers |
| `422` | Pydantic validation error | automatic, before handlers |
| `422` | Target error | `create_scan` / `crawl_target` catching `TargetError` |
| `422` | No field selected / no recorded URL | probe handlers |
| `422` | Scope violation | `_enforce_scope()` |
| `422` | Could not create HTTP client | probe handlers when `SafeClient(...)` raises |
| `500` | Probe failed / crawl failed | handlers catching unexpected `Exception` |
| `503` | Playwright unavailable | `crawl_target` catching `PlaywrightUnavailable` |

FastAPI serializes `HTTPException(status_code, detail)` as `{"detail": "..."}`. Pydantic validation errors use FastAPI's standard 422 structure with an array of error objects.

### Exact authorization messages

- Scan: `Confirm that you own or are authorized to assess this target.`
- Crawl: `Confirm authorization before crawling a target.`
- SQLi probe: `Confirm authorization before running targeted probes.`
- XSS probe: `Confirm authorization before running targeted XSS probes.`

### Target error messages (from `app/scanner/target_validation.py`)

- `Enter a valid HTTP or HTTPS URL (maximum 2048 characters).`
- `The URL contains an invalid host or port.`
- `Only complete HTTP or HTTPS URLs are accepted.`
- `Credentials embedded in URLs are not allowed.`
- `Localhost requires explicit local-lab mode.`
- `The target resolves to a non-public address and is blocked by default.`
- `The hostname could not be resolved safely.`
- `The hostname returned no usable addresses.`

### Scope violation message pattern

`Scope violation: field '<field_id>' targets '<host>' which is outside the authorized scope '<permitted_hostname>'.`

The handler also logs a warning with field ID, parameter, location, expected host, and actual host.

### Non-fatal errors

- Engine-level problems (5xx response, transport exception, browser crawl failure) are appended to `result["errors"]`; the scan still returns 200.
- Time-based probe failure returns a row with `status="error"` and `detail="Time-based probe failed: ..."`; the SQLi probe response is still 200.
- SSRF probe transport exceptions increment the probe count but are otherwise silent.

### Browser handling

`app.js` parses JSON first, then checks `res.ok`. `formatApiError(data.detail)` renders the message into `#status`; for failed scans, an error notice is also prepended into `#result`. The 10-second fallback is not itself an error response — it is a neutral warning that results will appear when ready.

### Debugging tips

- `422` with a long JSON array means the request body did not match the Pydantic model; check field names and types.
- `422` with a single `detail` string means the handler rejected the target or selection.
- `503` means install Playwright and Chromium; passive scanning still works without it.
- `500` includes the exception type and message; check server logs for the full traceback.

See [troubleshooting.md](../09_INSTALLATION_AND_USAGE/troubleshooting.md).
