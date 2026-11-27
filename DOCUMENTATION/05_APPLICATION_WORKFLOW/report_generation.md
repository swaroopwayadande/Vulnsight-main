# Report Generation

## Beginner explanation

VulnSight produces two kinds of report: a machine-readable JSON file and a human-readable HTML page. Both come from the same stored result, so they always agree.

## Technical explanation

### Routes

| Route | Function | Output |
|---|---|---|
| `GET /api/scans/{scan_id}/report.json` | `report_json` (`app/main.py:892`) | JSON attachment `vulnsight-{scan_id}.json` |
| `GET /api/scans/{scan_id}/report.html` | `report_html` (`app/main.py:902`) | Jinja-rendered HTML page |

Both call `_load_result(scan_id)`, return 404 when missing, and enrich via `_with_payload_context(result)` before responding.

### Enrichment before rendering

`_with_payload_context()`:

1. Counts sent SQLi/XSS payloads from stored result rows.
2. Reads `payload_usage`, reconciles the per-scan `used` numbers with the recomputed counts using `max(...)`.
3. Adds default `payload_usage` and `vulnerabilities` keys if absent.
4. Overwrites `payloads_used` with the recomputed total.

### HTML report sections (`app/templates/report.html`)

- Header with scan ID, target, timestamp, tool version.
- Severity summary.
- Payload usage and detected vulnerabilities.
- Checks performed / checks skipped / TLS connection.
- Findings list with rationale, evidence, impact, remediation, confidence, limitations, verification status.
- Conditional: SQL Injection manual testing points.
- Conditional: Active SQL Injection Probe Results (error and time-based tables).
- Conditional: Active XSS Probe Results with a **Batch** column, payload tried, detail, and request summary. The explanatory text says the first 5 payloads are always tried and recorded, with up to 3 batches.
- Errors and incomplete checks.
- Closing disclaimer.

Jinja2 autoescaping is used, and `tests/test_reports.py` verifies that untrusted content is escaped and that evidence comparison/verification fields are displayed.

### Dashboard vs report

The dashboard (`renderResult()` in `app.js`) is generated client-side from the same JSON. The HTML report is generated server-side from the stored result. There is no "canvas report" or "consolidated report" endpoint in the audited source; do not claim one.

### Example report excerpt (XSS table header, verbatim structure)

```html
<thead><tr><th>Batch</th><th>Result</th><th>Method</th><th>Parameter</th>
<th>Payload tried</th><th>Detail</th><th>Request</th></tr></thead>
```

### Offline use

The HTML report is self-contained apart from its inline/static styling; it can be saved and opened later. The JSON report can be fed into other tooling. Neither requires the VulnSight server once downloaded.

See [request_response_examples.md](../07_API_DOCUMENTATION/request_response_examples.md) for sample JSON.
