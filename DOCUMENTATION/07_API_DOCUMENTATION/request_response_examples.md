# Request and Response Examples

## Beginner explanation

These are real examples of the messages exchanged between the dashboard and the API. Field names and defaults match the source.

## Technical explanation

### Start a scan

Request — `POST /api/scans`:

```json
{
  "url": "http://127.0.0.1:8080/?id=1&search=foo&redirect=/home",
  "authorized": true,
  "local_lab": true,
  "path_checks": false,
  "deep_checks": false,
  "active_sqli": false,
  "use_browser": false,
  "sqli_categories": [],
  "store": false
}
```

Abbreviated successful response — `200`:

```json
{
  "scan_id": "9c1e6c9e-1d2f-4f0a-9b6d-0a4f2c5d3e11",
  "timestamp_utc": "2026-11-27T12:34:56.789012+00:00",
  "target": "http://127.0.0.1:8080/",
  "scanned_url": "http://127.0.0.1:8080/",
  "hostname": "127.0.0.1",
  "permitted_scope": "127.0.0.1",
  "tool_version": "0.1.0",
  "checks_performed": ["target validation", "HTTP security headers", "..."],
  "checks_skipped": [
    "fixed public metadata paths (disabled by operator)",
    "Active SQL injection in the initial assessment (use the dashboard SQLi probe after field discovery)"
  ],
  "summary": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
  "findings": [],
  "injection_points": [],
  "api_hints": [],
  "browser_crawl": false,
  "sqli_probe_results": [],
  "errors": [],
  "tls": {"used": false, "ok": false, "detail": "HTTPS is not in use for the submitted URL."},
  "disclaimer": "...",
  "payloads_used": 0,
  "payload_usage": {"session": {"sqli": {"used": 0, "total": 0}}, "totals": {}},
  "vulnerabilities": {"sqli": 0, "xss": 0}
}
```

The concrete ID, timestamp, counts, and disclaimer text above are illustrative; the key names are source-verified. `scanned_url` keeps the path but drops the query string and fragment.

### Discover fields

Request — `POST /api/crawl`:

```json
{"url": "http://127.0.0.1:8080/", "authorized": true, "local_lab": true, "timeout_ms": 15000}
```

Abbreviated response:

```json
{
  "url": "http://127.0.0.1:8080/",
  "page_title": "VulnSight Local Lab",
  "final_url": "http://127.0.0.1:8080/",
  "field_count": 1,
  "fields": [{
    "field_id": "F001", "source": "URL parameter", "name": "id",
    "element_id": "", "form_id": "", "form_index": 0,
    "input_type": "url-param", "hidden": false, "default_value": "1",
    "required": false, "maxlength": null, "pattern": null,
    "location": "http://127.0.0.1:8080/?id=1&search=foo&redirect=/home",
    "method": "GET", "risk": "High", "note": "..."
  }],
  "api_hints": [],
  "errors": []
}
```

### SQLi probe

Request — `POST /api/scans/{scan_id}/sqli-probe`:

```json
{
  "authorized": true,
  "selected_field_ids": ["F001"],
  "selected_params": [],
  "manual_fields": [],
  "manual_values": {},
  "local_lab": true,
  "time_based": false,
  "categories": ["error_based"]
}
```

Abbreviated response — `200`:

```json
{
  "scan_id": "9c1e6c9e-...",
  "target": "http://127.0.0.1:8080/",
  "probed_field_ids": ["F001"],
  "probed_params": [],
  "results": [{
    "point": {"field_id": "F001", "name": "id", "method": "GET"},
    "payload": "'",
    "status": "no-change",
    "detail": "No new database error signature was observed.",
    "request_summary": "GET http://127.0.0.1:8080/?id=%27",
    "response_status": 200,
    "response_snippet": "...",
    "finding": null
  }],
  "time_based_results": [],
  "payloads_used": 1,
  "payload_usage": {"session": {}, "totals": {}, "scan": {}}
}
```

The exact `detail`, `response_snippet`, and usage numbers depend on the target and are illustrative.

### XSS probe

Request — `POST /api/scans/{scan_id}/xss-probe`:

```json
{
  "authorized": true,
  "selected_field_ids": ["F001"],
  "selected_params": [],
  "manual_fields": [],
  "manual_values": {},
  "local_lab": true,
  "categories": ["reflected_xss"]
}
```

Each result row includes `batch`, `batch_size` (5), and `batch_note` for probed rows; `finding` is either `null` or a serialized `Finding` with `status: "Needs Verification"`.

### Stop probing

`POST /api/scans/stop` (empty body) → `{"ok": true, "stop_requested": true}`.

### Error examples

Unauthorized:

```json
{"detail": "Confirm that you own or are authorized to assess this target."}
```

Missing scan:

```json
{"detail": "Scan not found."}
```

Target outside scope:

```json
{"detail": "The target resolves to a non-public address and is blocked by default."}
```

See [api_endpoints.md](api_endpoints.md) for which status code accompanies each error.
