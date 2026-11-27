# Frontend to Backend Communication

## Beginner explanation

The browser and the backend talk by sending small text messages called JSON over HTTP. The browser uses a built-in function named `fetch()`. Each button maps to one specific message and one expected reply.

## Technical explanation

### All `fetch()` call sites in `app/static/app.js`

| # | Location | Method + URL | Purpose |
|---|---|---|---|
| 1 | `app.js:122` | `POST /api/scans/stop` | Set cooperative stop flag |
| 2 | `app.js:255` | `GET /api/payloads` | Load payload statistics and categories |
| 3 | `app.js:274` | `POST /api/payloads/reload` | Force reread of payload files |
| 4 | `app.js:358-363` | `POST /api/scans` | Start assessment |
| 5 | `app.js:918-931` | `POST /api/scans/{scan_id}/sqli-probe` | Targeted SQLi probing |
| 6 | `app.js:1388-1399` | `POST /api/scans/{scan_id}/xss-probe` | Targeted XSS probing |
| 7 | `app.js:1533` | `GET /api/scans` | Refresh history list |
| 8 | `app.js:1560` | `GET /api/scans/{scan_id}` | Open a stored/ephemeral assessment |
| 9 | `app.js:1588` | `DELETE /api/scans` | Clear stored history |
| 10 | `app.js:1641-1650` | `POST /api/crawl` | Field discovery |

Direct link navigations (not `fetch()`): `/api/scans/{scan_id}/report.json`, `/api/scans/{scan_id}/report.html`, `/static/sqli-cheatsheet.html`, `/static/xss-cheatsheet.html`.

### Scan request body

```json
{
  "url": "http://127.0.0.1:8080/?id=1&search=foo",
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

`path_checks` and `deep_checks` both come from `#deep-checks`, which is disabled in the shipped UI, so both are always false from the browser.

### SQLi probe body

```json
{
  "authorized": true,
  "selected_field_ids": ["F001", "M002"],
  "selected_params": ["custom_field"],
  "manual_fields": [{"field_id": "M002", "name": "q", "route": "/search",
                     "method": "POST", "action": "", "input_type": "text"}],
  "manual_values": {},
  "local_lab": true,
  "time_based": false,
  "categories": ["error_based"]
}
```

### XSS probe body

Same shape without `time_based`; `categories` uses XSS categories such as `reflected_xss`. The shipped XSS panel always sends `manual_values: {}` even though the backend model accepts them.

### Crawl body

```json
{"url": "...", "authorized": true, "local_lab": false, "timeout_ms": 15000}
```

### Response handling rules

- `res.json()` is parsed before `res.ok` is checked.
- Non-OK responses pass `data.detail` through `formatApiError()` into `#status` and, for scans, into an error notice in `#result`.
- `resultGeneration` guards prevents stale scans or history clicks from overwriting newer results.
- `scanInFlight` prevents overlapping scans.
- The `AbortController` created for the scan request is never used; the 10-second timer does not cancel it.

```mermaid
sequenceDiagram
    participant JS as app.js
    participant API as FastAPI
    JS->>API: POST /api/scans (JSON)
    Note over JS: at 10s open fallback shell<br/>without aborting fetch
    API-->>JS: 200 + result JSON
    JS->>JS: renderResult if generation current
    JS->>API: GET /api/payloads
    API-->>JS: statistics + categories
```

See [api_request_lifecycle.md](api_request_lifecycle.md) for what the server does with each message.
