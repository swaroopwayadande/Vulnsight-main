# User Workflow

## Beginner explanation

This is what you, as the operator, actually do: enter a URL, confirm permission, optionally discover fields, run the assessment, read the dashboard, choose fields, run probes, and open the report.

## Technical explanation

### 1. Prepare an authorized target

Use a site you own or have written permission to test. For local practice, start `python local_test_server.py 8080` and use `http://127.0.0.1:8080/?id=1&search=foo&redirect=/home`. Tick **Local lab mode** for that URL only.

### 2. Fill the form (`index.html`)

- `#url` — full `http://` or `https://` address.
- `#authorized` — required confirmation.
- `#local-lab` — loopback opt-in.
- `#use-browser` — optional Playwright field discovery.
- `#store-scan` — optional persistence; off by default.
- Deep checks and active SQLi are disabled in the shipped UI.

As you type, `app.js:97-108` previews the hostname and scheme.

### 3. Optional: Discover Fields

Click `#crawl-btn` → `POST /api/crawl` with `timeout_ms: 15000`. The result is a read-only table of fields (`F###`), input types, sources, methods, locations, hidden flags, default values, plus API hints and errors. The `#crawl-to-scan-btn` sets `#use-browser.checked = true` and starts a new assessment; it does not inject fields into the current dashboard.

### 4. Run the assessment

Click `#submit` → `POST /api/scans`. While it runs:

- Submit is disabled, spinner and staged progress are shown.
- A running notice appears; the Stop button is shown.
- If 10 seconds pass with no response, a warning shell opens in `#result` but the request continues.
- When JSON arrives, `renderResult()` replaces the shell.

### 5. Read the dashboard

- Severity cards and category filter tabs.
- Finding cards with rationale, evidence, impact, remediation, confidence, limitations.
- Warning notices for `data.errors`.
- Download links for JSON/HTML reports and both cheat sheets.
- Payload usage strip.
- Two selector panels: SQL injection points and XSS-capable fields.

### 6. Probe selected fields

Tick checkboxes (or use Select All / Clear), optionally add a manual field with `M###` ID, choose SQLi or XSS mode, then click the probe button. A one-time `confirm()` appears per rendered result. Requests are POSTed to `/api/scans/{scan_id}/sqli-probe` or `/xss-probe`. Results appear as expandable per-payload tables. The SQLi panel also has a time-based toggle.

### 7. Open the report

Use the dashboard links to open `GET /api/scans/{scan_id}/report.html` or download `report.json`. Reports include findings, manual testing points, probe tables with Batch column for XSS, payload usage, errors, and TLS information.

### 8. History and cleanup

`GET /` server-renders stored history from `list_scans()`. `app.js` refreshes it with `GET /api/scans`, opens an assessment with `GET /api/scans/{scan_id}`, and clears stored history with `DELETE /api/scans` after the operator types `CLEAR`. Ephemeral scans are not listed in history.

```mermaid
flowchart TD
    A["Enter URL + authorize"] --> B{"Discover fields first?"}
    B -->|yes| C["POST /api/crawl"]
    C --> D["Read-only field table"]
    D --> E["Start scan with browser mode"]
    B -->|no| E
    E --> F["POST /api/scans"]
    F --> G["Dashboard at ~10s if needed"]
    G --> H["Select fields"]
    H --> I["SQLi or XSS probe"]
    I --> J["Per-payload results"]
    J --> K["HTML / JSON report"]
```

See [frontend_to_backend_communication.md](frontend_to_backend_communication.md) for the exact request bodies.
