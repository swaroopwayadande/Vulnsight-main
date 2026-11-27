# User Manual

## Beginner explanation

This is the "how do I actually use it?" page. Fill the form, be patient for up to about ten seconds, read the dashboard, optionally probe fields, then open the report. Scan only websites you own or have written permission to test.

## Technical explanation

### Step 1 — The form

`GET /` renders `app/templates/index.html` with these key controls:

| Control | What to do |
|---|---|
| Target URL | Enter a complete `http://` or `https://` address (1–2048 characters) |
| I am authorized | Tick it; the API rejects scans without it |
| Local lab mode | Tick only for loopback practice targets |
| Use browser discovery | Optional; needs Playwright Chromium |
| Store this assessment | Optional; off by default, results otherwise live only in server memory |
| Deep checks / Active SQLi | Disabled checkboxes in the shipped UI; heavy options are intentionally not exposed |

The form preview shows the parsed host and scheme as you type.

### Step 2 — Optional field discovery

Press **Discover Fields** to call `POST /api/crawl`. A table appears with field IDs (`F001`...), sources (URL parameter / form input / orphan / contenteditable), input types, methods, locations, hidden flags, default values, and risk. Buttons let you copy a field ID into the SQLi or XSS panel. **Run assessment with these fields** starts a new scan with browser mode enabled; it does not inject the fields into the current dashboard.

### Step 3 — Run the assessment

Press **Run Assessment**. The UI disables the button, shows staged progress and a running notice, and displays the Stop button. If no response arrives by 10 seconds, `showDashboardFallback()` opens a warning shell saying results will appear when ready. The request is **not** cancelled. When the JSON arrives, `renderResult()` replaces the shell.

### Step 4 — Read the dashboard

- **Severity cards** — counts for Critical/High/Medium/Low/Informational.
- **Filter tabs** — click a category to focus the findings list.
- **Finding cards** — title, rationale, evidence, impact, remediation, confidence, limitations, and *Needs Verification* status.
- **Notices** — warnings from `result.errors`, such as an unfollowed redirect or a skipped check.
- **TLS strip** — only meaningful for HTTPS targets.
- **Download links** — JSON report, HTML report, SQLi cheat sheet, XSS cheat sheet.
- **Payload usage strip** — how many payloads were actually sent per vulnerability type.
- **SQL injection points panel** and **XSS-capable fields panel** — selectable fields with Select All / Clear and manual add.

### Step 5 — Probe fields

1. Tick one or more fields in a panel, or add a manual field with an `M###` ID, name, route/method/action, and input type.
2. Choose SQLi or XSS mode, optionally pick payload categories in the sidebar, and for SQLi optionally enable time-based probing.
3. Press the probe button and accept the one-time confirmation.
4. Per-payload tables appear, grouped by field. Rows show status, payload, request, response snippet, and any finding.
5. For XSS, the first 5 canary payloads are always recorded and shown with a **Batch** number. If none reflects, up to two more batches run (15 payloads total).

### Step 6 — Reports and history

Open the HTML report for a printable view with evidence tables, or download JSON for machine use. The sidebar shows stored history; click a row to reopen a saved result. **Clear history** asks you to type `CLEAR` and calls `DELETE /api/scans`, which removes stored rows only.

### Step 7 — Stop

The Stop button calls `POST /api/scans/stop`. It asks active probe loops to stop sending further payloads. It does not abort the browser request or cancel a request already on the wire.

### What the results mean

A finding is a lead, not proof. `*Needs Verification*` means a person should reproduce and judge it in context. `no-change`, `encoded`, `not-selected`, and `skipped` rows are honest non-results and are expected.

### Local practice recipe

```bash
python local_test_server.py 8080
```

Then enter `http://127.0.0.1:8080/?id=1&search=foo&redirect=/home`, tick **Local lab mode** and **I am authorized**, and run. Leave storage off unless you want to keep the result. See [safe_scanning_practices.md](../10_SECURITY_AND_LIMITATIONS/safe_scanning_practices.md).
