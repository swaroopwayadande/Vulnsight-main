# Frontend Architecture

## Beginner explanation

The frontend is the part you actually see and click. It is a single web page. When you press a button, a small JavaScript program collects what you typed, sends it to the backend, waits for the answer, and then draws a dashboard with the results. There is no separate frontend application to install.

## Technical explanation

### Files

| File | Role |
|---|---|
| `app/templates/index.html` | Page skeleton, form controls, payload panel, history list, empty dashboard, result container `#result` |
| `app/static/app.js` | All behavior: validation, `fetch()` calls, rendering, notices, field selectors, probe controls |
| `app/static/style.css` | Colors, layout, badges, tables, notices, responsive breakpoints |
| `app/static/sqli-cheatsheet.html` | Reference material (includes destructive *examples* that are not used as scan payloads) |
| `app/static/xss-cheatsheet.html` | Reference material describing canary-based XSS checks |

Assets are loaded as `/static/style.css?v=24` and `/static/app.js?v=24` (`index.html:9,176`). The `?v=24` string is a cache-busting version, not a build artifact.

### Page regions and key IDs

- Form: `#scan-form`, `#url`, `#authorized`, `#local-lab`, `#deep-checks` (disabled), `#active-sqli` (disabled), `#use-browser`, `#store-scan`, `#submit`, `#crawl-btn`, `#stop-btn`.
- Progress: `#scan-progress`, `#progress-bar`, `#progress-label`.
- Discovery: `#crawl-result-panel`, `#crawl-result-body`, `#crawl-to-scan-btn`.
- Payload library: `#payload-panel`, `#payload-stats`, `#sqli-category-list`, `#xss-category-list`, `#payload-reload`.
- History: `#history-panel`, `#history`, `#clear-history`.
- Results: `#result`, plus generated panels for findings, injection points (`#inj-selector-panel`), XSS (`#xss-selector-panel`), downloads, and payload tables.

No `<canvas>`, modal, or `<dialog>` element exists. "Canvas" in older notes is not an implemented UI feature.

### State held in JavaScript

| Variable | Purpose |
|---|---|
| `scanInFlight` | Prevents starting a second scan while one is running |
| `resultGeneration` | Incremented per scan; stale responses are ignored |
| `responseReceived` | Suppresses the 10-second fallback once headers arrive |
| `lastAttemptedUrl` | Remembers the last submitted URL |
| `progressTimer` | Interval for synthetic progress stages |
| `_manualFieldRegistry`, `_manualFieldCounter` | Manually added fields with `M###` IDs |
| `_payloadViewSeq` | Unique IDs for expandable payload tables |

On page load, `app.js:1602-1607` clears `deep-checks`, `active-sqli`, `local-lab`, `store-scan`, and `use-browser` to defeat browser form restoration. `authorized` is intentionally not cleared.

### Rendering pipeline

```mermaid
flowchart LR
    R["fetch response JSON"] --> G{"resultGeneration<br/>still current?"}
    G -->|no| DROP["ignore stale response"]
    G -->|yes| RR["renderResult(data)"]
    RR --> BH["buildResultHTML: TLS strip,<br/>severity cards, findings, errors"]
    BH --> IP["buildInjectionPointsPanel"]
    BH --> XP["buildXssPanel"]
    IP --> AL["attachInjectionPanelListeners"]
    XP --> XL["attachXssPanelListeners"]
    AL --> PW["buildPerPayloadResults for SQLi"]
    XL --> PX["buildPerPayloadResults for XSS<br/>(isXss=true)"]
```

`renderResult()` unhides `#result`, replaces its HTML, resets the "confirmed once" flags, attaches filter-tab and copy handlers, and prepends warning notices when `data.errors` is present.

### The 10-second dashboard rule

`SCAN_UI_TIMEOUT_MS = 10000`. If no response has arrived by then, `showDashboardFallback()` writes a warning notice into `#result` saying the dashboard is open and results will appear when ready. It deliberately does **not** abort the `fetch`, call `/api/scans/stop`, re-enable the submit button, or stop progress. A later successful response replaces the shell; an error response replaces it with an error notice.

### Safety of rendering

`esc()` escapes `&`, `<`, `>`, and `"`. Findings are rendered with `fieldHTML()` and `<details>` blocks. Jinja autoescaping is used on the server for `index.html` history items and `report.html`. Note that `esc()` does not escape single quotes, which matters only inside single-quoted HTML attributes; generated markup uses double quotes.

### Known UI caveats (source-verified)

- Text says assessments "stay in this browser session" but results are actually kept in the **server process** `_EPHEMERAL_SCANS`.
- Text says "Read-only checks" while dashboard probes do send payloads after user confirmation.
- Manual SQLi rows have 7 cells but the automatic table header has 8 columns.
- XSS probe requests always send `manual_values: {}` even though the backend model supports them.
- Dead patch scaffolding exists at `app.js:1953-1975` but overrides nothing.

See [frontend_architecture.md](../02_SYSTEM_ARCHITECTURE/frontend_architecture.md) diagrams in [architecture_diagrams.md](architecture_diagrams.md) and the full interaction list in [user_workflow.md](../05_APPLICATION_WORKFLOW/user_workflow.md).
