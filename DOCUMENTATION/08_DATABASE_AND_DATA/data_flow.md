# Data Flow

## Beginner explanation

Data starts as what you type in the form and ends as either a temporary dashboard result or a saved report. This page follows that data through the system.

## Technical explanation

### End-to-end flow

```mermaid
flowchart LR
    FORM["URL + options in index.html"] --> JS["app.js builds JSON"]
    JS --> API["POST /api/scans"]
    API --> ENG["engine.run_scan"]
    ENG --> RES["result dict"]
    RES --> DEC{"store?"}
    DEC -->|yes| DB["data/vulnsight.db row"]
    DEC -->|no| CACHE["_EPHEMERAL_SCANS dict"]
    DB --> LOAD["_load_result"]
    CACHE --> LOAD
    LOAD --> DASH["dashboard via GET /api/scans/{scan_id}"]
    DASH --> SEL["selected field IDs"]
    SEL --> PROBE["probe endpoints"]
    PROBE --> MERGE["_finalise_probe"]
    MERGE --> DB
    MERGE --> CACHE
    DB --> RPT["report.json / report.html"]
    CACHE --> RPT
```

### Transformations

1. **Input normalization.** `validate_target()` strips whitespace, lowercases the scheme and host, drops the fragment, and returns a normalized URL. `engine.run_scan()` also creates an origin-only `target` and a query-free `scanned_url`.
2. **Observation.** Detection modules turn raw headers, cookies, and body text into `Finding` objects with a fixed schema.
3. **Aggregation.** The engine assembles the result dict; `severity_summary()` counts findings.
4. **Enrichment.** The API adds payload counts (`count_sent_payloads`), usage (`get_payload_usage`), and vulnerability counts (`_vulnerability_summary`).
5. **Persistence.** The API writes to one store only, as decided by `store`.
6. **Probe merge.** `_finalise_probe()` dedupes by `_result_identity` and `_finding_identity`, recomputes summary, and writes back to the same store.
7. **Presentation.** `renderResult()` builds the dashboard; `_with_payload_context()` re-enriches data for detail and report endpoints.

### Data that does not flow

- No data is sent to a third-party service. The only external network traffic is to the authorized target and, on page load, the Google Fonts stylesheet referenced by `style.css`.
- No cookies or credentials are collected from the operator's browser.
- No telemetry or analytics calls exist in `app.js`.

### Consistency concerns

- `_load_result()` prefers the DB over the ephemeral cache if the same `scan_id` exists in both. This is unlikely in normal use because IDs are UUIDs.
- `DELETE /api/scans` does not purge the ephemeral cache, so a "cleared" dashboard may still be able to open a recent non-stored scan by ID.
- Reports and detail endpoints recompute usage on read; stored payload counters may differ slightly but `_with_payload_context()` reconciles with `max(...)`.

See [data_lifecycle.md](data_lifecycle.md).
