# How VulnSight Works

## Beginner explanation

Imagine a restaurant. You are the customer, the web page is the menu, the API is the waiter, the scanner is the kitchen, and the database is the storage room. You order by filling in a form. The waiter takes your order to the kitchen, the kitchen checks what it can safely observe about the target, and the waiter brings back a plate of findings. If you want a closer taste test, you pick specific fields and the kitchen sends a few harmless marker strings. At the end you get a printed report.

## Technical explanation

### The short version

1. `index.html` presents a form. `app.js` validates it and POSTs JSON to `/api/scans`.
2. `app/main.py` validates the `ScanRequest`, checks `authorized`, and calls `engine.run_scan()`.
3. `run_scan()` validates the target, fetches it with `SafeClient`, runs passive checks, optionally crawls for fields, and returns a result dict.
4. The API either stores the result (`store=True`) or caches it in `_EPHEMERAL_SCANS`.
5. `renderResult()` draws the dashboard: severity cards, finding cards, error notices, download links, and two field selector panels.
6. Selecting fields and pressing a probe button POSTs to `/api/scans/{scan_id}/sqli-probe` or `/xss-probe`.
7. Probe modules send bounded safe payloads, compare responses to a baseline, and return rows with evidence.
8. `_finalise_probe()` merges rows and findings into the stored or ephemeral result.
9. `report.html` renders everything as a standalone HTML report.

```mermaid
flowchart LR
    A["Form"] --> B["POST /api/scans"]
    B --> C["run_scan: validate, fetch, passive checks"]
    C --> D["Result + fields"]
    D --> E["Dashboard"]
    E --> F["Select fields"]
    F --> G["Probe endpoints"]
    G --> H["Merged results"]
    H --> I["HTML / JSON report"]
```

### What happens during a quick run

- `deep_checks` and `path_checks` are false from the shipped UI, so SSRF and metadata-path checks are recorded as skipped.
- `active_sqli` is also false from the UI; even if an API client sets it true, `run_scan` only appends a skip string and sends no probe payloads.
- The initial scan sends one main GET, plus optional browser page load and optional deep-check requests, bounded by the 8-second budget gate.
- TLS inspection happens only for HTTPS and only if the budget allows.

### What happens during a probe

- SQLi: a clean baseline is captured, then at most 5 resolved payloads are sent per selected field. Trigger conditions are new database error text, union-like output, or boolean response divergence. Time-based probing is a separate toggle with 1.8 s / 0.8 s thresholds.
- XSS: a baseline snapshot is captured, then the first 5 canary payloads are sent and written into the report. If none reflects, the next 5 are tried, then a third batch, with a 15-payload ceiling. A reflected payload upgrades to a finding with context analysis; all findings still say *Needs Verification*.

### Where results live

- Default: `_EPHEMERAL_SCANS`, a server-process dictionary limited to 25 entries and lost on restart.
- Opt-in: SQLite `data/vulnsight.db`, table `scans`, one row per assessment with the full result JSON.
- Both stores are read through `_load_result()`; reports and probes work the same way with either.

See [application_execution_flow.md](../02_SYSTEM_ARCHITECTURE/application_execution_flow.md) for the full ordered sequence.
