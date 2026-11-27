# Technical Summary

## Beginner explanation

VulnSight is a small local web app: a browser form talks to a Python API, the API calls a scanner, and the scanner writes findings into a dashboard and report. Results are temporary unless you explicitly choose to store them.

## Technical explanation

### One-page specification

| Aspect | Value |
|---|---|
| Version | `0.1.0` (`app/main.py`, `app/scanner/engine.py`) |
| App object | `app = FastAPI(...)` at `app/main.py:173` |
| Entrypoint | `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000` (`start.sh`) |
| Custom routes | 14 (plus `/docs`, `/redoc`, `/openapi.json`) |
| Request validation | Pydantic v2 models in `app/main.py:183-306` |
| Orchestration | `app/scanner/engine.py::run_scan` (L40-286) |
| Time budget | 8 s gate (`scan_deadline`) |
| HTTP transport | `SafeClient`: 5 s timeout, 64 KiB cap, pinned address, TLS verify, no redirects |
| Passive checks | headers, cookies, SQL error text, script sinks, TLS, SSRF indicators, robots/sitemap |
| Active probes | `probe_injection_points`, `probe_time_based`, `probe_xss_points` |
| Payload caps | SQLi 5 per run; XSS 5 × 3 batches (15 max) |
| Default storage | `_EPHEMERAL_SCANS`, 25-entry process-local dict |
| Opt-in storage | SQLite `data/vulnsight.db`, table `scans` (4 columns) |
| Frontend | plain `index.html` + `app.js` + `style.css`, assets at `?v=24` |
| Reporting | `report.html` (Jinja) and `report.json` (attachment) |
| Tests | 133 collected in 10 files; last full run 133 passed |
| Config files | `requirements.txt`, `requirements-dev.txt`, `pyproject.toml`, `.gitignore`, `start.sh` |
| Absent | Docker, CI, auth, CORS, queue, worker, `.env`, lock file, build pipeline |

### Data model

```mermaid
erDiagram
    SCANS {
        VARCHAR scan_id PK
        VARCHAR timestamp_utc
        VARCHAR hostname
        TEXT result_json
    }
```

### Key result keys

`scan_id`, `timestamp_utc`, `target`, `scanned_url`, `hostname`, `permitted_scope`, `tool_version`, `checks_performed`, `checks_skipped`, `summary`, `findings`, `injection_points`, `api_hints`, `browser_crawl`, `sqli_probe_results`, `errors`, `tls`, `disclaimer`, plus API-added `payloads_used`, `payload_usage`, `vulnerabilities`.

### Safety summary

Authorization checkbox gate, public-target validation with local-lab opt-in, address pinning, no redirect following, bounded size/time/requests, canary payloads, no destructive SQL, `Needs Verification` findings.

### Source-of-truth rule

This folder documents the current source tree. Older `README.md`, `reports/*.md`, and `VulnSight_AI_Development_Prompt.md` reflect an earlier stage and are not authoritative when they conflict.

See [interview_preparation.md](interview_preparation.md) and [project_faq.md](project_faq.md).
