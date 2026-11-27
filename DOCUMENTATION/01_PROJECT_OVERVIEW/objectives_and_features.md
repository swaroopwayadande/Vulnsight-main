# Objectives and Features

## Beginner explanation

The project has a small, clear goal: give an authorized person a fast first look at a website, show them which input fields might be interesting, let them run a few safe probes, and produce a report. It is not a full penetration-testing framework.

## Technical explanation

### Implemented objectives

| Objective | Implementation |
|---|---|
| Authorized use only | Checkbox `#authorized`; API returns 400 when false (`app/main.py:378-381`, probe routes likewise) |
| Public targets by default | `validate_target()` blocks non-global IPs; `local_lab=True` permits loopback but still blocks RFC1918 |
| Safe, bounded requests | `SafeClient` 5 s timeout, 64 KiB response cap, pinned address, no redirects |
| Quick first assessment | `deep_checks=False`, `path_checks=False`; 8 s engine budget; skip strings |
| Dashboard within 10 s | UI fallback shell at `SCAN_UI_TIMEOUT_MS`; no abort |
| No storage by default | `store=False`; `_EPHEMERAL_SCANS` with 25-entry limit |
| Field discovery | Playwright crawler or static `find_injection_points`; `POST /api/crawl` |
| Interactive probing | Selector panels with `F###` / `M###` IDs, select-all, manual add, per-payload results |
| Batched XSS | 5 payloads per batch, max 3 batches, report includes Batch column |
| Readable findings | `Finding` dataclass with evidence tables and severity badges |
| Payload library | `app/core/payload_manager.py` reads `payload/`, `payods/`, `PayloadsAllTheThings/`, hot reload via `/api/payloads/reload` |
| Cooperative stop | `POST /api/scans/stop` sets a flag read between probe sends |

### Feature matrix

| Feature | Default UI | API supported | Verified by tests |
|---|---|---|---|
| Passive header/cookie checks | Yes | Yes | `tests/test_scanner.py` |
| Passive SQL/XSS indicators | Yes | Yes | `tests/test_vuln_checks.py` |
| TLS certificate check | HTTPS only | Yes | `tests/test_scanner.py` |
| SSRF indicators | No (disabled checkbox) | `deep_checks=True` | `tests/test_vuln_checks.py` |
| robots/sitemap | No (disabled checkbox) | `deep_checks=True, path_checks=True` | `tests/test_scanner.py` |
| Browser field discovery | Manual opt-in | `use_browser=True` | `tests/test_payload_manager.py` / crawler tests in audit |
| SQLi error-based probe | Dashboard only | Yes | `tests/test_sqli_probe.py`, `tests/test_payload_usage.py` |
| SQLi time-based probe | Dashboard toggle | `time_based=True` | `tests/test_sqli_probe.py` |
| XSS canary probe | Dashboard only | Yes | `tests/test_payload_usage.py`, `tests/test_payload_api.py` |
| Payload categories | Checkboxes in sidebar | `categories` lists | `tests/test_payload_api.py`, `tests/test_payload_manager.py` |
| Store result | Checkbox, off | `store=True` | `tests/test_api.py` |
| HTML/JSON report | Download links | Routes | `tests/test_reports.py` |
| Stop probing | Stop button | `/api/scans/stop` | `tests/test_payload_api.py` |

### Explicit non-features

- No authentication, user roles, multi-user tenancy, or audit log.
- No scheduling, queue, distributed scanning, or WebSocket updates.
- No automatic exploitation, shell injection, brute-force login, or sqlmap integration in active code (`app/extensions/` contains only stale bytecode and is not imported).
- No Docker/CI deployment files.
- No frontend build pipeline.

See [how_vulnsight_works.md](how_vulnsight_works.md) for the flow.
