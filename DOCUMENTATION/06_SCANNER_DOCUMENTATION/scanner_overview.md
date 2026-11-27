# Scanner Overview

## Beginner explanation

The scanner is the part that examines a website. It works in two modes. In the first mode, called **passive**, it only reads what the website sends back and notes suspicious things, like a missing security header. In the second mode, called **active**, it sends a small number of harmless test strings to input fields you select and compares the replies. Active checks only happen after you choose fields in the dashboard.

## Technical explanation

### Two modes

| Mode | Trigger | Requests sent | Output |
|---|---|---|---|
| Passive | `POST /api/scans` | One main GET plus optional deep/crawl requests | `Finding` objects in `result["findings"]` |
| Active | Probe endpoints after field selection | Baseline + capped payloads | Result rows in `sqli_probe_results` / `xss_probe_results` |

### Safety principles in code

- Authorized confirmation required on every scan/crawl/probe endpoint; otherwise 400.
- Public targets only unless `local_lab=True`; all DNS answers checked, connection pinned to first validated address.
- No redirects followed; reported as unassessed.
- 5 s socket timeout, 64 KiB response cap.
- 8-second engine budget gate (not a hard abort of a started request).
- SQLi: at most 5 payloads per run; XSS: 5 per batch, 3 batches maximum.
- No destructive SQL, no executable JavaScript, no file writes from payloads.
- Findings default to `status="Needs Verification"`.

### Module map

```mermaid
flowchart TD
    E["engine.run_scan"] --> TV["target_validation"]
    E --> HC["http_client.SafeClient"]
    E --> HD["headers"]
    E --> CK["cookies"]
    E --> SI["sql_injection passive"]
    E --> XSS["script_injection passive"]
    E --> SSRF["ssrf_indicators"]
    E --> EP["exposed_paths"]
    E --> TLS["tls_checks"]
    E --> CR["crawler"]
    SQ["sql_injection probes"] --> RA["response_analyzer"]
    XX["script_injection probes"] --> PM["payload_manager"]
    SC["scan_control"] --> SQ
    SC --> XX
```

### What the scanner can and cannot conclude

It can say "this response contains a database error string that was not there before" or "this canary came back unescaped". It cannot prove exploitability, and it does not try to exploit anything. Every finding is a lead for a human to verify.

### What has actually been tested

The repository contains 133 tests using fake HTTP clients and patched sockets. They cover detection patterns, target validation, timeouts, cookie redaction, payload classification and usage, probe batching, report escaping, and API storage policy. No test requires a live target. Runtime behavior against real websites was verified during development in this workspace against a local demo server, but that is not a claim of coverage for all sites.

See [scanner_modules.md](scanner_modules.md) for each module's exact rules.
