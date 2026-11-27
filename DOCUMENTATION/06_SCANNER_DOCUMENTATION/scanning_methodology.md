# Scanning Methodology

## Beginner explanation

VulnSight uses a careful method: look first, touch lightly, compare, and report with doubt. It never assumes that a suspicious string proves a vulnerability.

## Technical explanation

### Stage 1 — Validate the target

`validate_target()` and `resolve_addresses()` reject malformed URLs, embedded credentials, private addresses (unless explicitly in local lab mode), and any DNS answer that is not global. `SafeClient` pins the connection to the first validated address to reduce DNS-rebinding risk.

### Stage 2 — Fetch one page

One GET with a 5-second timeout, no redirect following, at most 64 KiB read. HTTP 5xx becomes an error string in the result rather than a finding.

### Stage 3 — Passive observation

Headers, cookies, static page text, and (for HTTPS) the certificate are examined. These checks send no extra requests except optional deep ones. Outputs are `Finding` objects with severity and evidence.

### Stage 4 — Field discovery

Either a static `HTMLParser` pass or an optional Playwright page load lists URL parameters and form fields. Playwright is configured with `timeout_ms=5000` and `wait_until="domcontentloaded"` in the engine, and failures fall back to static parsing.

### Stage 5 — User-directed probing

Only after the user selects fields and confirms. Each probe:

1. Captures a clean baseline response snapshot (status, length, text, time).
2. Sends a small set of safe payloads, one field at a time, keeping sibling values constant (`manual_values`, default values, or `"test"`).
3. Compares each response to the baseline.
4. Creates a result row with request summary, payload, status, detail, response snippet, and optional finding.

### Stage 6 — Confidence and verification

`score_confidence()` precedence: repeatable confirmed timing → `Confirmed`; new DB error or executable XSS reflection → High; boolean/union anomaly → Medium; otherwise Low. Regardless of confidence, `Finding.status` defaults to `"Needs Verification"` and findings carry `limitations` and `manual_verification` text.

### What is deliberately not done

- No payloads during the first GET.
- No destructive SQL keywords.
- No executable script payloads; XSS uses canary markers.
- No following redirects; no crawling of discovered links in the quick scan.
- No authentication bypass attempts or brute force in active code.

### Budget summary

| Limit | Value |
|---|---|
| Engine deadline gate | 8 seconds |
| Initial HTTP request budget | 5 (1 main + 2 SSRF + 2 paths) |
| Socket timeout | 5 seconds |
| Response cap | 65536 bytes |
| Browser crawl timeout | 5000 ms |
| SQLi payloads per probe run | 5 |
| XSS payloads per batch / batches | 5 / 3 |
| Ephemeral results kept | 25 |

### A note on "fast"

The quick assessment is fast because expensive stages are off by default and the UI opens a dashboard shell after 10 seconds. The deadline is checked between stages; a request already in flight is not forcibly cancelled. See [scanner_limitations.md](scanner_limitations.md).
