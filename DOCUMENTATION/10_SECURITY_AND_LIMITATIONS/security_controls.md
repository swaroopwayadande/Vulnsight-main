# Security Controls

## Beginner explanation

Security controls are the guardrails that keep the scanner from doing too much. VulnSight has guardrails for permission, target choice, request size, redirects, payload count, and reporting honesty.

## Technical explanation

### Control map

```mermaid
flowchart TD
    A["Operator checkbox authorized"] --> B["API 400 if false"]
    C["URL input"] --> D["validate_target: scheme, length, credentials, host, DNS"]
    D --> E["local_lab gate for loopback"]
    E --> F["SafeClient: pin address, 5s timeout, 64KiB cap, TLS verify"]
    F --> G["No redirect following"]
    H["Probe field selection"] --> I["_enforce_scope hostname check"]
    J["Payload resolution"] --> K["5 SQLi / 5x3 XSS cap"]
    L["Findings"] --> M["Needs Verification + limitations"]
```

### 1. Authorization intent

Every scan/crawl/probe handler checks `payload.authorized` and returns HTTP 400 with an explicit message when false. This is an operator confirmation, **not** authentication. See `create_scan` (L377), `crawl_target` (L420), `run_sqli_probe` (L484), `run_xss_probe` (L709).

### 2. Target validation

`validate_target()` rejects:

- empty, >2048 chars, or control characters,
- non-http/https schemes,
- embedded credentials,
- malformed hostnames/ports,
- localhost without `local_lab=True`,
- literal IP addresses that are not global (loopback permitted only with `local_lab`),
- any DNS answer that is not global (or not loopback/global in lab mode).

`resolve_addresses()` checks every `getaddrinfo` record, not just the first. `SafeClient` then pins the connection to `records[0]`.

### 3. Transport safety

- `ssl.create_default_context()` verifies certificates and hostnames.
- `timeout=5` on socket and connection.
- `read(max_bytes + 1)` then raises when over 64 KiB.
- Redirects are never followed; `ScanResponse.is_redirect` only flags them and the engine reports them as unassessed.
- `Host` header brackets IPv6 literals and includes explicit ports.

### 4. Scope control for probes

`_enforce_scope(injection_points, permitted_hostname)` walks every selected point and raises HTTP 422 when an absolute `location` points at a different hostname. Relative paths are allowed because they resolve against the original host in `SafeClient`. The warning log records field ID, parameter, location, expected host, and observed host.

### 5. Payload limits and safety

- SQLi: built-in payloads are `'`, `''`, `1 AND 1=2--`, `1' AND '1'='2`, `\`; at most 5 resolved payloads per run; no destructive SQL.
- XSS: canary markers such as `<vulnsight-xss-canary>`; 5 per batch, 3 batches, 15 total; no executable script.
- Time-based SQLi uses sleep expressions but is opt-in and GET-only.

### 6. Work budgets

| Control | Value |
|---|---|
| Engine stage gate | 8 s (`scan_deadline`) |
| Initial request plan | 1 main + 2 SSRF + 2 paths |
| Browser crawl | 5 s, `domcontentloaded` |
| Ephemeral results | 25 |
| XSS batches | 3 × 5 |

These are gates and caps, not hard cancels of a request already in flight.

### 7. Reporting honesty

All findings default to `status="Needs Verification"` with `limitations` and `manual_verification` text. Non-triggered probe rows record `no-change`, `encoded`, `skipped`, `not-selected`, or `error` honestly. Confidence is scored separately from severity.

### 8. Data minimization

Cookie values are redacted; query strings are removed from the stored URL; no credentials or environment variables are collected; reports contain only the target response excerpts needed as evidence.

### What these controls do not provide

Authentication, authorization per user, audit trail, rate limiting, CSRF protection, hardened deployment, or guarantees of exploitability. See [application_security.md](application_security.md).
