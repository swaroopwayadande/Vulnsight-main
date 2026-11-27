# Scanner Modules

## Beginner explanation

Each module has one narrow job. Some read headers, some read cookies, some look at the page text, and some send test strings. This page lists them with their real function names and conditions.

## Technical explanation

### `target_validation.py`

- `validate_target(raw, *, local_lab=False, resolve=True)` — length ≤ 2048, no control characters, http/https only, no embedded credentials, hostname syntax, port 1–65535, localhost requires `local_lab`, literal IPs must be global (loopback allowed only with `local_lab`), all DNS records must be global (or loopback+global in lab mode).
- `TargetError(ValueError)` — mapped to HTTP 422.
- `validate_redirect()` exists but is not used; redirects are not followed.

### `http_client.py`

- `SafeClient(local_lab=False, timeout=5, max_bytes=65536)` — revalidates target, resolves addresses, pins first address, sets socket timeout, verifies TLS certificates, sends `User-Agent: VulnSight/0.1 (authorized assessment)`, reads at most 64 KiB + 1 byte and raises if over the limit.
- `ScanResponse` — `status_code`, `headers`, `raw`, `content`, `is_redirect` (300–399).
- `HeaderCollection.getlist()` — needed for repeated `Set-Cookie`.

### `headers.py` — `check_headers(headers, *, https)`

| Condition | Finding ID | Severity |
|---|---|---|
| Missing CSP | `header.content-security-policy` | Medium |
| Missing `X-Content-Type-Options` | `header.x-content-type-options` | Low |
| Present but not `nosniff` | same | Low (Medium confidence downgraded) |
| Missing Referrer-Policy | `header.referrer-policy` | Low |
| Missing Permissions-Policy | `header.permissions-policy` | Informational |
| HTTPS without positive `max-age` HSTS | `header.strict-transport-security` | Medium |
| No CSP `frame-ancestors` and no valid `X-Frame-Options` | `header.framing` | Low |

### `cookies.py` — `check_cookies(set_cookie_headers, *, https)`

Per cookie: missing Secure (HTTPS only, Low), missing HttpOnly for session-like names (`session`, `auth`, `token`, `sid`; Medium), missing SameSite (Low), SameSite=None without Secure (Medium), invalid SameSite value (Low). Cookie **values are never included** in evidence.

### `exposed_paths.py` — `classify_path_response(path, status, content_type, body_size)`

Returns `None` unless status == 200. Otherwise an Informational finding (`path.robots.txt` or `path.sitemap.xml`) with content type and body size in evidence. Only runs with deep + path checks.

### `ssrf_indicators.py` — `check_ssrf_indicators(base_body, base_url, client, remaining_budget)`

- Body regex looks for URL-like parameter names such as `url`, `redirect`, `next`, `dest`, `target`, `callback`, `image_url`, `fetch`, `open`, `return_url`. One Low finding `vuln.ssrf-url-params`; no request is sent with those parameters.
- Up to `remaining_budget` (2) GETs to cloud metadata paths: AWS EC2, AWS credentials file, DigitalOcean, Azure IMDS, GCP, Vault. HTTP 200 plus a matching regex → High; HTTP 200 without match → Medium/Low confidence.
- Transport errors increment the probe count but produce no finding.

### `tls_checks.py` — `inspect_tls(url, timeout=5.0, *, local_lab=False)`

Returns a dict, not a finding. HTTPS success includes `certificate_valid`, `expired`, `hostname_match`, subject, `notAfter`, TLS version. `ssl.SSLCertVerificationError` sets `certificate_valid=False` and infers expired/hostname mismatch from the message.

### `sql_injection.py`

- `check_sql_injection(body, content_type="")` — searches DB error signatures from `response_analyzer._COMPILED`; returns at most one finding `vuln.sql-injection-exposure` with the highest matched severity, labels, and a 200-character snippet.
- `find_injection_points(body, url)` — static form/URL-field discovery for the dashboard.
- `probe_injection_points(...)` — baseline, then ≤ 5 payloads per field; error-based and union-based findings; boolean phase only for boolean categories.
- `probe_time_based(...)` — GET-only, 8 sleep payloads, 1800/800 ms thresholds, timing evidence.

### `script_injection.py`

- `check_script_injection(body, content_type="", has_csp=False)` — dangerous sinks in `<script>` blocks, `javascript:` attributes (Medium), inline `on*` handlers without CSP (Low), template markers in scripts (Medium).
- `probe_xss_points(...)` — baselines, batches of 5 (max 3), canary reflection, context classification, finding `vuln.xss-active-probe-reflection`.

### `findings.py`

`Finding` dataclass and `severity_summary()`. All modules use this shape.

### `crawler.py`

`crawl_page(url, *, local_lab=False, timeout_ms=15000, wait_until="networkidle")` returns `CrawlResult(fields, api_hints, page_title, final_url, errors)`. Extracts URL params, form inputs/textarea/select, orphan inputs, contenteditables; assigns `F###` IDs, risk, method, location; finds up to 50 API hints in inline scripts. Sends no payloads.

### Shared services

- `app/core/response_analyzer.py` — `find_new_error`, `detect_boolean_based`, `assess_time_delay`, `detect_union_based`, `analyze_xss_response`, `score_confidence`.
- `app/core/payload_manager.py` — reads payload `.txt` files from three roots, caches by file signature, hot reload.
- `app/core/payload_usage.py` — sent-payload counters.
- `app/core/scan_control.py` — cooperative stop flag.

See [detection_logic.md](detection_logic.md) for trigger conditions and [evidence_collection.md](evidence_collection.md) for what gets written down.
