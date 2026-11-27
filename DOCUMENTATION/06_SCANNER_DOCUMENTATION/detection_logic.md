# Detection Logic

## Beginner explanation

This page answers "what exactly makes VulnSight raise a warning?" Each rule is written below in plain language plus the real function that implements it.

## Technical explanation

### Module Name — Security Headers

1. **Vulnerability:** missing or weak browser protections.
2. **Danger:** browsers may allow framing, MIME sniffing, or insecure scripts.
3. **What is checked:** CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, HSTS (HTTPS only), framing protections.
4. **Process:** header map is lowercased; each expected header is looked up; HSTS `max-age` must be a positive decimal; framing accepts CSP `frame-ancestors` or XFO `deny`/`sameorigin`.
5. **Source:** `app/scanner/headers.py`.
6. **Functions:** `check_headers`, `_has_positive_hsts_max_age`.
7. **Input:** response header dict, `https` boolean.
8. **Output:** list of `Finding`.
9. **Trigger:** absent header or ineffective value.
10. **Limitations:** CSP presence is not validated for strength; header semantics can differ by browser.
11. **Example:** no CSP → `header.content-security-policy`, Medium.

### Module Name — Cookie Attributes

1. **Vulnerability:** cookies missing protective flags.
2. **Danger:** session theft or cross-site sending.
3. **Checked:** `Secure`, `HttpOnly`, `SameSite`, invalid SameSite.
4. **Process:** each `Set-Cookie` is split into name and attributes; session-like names get stricter checks.
5. **Source:** `app/scanner/cookies.py`.
6. **Function:** `check_cookies`.
7. **Input:** list of raw Set-Cookie strings, `https` boolean.
8. **Output:** findings with redacted cookie names only.
9. **Trigger:** missing/invalid attributes.
10. **Limitations:** no cookie value analysis; no domain/path validation.
11. **Example:** `SameSite=None` without `Secure` → Medium finding.

### Module Name — Passive SQL Error Exposure

1. **Vulnerability:** database error text visible in a normal response.
2. **Danger:** leaks schema details and helps attackers.
3. **Checked:** MySQL, PostgreSQL, MSSQL, SQLite, Oracle, Hibernate, generic SQL, stack traces.
4. **Process:** regexes from `response_analyzer._COMPILED` search the first 64 KiB; highest severity wins; at most one finding.
5. **Source:** `app/scanner/sql_injection.py`, `app/core/response_analyzer.py`.
6. **Functions:** `check_sql_injection`, `find_new_error`.
7. **Input:** body bytes, content type (unused).
8. **Output:** `vuln.sql-injection-exposure`.
9. **Trigger:** any compiled signature matches.
10. **Limitations:** an error on a static page may be benign; no injection was performed in this mode.
11. **Example:** body contains "You have an error in your SQL syntax" → High finding.

### Module Name — Passive Script Injection Indicators

1. **Vulnerability:** dangerous JavaScript patterns in the page.
2. **Danger:** may enable XSS or DOM-based attacks.
3. **Checked:** `eval(`, `document.write(`, `.innerHTML=`, `new Function(`, timeouts with string code, `javascript:` attributes, inline `on*` handlers, template markers in scripts.
4. **Process:** `_ScriptAnalyzer` collects script bodies and attributes; CSP presence downgrades some severities.
5. **Source:** `app/scanner/script_injection.py`.
6. **Function:** `check_script_injection`.
7. **Input:** body bytes, content type, `has_csp`.
8. **Output:** up to four finding IDs.
9. **Trigger:** pattern match in the appropriate context.
10. **Limitations:** libraries may use these sinks safely; no execution occurs.
11. **Example:** inline handler without CSP → Low finding.

### Module Name — Active SQLi Probe

1. **Vulnerability:** input changes a database query.
2. **Danger:** data theft or modification.
3. **Checked:** new DB errors, union-like digit runs, boolean divergence, timing delay.
4. **Process:** baseline, ≤ 5 payloads, comparison via `find_new_error`, `detect_union_based`, `detect_boolean_based`, `assess_time_delay`.
5. **Source:** `app/scanner/sql_injection.py`.
6. **Functions:** `probe_injection_points`, `probe_time_based`.
7. **Input:** selected injection points, client, base URL, categories, manual values.
8. **Output:** result rows plus findings.
9. **Trigger:** error present in probe but not baseline; similarity divergence; delay ≥ 1.8 s (confirmed) or ≥ 0.8 s (suspicious).
10. **Limitations:** no blind out-of-band detection; POST not supported for time-based; findings need human verification.
11. **Example:** payload `'` returns a new MySQL syntax error → High, Needs Verification.

### Module Name — Active XSS Probe

1. **Vulnerability:** unescaped reflection of input.
2. **Danger:** attacker could inject HTML or script.
3. **Checked:** canary reflection using `<vulnsight-xss-canary>` and variants.
4. **Process:** baseline; batch of 5; check verbatim token in response and absence in baseline; classify context; stop after a reflected batch.
5. **Source:** `app/scanner/script_injection.py`, `app/core/response_analyzer.py`.
6. **Functions:** `probe_xss_points`, `_batched_payloads`, `analyze_xss_response`.
7. **Input:** selected XSS points, client, base URL, categories.
8. **Output:** rows with `batch`, `batch_size`, `batch_note`, status, finding.
9. **Trigger:** token reflected unescaped → finding; encoded prefix strings → `encoded` status; otherwise `no-reflection`.
10. **Limitations:** no browser execution check; no stored/DOM XSS proof; encoded branch has a static unreachable helper path.
11. **Example:** payload `"><vulnsight-xss-canary>` appears verbatim in response → reflected finding with attribute context.

### Module Name — SSRF Indicators

1. **Vulnerability:** server may fetch attacker-chosen URLs.
2. **Danger:** internal services or cloud metadata exposure.
3. **Checked:** URL-like parameter names in body/href/action/src, plus 6 metadata paths.
4. **Process:** regex scan then at most 2 metadata GETs.
5. **Source:** `app/scanner/ssrf_indicators.py`.
6. **Function:** `check_ssrf_indicators`.
7. **Input:** base body, base URL, client, budget.
8. **Output:** Low param finding and/or High/Medium metadata findings.
9. **Trigger:** 200 response plus expected regex content.
10. **Limitations:** only two metadata paths tried; no blind SSRF; opt-in only.
11. **Example:** `/latest/meta-data/` returns `ami-id` → High finding.

### Module Name — Exposed Paths

1. **Vulnerability:** public metadata files.
2. **Danger:** low; information disclosure.
3. **Checked:** `robots.txt`, `sitemap.xml`.
4. **Process:** GET each origin path; classify only status 200.
5. **Source:** `app/scanner/exposed_paths.py`.
6. **Function:** `classify_path_response`.
7. **Input:** path, status, content type, body size.
8. **Output:** Informational finding or None.
9. **Trigger:** status == 200.
10. **Limitations:** body contents not inspected; opt-in only.
11. **Example:** `robots.txt` returns 200 → `path.robots.txt`.

### Module Name — TLS

1. **Vulnerability:** invalid or expired certificate.
2. **Danger:** insecure HTTPS connection.
3. **Checked:** certificate chain/hostname via Python SSL context.
4. **Process:** `wrap_socket(server_hostname=host)`, `getpeercert()`.
5. **Source:** `app/scanner/tls_checks.py`.
6. **Function:** `inspect_tls`.
7. **Input:** URL, timeout, local_lab.
8. **Output:** status dict, not a finding.
9. **Trigger:** verification error flags `certificate_valid=False`.
10. **Limitations:** no protocol grade, cipher suite analysis, or chain details beyond Python's result.
11. **Example:** hostname mismatch → `hostname_match=False`.
