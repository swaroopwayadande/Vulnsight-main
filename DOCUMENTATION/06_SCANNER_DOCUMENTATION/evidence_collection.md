# Evidence Collection

## Beginner explanation

Evidence is the short note explaining *why* VulnSight raised a warning. Good evidence lets a human check the claim quickly without guessing.

## Technical explanation

### Finding evidence fields

Every `Finding` carries:

- `rationale` — why this pattern matters.
- `evidence` — what was actually observed.
- `impact` — what could happen if confirmed.
- `remediation` — suggested fix.
- `limitations` — what the automated check cannot know.
- `manual_verification` — how a human should confirm.
- `confidence`, `status`.
- Probe context: `vulnerability`, `parameter`, `method`, `url`, `payload`, `baseline_status`, `test_status`, `baseline_length`, `test_length`, `baseline_time`, `test_time`, `technique`.

### Evidence by check

| Check | Evidence captured |
|---|---|
| Headers | Header name, presence/observed value (not full sensitive values except header config) |
| Cookies | Cookie **name only** with text "value redacted"; flag such as SameSite=None without Secure |
| Passive SQLi | Matched DB signature labels and a snippet of up to 200 characters |
| Passive script injection | First 8 sinks / 6 attributes / 8 handler names, snippet up to 120 chars |
| SSRF | Parameter name or metadata path, status code, matched regex label, short body excerpt |
| Exposed paths | Path, status 200, content type, body size |
| TLS | Certificate subject, notAfter, TLS version, verification error message |
| Active SQLi | Payload, request summary, status, DB error snippet, baseline/test status and length, timing data for time-based |
| Active XSS | Payload, batch number, request summary, unescaped reflection snippet, context classification, executability flag |

### Baseline concept

Active probes store a clean snapshot first: `ResponseSnapshot` captures status code, content type, body (first 64 KiB decoded with replacement), length, elapsed time, headers, and detected error labels. The probe response is compared against that snapshot so pre-existing errors do not trigger new findings.

### Redaction rules

- Query string removed from `scanned_url` in `engine.run_scan()`.
- Cookie values never placed in evidence (`cookies.py`).
- Request summaries truncate URLs to 200 characters in probe modules.
- Response snippets are truncated (e.g. 200 characters, 300 characters in some XSS rows).

### Where evidence is displayed

- Dashboard: `buildFindingCard()` renders Evidence in a code box.
- Report: `report.html` findings table and probe tables show detail, payload, request summary, and response snippet.
- Per-payload tables: `buildPerPayloadResults()` groups rows per field and expands suspicious ones automatically.

### Unverified aspect

Whether a captured excerpt contains sensitive data depends on the target's own page content. The code truncates and redacts known sources (cookies, query strings), but a target could echo other secrets in a response body; those would appear in a snippet. Treat reports as sensitive documents.
