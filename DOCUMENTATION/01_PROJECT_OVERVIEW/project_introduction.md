# Project Introduction

## Beginner explanation

VulnSight is a tool that helps a person check a website they are allowed to test. You type a web address into a form, confirm that you are authorized, and press a button. The tool looks at the website's public response, points out possible security weaknesses, and shows them in a simple dashboard. You can then choose individual input fields and ask the tool to send a few carefully designed test strings to see how the website reacts. Everything is written into a report you can download or open in a browser.

It does **not** break into websites. It does **not** use destructive commands. It points out things that *look* suspicious and labels them "Needs Verification", meaning a human should check them.

A useful analogy: VulnSight is like a home inspector. The inspector walks around, notes a door that does not lock properly, and writes a report. The inspector does not smash the door down to prove it could be broken.

## Technical explanation

- **What it is:** a locally running FastAPI web application with a plain JavaScript dashboard and a Python scan engine.
- **Where it runs:** `http://127.0.0.1:8000/` by default, bound to loopback only (`start.sh`).
- **Source of truth:** `app/main.py` (API), `app/scanner/engine.py` (orchestration), `app/scanner/*.py` and `app/core/*.py` (checks), `app/static/app.js` (UI).
- **Version:** `"0.1.0"` in both `app/main.py` and `app/scanner/engine.py`.
- **License:** MIT (`LICENSE`).
- **Tests:** 133 collected in `tests/`.

### What it checks

| Area | Implemented in | Initial scan? |
|---|---|---|
| HTTP security headers | `app/scanner/headers.py` | Yes (passive) |
| Cookie attributes | `app/scanner/cookies.py` | Yes (passive) |
| SQL error signatures in the page | `app/scanner/sql_injection.py`, `app/core/response_analyzer.py` | Yes (passive) |
| Dangerous script sinks / `javascript:` URLs / inline handlers | `app/scanner/script_injection.py` | Yes (passive) |
| TLS certificate validity | `app/scanner/tls_checks.py` | HTTPS only, if time remains |
| SSRF-style URL parameters and metadata paths | `app/scanner/ssrf_indicators.py` | Only with `deep_checks=True` |
| `robots.txt` / `sitemap.xml` exposure | `app/scanner/exposed_paths.py` | Only with `deep_checks` and `path_checks` |
| Field discovery in forms/URL params | `app/scanner/crawler.py` (Playwright) or static parser | Optional browser mode |
| Targeted SQLi probes | `app/scanner/sql_injection.py` via `/api/scans/{scan_id}/sqli-probe` | Dashboard only |
| Targeted XSS canary probes | `app/scanner/script_injection.py` via `/api/scans/{scan_id}/xss-probe` | Dashboard only |

### What it deliberately does not do

- No destructive SQL (`DROP`, `UPDATE`, `INSERT`), no executable JavaScript payloads, no reverse shells.
- No following of redirects; a redirect is reported as unassessed.
- No crawling of linked pages during the initial scan; field discovery is explicit.
- No storage of results unless the operator ticks the store checkbox.
- No user accounts, remote access, or cloud services.

### Why it exists

The original build specification (`VulnSight_AI_Development_Prompt.md`) asked for a safe, bounded, educational scanner for authorized targets. The current code reflects later refinements: a hard time budget, no default persistence, disabled heavy options in the quick form, and 5-at-a-time XSS probing so the interface stays responsive.

See [problem_statement.md](problem_statement.md) and [objectives_and_features.md](objectives_and_features.md).
