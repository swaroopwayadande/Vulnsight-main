# Application Security

## Beginner explanation

This page asks: how safe is VulnSight itself? The app has no login and is meant to run only on your own computer. It avoids storing secrets and escapes output, but it is not hardened for a public deployment.

## Technical explanation

### Security posture at a glance

| Area | Current state | Source evidence |
|---|---|---|
| Authentication | None | no auth/session code in `app/main.py` |
| Network binding | Loopback only | `start.sh` uses `--host 127.0.0.1` |
| Authorization intent | Operator checkbox + API boolean gate | `ScanRequest.authorized`, 400 responses |
| CORS | No middleware | `app/main.py:173-180` |
| CSRF tokens | None | no token fields in forms or models |
| Secrets | None read from env or files | no `os.environ` / `.env` usage in app source |
| Output escaping | Jinja autoescape + `esc()` in JS | `report.html`, `index.html`, `app.js` |
| Input validation | Pydantic + `validate_target()` | `app/main.py`, `target_validation.py` |
| Transport to target | TLS verification, pinned address, no redirects | `SafeClient._request` |
| Persistence | Local SQLite file, git-ignored | `app/database.py`, `.gitignore` |

### Threat model (local tool)

The expected operator is a single trusted user on the same machine. The target is a system they own or are authorized to assess. Under that model:

- No remote attacker can reach the API because it binds to loopback.
- A malicious target can return crafted HTML. The dashboard escapes findings with `esc()` (which escapes `&`, `<`, `>`, and `"`) and server templates use Jinja autoescaping.
- A malicious target could attempt DNS rebinding. `SafeClient` validates all DNS records and pins the connection to the first validated address to reduce this risk.
- A malicious target could return huge bodies or hang. `max_bytes=65536` and `timeout=5` bound this.

### Gaps if deployed differently

If someone changed the bind address to `0.0.0.0`, added a reverse proxy, or exposed the app publicly, the following would matter:

- Anyone could run scans because there is no authentication.
- There is no rate limiting; a caller could repeatedly request probes.
- There is no CSRF protection; a malicious page could POST to a loopback API in some browser configurations.
- Reports may contain sensitive target data; there is no access control on report URLs.
- `_EPHEMERAL_SCANS` is process-local and shared by all callers.

These gaps are **not** fixed by current code and are not claims of active exploitability in the default loopback setup.

### Safe coding practices observed

- Cookie values are redacted before being placed in findings.
- Query strings are removed from the stored URL.
- Probe field locations are checked against the scan's permitted hostname.
- No payload writes files or executes commands.
- Scan payloads are canaries and small SQL markers, not destructive statements.

### Secrets check

No hardcoded credentials, API keys, tokens, or private keys were found in application source. The payload files contain test strings, some of which may look like secrets (for example example AWS credential markers in SSRF detection regexes); they are detection patterns, not real credentials.

See [security_controls.md](security_controls.md) and [known_limitations.md](known_limitations.md).
