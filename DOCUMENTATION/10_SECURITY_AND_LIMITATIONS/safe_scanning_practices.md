# Safe Scanning Practices

## Beginner explanation

Only scan systems you own or have written permission to test. Use the local practice server while learning. Leave storage off unless you need it. Read findings as hints, not proof.

## Technical explanation

### Before a scan

1. **Confirm authorization.** Tick the checkbox in the UI; the API also requires `authorized: true`. A checkbox is not legal permission — keep your written authorization on file.
2. **Use a safe target for learning.** Start `python local_test_server.py 8080` and use `http://127.0.0.1:8080/?id=1&search=foo&redirect=/home` with **Local lab mode** ticked.
3. **Keep loopback opt-in.** Do not enable local lab mode for targets that are not your own lab; `local_lab=True` permits loopback but still blocks RFC1918 and link-local addresses.
4. **Leave storage off.** Default `store=False` keeps results in the process-local cache. Tick storage only when you want a saved report.
5. **Know what is sent.** The first scan sends one GET plus optional deep/crawl requests. Probes send canary or small SQL marker strings only after you select fields.

### During a scan

- The UI may open a dashboard shell after 10 seconds. The request is still running; wait for the real result.
- Do not start a second scan while one is in flight; `scanInFlight` blocks it.
- Use **Stop** if you want probe loops to cease sending further payloads. It is cooperative, not an abort.
- If a redirect is observed, it is reported as unassessed; follow it manually only if it remains in scope.

### Interpreting results

- `*Needs Verification*` means a human must confirm. Do not report a finding as a proven vulnerability without reproduction.
- `no-change`, `encoded`, and `skipped` rows are normal outcomes.
- A High severity with Low confidence (soft SSRF hit) deserves careful review.
- Passive findings on a static page (for example a visible DB error string) are exposures, not proof of injection.

### After a scan

- Download the HTML or JSON report if needed; reports can contain echoed target data, so store them securely.
- Clear stored history with `DELETE /api/scans` when finished; remember it does not purge the ephemeral cache.
- If you added payload files, run `POST /api/payloads/reload` to refresh the library.

### Scope discipline

- Use `permitted_scope` (the scan hostname) as the boundary.
- Probe endpoints reject absolute field locations on other hosts with HTTP 422.
- Do not hand-craft manual fields pointing at another host; that is exactly what the scope check blocks.
- Do not use the tool against third-party systems, shared hosting neighbors, or production systems without explicit written permission and a agreed test window.

### Limitations to keep in mind

VulnSight does not authenticate, cannot prove exploitability, does not follow redirects, and does not execute payloads in a browser. See [scanner_limitations.md](../06_SCANNER_DOCUMENTATION/scanner_limitations.md).
