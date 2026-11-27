# Adding New Scanner Modules

## Beginner explanation

A scanner module is a small Python file that checks one thing and returns findings in the standard shape. Adding one means writing that file, calling it from the engine, and testing it without a live website.

## Technical explanation

### Step 1 — Decide passive or active

- **Passive:** runs inside `engine.run_scan()` using data already fetched. Example: `app/scanner/headers.py`.
- **Active:** runs from a probe endpoint after the user selects fields. Example: `app/scanner/sql_injection.py::probe_injection_points`.

### Step 2 — Follow the module contract

Every module returns `Finding` objects from `app/scanner/findings.py`:

```python
from app.scanner.findings import Finding

Finding(
    id="header.my-new-check",
    title="My new check is missing",
    category="Security headers",
    severity="Low",
    rationale="Why this matters.",
    evidence="Observed value or absence.",
    impact="What could happen.",
    remediation="How to fix it.",
    confidence="High",
)
```

Allowed severities are `Informational`, `Low`, `Medium`, `High`, `Critical`. `status` defaults to `Needs Verification`; do not silently change it to a proven state.

### Step 3 — Use safe transport

Never call `requests.get()` directly. Use `SafeClient` (`app/scanner/http_client.py`) so that target validation, address pinning, timeouts, size caps, TLS verification, and no-redirect behavior remain consistent.

```python
client = SafeClient(local_lab=local_lab)
response = client.get(url)
```

For POST, use `client.post(url, data={...})`.

### Step 4 — Wire into the engine (passive)

In `app/scanner/engine.py::run_scan()`:

1. Add a name to the initial `checks` list (L75-82).
2. Add a skip string if the check is opt-in (see how `deep_checks` handles SSRF/path at L90-96).
3. Call your function after the main GET, respecting `out_of_time()` if the check costs extra requests.
4. Extend the returned result dict only if the UI or report needs a new key.

### Step 5 — Wire into an endpoint (active)

If the module is active:

1. Add request fields to the relevant Pydantic model in `app/main.py` (for example `SqliProbeRequest`).
2. Import the function in `app/main.py`.
3. Call it from `run_sqli_probe` or `run_xss_probe` after `_enforce_scope()` and `SafeClient` creation.
4. Serialize any `Finding` with `.to_dict()` before returning JSON.
5. Merge results through `_finalise_probe()` so counts, summaries, and storage stay correct.

### Step 6 — Respect budgets

- Add new request-count budgets like `_SSRF_PROBE_BUDGET = 2` rather than hardcoding loops.
- Keep the engine's 8-second gate in mind; check `out_of_time()` before extra work.
- Cap payloads; SQLi uses `MAX_PROBE_PAYLOADS = 5`, XSS uses batches of 5 up to 3.

### Step 7 — Add tests

Create `tests/test_<module>.py`:

- Use a fake client with `get()`/`post()` returning a `ScanResponse`-like object.
- Assert the finding ID, severity, and evidence text.
- Assert the negative case (no finding) and any budget/cap behavior.
- Patch sockets with `monkeypatch` if testing `SafeClient`; do not hit the network.
- Add API tests if you introduced a route or request field.

### Step 8 — Update the UI and docs

If the finding should appear in the dashboard, the generic renderer already handles `Finding.to_dict()`. If you add a new result key, update `buildResultHTML()` in `app/static/app.js` and `app/templates/report.html`. Bump `?v=` in `index.html` after JS/CSS edits. Update this documentation folder: architecture, scanner modules, detection logic, API, and interview docs as relevant.

### Checklist

- [ ] Returns `Finding` objects with all required fields
- [ ] Uses `SafeClient`, not raw HTTP
- [ ] Respects `local_lab` and `out_of_time()`
- [ ] Has a skip string if opt-in
- [ ] Has negative-case tests
- [ ] Findings remain `Needs Verification`
- [ ] Docs and asset version updated
