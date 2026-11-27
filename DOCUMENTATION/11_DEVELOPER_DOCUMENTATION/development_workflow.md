# Development Workflow

## Beginner explanation

Development is a loop: make one small change, check that it works, check that you did not break anything else, then repeat. VulnSight is small enough that the whole loop takes seconds.

## Technical explanation

### 1. Read before editing

The current source of truth is:

- API and request models: `app/main.py`
- Scan orchestration: `app/scanner/engine.py`
- Detection modules: `app/scanner/*.py`
- Shared helpers: `app/core/*.py`
- Browser UI: `app/static/app.js`, `app/templates/index.html`, `app/static/style.css`
- Tests: `tests/*.py`

Older narrative files in `reports/` and `VulnSight_AI_Development_Prompt.md` describe an earlier stage and contain stale counts (for example "78 tests"). Do not treat them as current specifications.

### 2. Make a focused change

Keep safety properties intact:

- Quick assessment stays fast: `deep_checks=False`, `path_checks=False` in `ScanRequest` defaults.
- Results are not saved unless `store=True`.
- Active probing happens from the dashboard after field discovery, not during the initial scan.
- XSS uses batches of 5 (`XSS_BATCH_SIZE`, `XSS_MAX_BATCHES = 3`); SQLi payload resolution is capped by `MAX_PROBE_PAYLOADS = 5`.
- Findings remain *Needs Verification* unless a detector explicitly upgrades confidence.

### 3. Run the checks

```bash
node --check app/static/app.js          # syntax check for browser JavaScript
ruff check app/ tests/
./.venv/bin/python -m pytest -q
git diff --check
```

`node --check` requires Node.js to be installed locally; it was used during verification in this workspace. If unavailable, at minimum reload the page and watch the browser console for errors.

At the time of documentation, pytest collects 133 tests and a full run reported 133 passed.

### 4. Restart or reload

`start.sh` uses `--reload`, so Python changes are picked up automatically. When running uvicorn without `--reload` (as during verification), restart the process after backend edits:

```bash
fuser -k 8000/tcp 2>/dev/null || true
nohup ./.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level warning > /tmp/opencode/vulnsight-8000.log 2>&1 &
```

### 5. Bump asset versions for frontend edits

`app/templates/index.html` loads `app.js?v=24` and `style.css?v=24`. If you change either file, increment the query string so browsers fetch the new version instead of a cached copy. This is the project's cache-busting mechanism; there is no build step.

### 6. Verify in the browser

- Confirm `http://127.0.0.1:8000/` loads and the asset version is the one you expect.
- Confirm heavy checkboxes (`deep-checks`, `active-sqli`) are disabled and unchecked on a fresh load.
- Run a scan against the local demo target with **Local lab mode** ticked and confirm the dashboard appears quickly.
- Check the browser console and the Network tab for failed `/api/` calls.

### 7. Keep documentation in sync

If you change a route, model, constant, or scanner behavior, update the matching files in `DOCUMENTATION/` (start with `07_API_DOCUMENTATION/api_endpoints.md`, `06_SCANNER_DOCUMENTATION/scanner_modules.md`, and `04_CODEBASE_EXPLANATION/important_functions.md`).

### Branch and commit hygiene

The working tree at audit time had modified application files and untracked additions (`app/core/`, payload directories, new tests, `start.sh`). Commit deliberately: documentation changes should be a separate commit from behavior changes so reviewers can see what moved.
