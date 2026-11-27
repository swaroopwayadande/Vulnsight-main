# Maintenance Guide

## Beginner explanation

Maintenance means keeping the code, tests, and this documentation in agreement. When you change one thing, find every other place that describes it and update those too.

## Technical explanation

### Change-impact map

| If you change... | Also update... |
|---|---|
| Pydantic request model in `app/main.py` | `app/static/app.js` request bodies, `api_endpoints.md`, `request_response_examples.md`, interview Q&A |
| Route path or response keys | `app.js` fetch calls, `api_overview.md`, `api_endpoints.md`, diagrams, report template |
| `Finding` schema in `findings.py` | `report.html`, `app.js` renderer, evidence docs, tests |
| Engine flags or budgets | `configuration_explanation.md`, `configuration_guide.md`, `scan_execution_lifecycle.md`, `scanner_limitations.md` |
| `XSS_BATCH_SIZE` / `XSS_MAX_BATCHES` | `tests/test_payload_usage.py`, `report.html` explanation, `user_manual.md`, interview Q&A |
| `app.js` or `style.css` | `?v=` in `index.html` (`v=24` currently) |
| Payload root paths or classification | `payload_manager.py` docs, `api_overview.md`, user manual |
| DB schema | `database_schema.md`, `data_storage.md`, migrations strategy (none exists today) |
| Asset or template names | `main.py` routes, debugging guide, folder structure doc |

### Regular checks

```bash
python -m pytest -q
ruff check app/ tests/
node --check app/static/app.js
git diff --check
```

At the last full verification: 133 tests collected and passed. No test requires a live target, so these checks are safe to run often.

### Test layout

`tests/` contains 10 files: `test_api.py`, `test_engine.py`, `test_payload_api.py`, `test_payload_manager.py`, `test_payload_usage.py`, `test_reports.py`, `test_response_analyzer.py`, `test_scanner.py`, `test_sqli_probe.py`, `test_vuln_checks.py`. Configuration is in `pyproject.toml` (`testpaths = ["tests"]`, `addopts = "-ra"`, `pythonpath = ["."]`).

### Dependency maintenance

- Ranges live in `requirements.txt` and `requirements-dev.txt`; there is no lock file.
- After upgrading, run the full test suite and re-check observed versions in `frameworks_and_libraries.md` and `dependencies_explained.md`.
- Playwright's browser binary is separate from the Python package; document if the install command changes.

### Data maintenance

- `data/vulnsight.db` is git-ignored and created automatically. There is no migration framework; a schema change needs a deliberate plan (for example add a version table or accept a fresh DB).
- `DELETE /api/scans` clears stored rows only. Ephemeral results expire after 25 newer results or a restart.
- Payload files are cached by `(path, mtime_ns, size)`. Use `POST /api/payloads/reload` after edits if you do not want to wait for a signature change.

### Documentation maintenance

- `DOCUMENTATION/README.md` is the index; keep new files listed there.
- Every topic uses two levels: beginner explanation first, exact technical implementation second.
- Mark anything not verified as *unverified* instead of guessing.
- Do not promote stale `README.md` or `reports/*.md` claims into this folder without checking source.

### Release/version notes

`app/main.py` and `app/scanner/engine.py` both declare version `0.1.0`. If you bump one, bump the other and update `project_introduction.md`, `technical_summary.md`, and `api_overview.md`.

### Safe change workflow

1. Create a branch or worktree.
2. Make a focused code change.
3. Add or update tests.
4. Run pytest, Ruff, `node --check`, and `git diff --check`.
5. Update documentation and asset versions.
6. Review the diff for secrets and accidental app changes when the task is documentation-only.

See [development_workflow.md](development_workflow.md).
