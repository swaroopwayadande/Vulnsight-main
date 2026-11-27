# References

## Beginner explanation

This page collects the places you can look for more information: files inside the project that explain decisions, official pages for the tools VulnSight uses, and the documentation pages you are reading now.

## Technical explanation

### Internal source files (authoritative)

| Path | What it settles |
|---|---|
| `app/main.py` | Routes, request models, storage policy, in-memory caches |
| `app/scanner/engine.py` | Scan order, time budget, skipped checks, result shape |
| `app/scanner/*.py` | Detection modules, HTTP transport, crawling, target validation |
| `app/core/*.py` | Payload library, payload accounting, response analysis, stop control |
| `app/database.py` | SQLAlchemy model and persistence helpers |
| `app/static/app.js` | Browser flow and every `fetch()` call |
| `app/templates/index.html` | Form IDs, checkboxes, asset versions |
| `app/templates/report.html` | Report sections and evidence columns |
| `tests/*.py` | Expected behavior of all of the above |
| `requirements.txt`, `requirements-dev.txt`, `pyproject.toml` | Dependencies and tool configuration |
| `start.sh` | Local launch command |
| `local_test_server.py` | Practice target server |
| `LICENSE` | Project license text |

### Project documents that are intentionally *not* authoritative

| Path | Why |
|---|---|
| `VulnSight_AI_Development_Prompt.md` | Original build specification, not current-state documentation. Its suggested stack (e.g. `requests`, BeautifulSoup) differs from the code, which uses sockets and Playwright. |
| `reports/MANUAL.md` | Detailed but partly stale: states "78 tests" and omits `app/core/`, payload endpoints, and newer probes. |
| `reports/PROJECT_REPORT.md` | MVP status report; says POST bodies are not tested, which current tests contradict. |
| `reports/RESUME_SUMMARY.md` | Short resume summary; says pytest/Ruff are pending, though both are installed and working. |

These files are useful for understanding intent and history. Whenever they disagree with source code, this documentation follows the source.

### Third-party payload corpora (reference data, not application code)

- `PayloadsAllTheThings/` — untracked external knowledge base used by `app/core/payload_manager.py` as one of its payload roots.
- `payload/`, `payods/`, `XSS Injection/` — additional local payload text collections. `app/core/payload_manager.py` discovers payload roots; see [scanner_modules.md](../06_SCANNER_DOCUMENTATION/scanner_modules.md) for exact behavior.

These contain offensive security examples. They are data for classification, not instructions to run destructive attacks.

### Official documentation for the stack

- FastAPI: <https://fastapi.tiangolo.com/>
- Uvicorn: <https://www.uvicorn.org/>
- Pydantic: <https://docs.pydantic.dev/>
- SQLAlchemy: <https://docs.sqlalchemy.org/>
- Jinja2: <https://jinja.palletsprojects.com/>
- Playwright Python: <https://playwright.dev/python/>
- pytest: <https://docs.pytest.org/>
- Ruff: <https://docs.astral.sh/ruff/>
- Mermaid (used for diagrams here): <https://mermaid.js.org/>

### Documentation navigation

Start at [README.md](../README.md). For a guided beginner path, read the five files in [01_PROJECT_OVERVIEW](../01_PROJECT_OVERVIEW/) in order, then [application_workflow](../05_APPLICATION_WORKFLOW/) and [scanner_documentation](../06_SCANNER_DOCUMENTATION/).

### Verification note

All internal links in this documentation folder were checked to point to files that exist. Facts were gathered by reading source on 27 November 2026. Anything not present in source is labelled *unverified* in the relevant page rather than assumed.
