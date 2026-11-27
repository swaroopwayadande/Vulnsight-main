# Dependencies Explained

## Beginner explanation

Dependencies are libraries the project borrows instead of writing itself. The project lists them in two short files: `requirements.txt` for running the app and `requirements-dev.txt` for testing and code quality. Version ranges allow compatible updates.

## Technical explanation

### `requirements.txt` (verbatim intent)

```text
fastapi>=0.115,<1
uvicorn>=0.30,<1
pydantic>=2.9,<3
sqlalchemy>=2.0,<3
jinja2>=3.1,<4
playwright>=1.47,<2
```

Why each is needed:

- **FastAPI** supplies the whole HTTP layer; without it, no routes or automatic JSON validation.
- **Uvicorn** is the server; FastAPI alone is just an application object.
- **Pydantic** validates every request body; invalid input is rejected before scanner code runs.
- **SQLAlchemy** is the only way `app/database.py` talks to SQLite.
- **Jinja2** renders the dashboard shell and the standalone report.
- **Playwright** is optional at runtime but declared because `crawler.py` imports it lazily and the UI exposes browser discovery.

### `requirements-dev.txt`

```text
-r requirements.txt
pytest>=8.3,<9
ruff>=0.8,<1
```

- **pytest** runs the 133 tests; no plugin is required.
- **Ruff** enforces `E/F/I/UP` rules with line length 100 and Python 3.11 compatibility target.

### Observed installed versions

From `.venv/bin/pip list` at audit time: `fastapi==0.165.0`, `uvicorn==0.54.0`, `pydantic==2.14.4`, `SQLAlchemy==2.1.9`, `Jinja2==3.1.6`, `playwright==1.65.2`, `pytest==8.4.2`, `ruff==0.17.2`. An independent audit of dist-info reported SQLAlchemy 2.1.6; when in doubt, trust the running virtual environment produced by `pip list`.

Transitive packages present include `starlette==1.10.0`, `annotated-types==0.8.0`, `pydantic_core==2.50.5`, `greenlet==3.5.6`, `anyio==4.16.0`, `MarkupSafe==3.0.4`.

### Installation behavior

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-dev.txt
playwright install chromium
```

The last step is a separate download because browser binaries are large. If skipped, only browser field discovery is unavailable; passive scanning still works.

### What is *not* a dependency

- `requests`, `beautifulsoup4`: mentioned in the old build prompt but not installed or imported by current code.
- `python-dotenv`: no `.env` support.
- `pytest-cov`: coverage command appears in `reports/MANUAL.md` but the plugin is not declared.
- Frontend packages: no `package.json`.

### Compatibility notes

- `pyproject.toml` targets Python 3.11 for Ruff; the working venv is 3.13.5. Code uses `datetime.UTC` (3.11+) and type-union syntax `|` (3.10+), so 3.11 is a sensible floor.
- `.venv/` and cache folders are ignored by Git; a fresh clone needs a fresh install.
- `.gitignore` also ignores `data/*.db`, so the local SQLite file is never committed.

See [development_environment.md](../11_DEVELOPER_DOCUMENTATION/development_environment.md) for the full setup commands.
