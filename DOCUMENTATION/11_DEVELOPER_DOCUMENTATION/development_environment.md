# Development Environment

## Beginner explanation

A *development environment* is the prepared folder where you can run and change the program safely. In this project the environment is a `.venv` folder that holds a private copy of Python and its libraries, so VulnSight does not depend on whatever is installed globally on your computer.

## Technical explanation

### Layout

| Item | Value | Source |
|---|---|---|
| Project root | `/home/swaroop/vulnviaopencode` | working directory used by `start.sh` |
| Virtual environment | `.venv/` | ignored by `.gitignore` |
| Python in venv | 3.13.5 | `.venv/bin/python --version` |
| Ruff compatibility target | Python 3.11 | `pyproject.toml` |
| Application server | uvicorn, bound to `127.0.0.1:8000` | `start.sh:41-44` |
| Local practice target | `python local_test_server.py 8080` | `local_test_server.py` |
| Database file | `data/vulnsight.db` | ignored by `.gitignore`, present locally |
| Test config | `testpaths = ["tests"]`, `pythonpath = ["."]`, `addopts = "-ra"` | `pyproject.toml` |

### Install from scratch

```bash
cd /home/swaroop/vulnviaopencode
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-dev.txt
playwright install chromium
```

The last line is only needed for the optional browser-based field discovery. `requirements.txt` documents it as a separate step because it downloads a browser binary.

### Installed package versions observed in this workspace

| Package | Version installed | Declared range |
|---|---|---|
| fastapi | 0.165.0 | `>=0.115,<1` |
| uvicorn | 0.54.0 | `>=0.30,<1` |
| pydantic | 2.14.4 | `>=2.9,<3` |
| SQLAlchemy | 2.1.9 | `>=2.0,<3` (agent audit also observed 2.1.6 in dist-info; use the running venv as authority) |
| Jinja2 | 3.1.6 | `>=3.1,<4` |
| playwright | 1.65.2 | `>=1.47,<2` |
| pytest | 8.4.2 | `>=8.3,<9` |
| ruff | 0.17.2 | `>=0.8,<1` |

Note: the declared ranges are wide by design. If exact reproducibility matters, record `pip freeze` output for your machine.

### Everyday commands

```bash
source .venv/bin/activate

# Run the app with auto-reload (start.sh behaviour)
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# Or run without reload (used during verification in this workspace)
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level warning

# Tests
python -m pytest -q

# Lint
ruff check app/ tests/
ruff format --check app/ tests/
```

`start.sh` also activates the venv, checks `python -m uvicorn --version`, starts the server, and waits for Enter after shutdown. It is a local developer launcher, not a deployment script.

### Browser tooling

Playwright is used only when the **Use browser** option is chosen. The engine calls it with `timeout_ms=5000` and `wait_until="domcontentloaded"` so a slow page cannot stall the assessment. If Chromium is not installed, browser crawling is unavailable; static field discovery still works. See [scanner_modules.md](../06_SCANNER_DOCUMENTATION/scanner_modules.md).

### What is not present

- No Docker, Docker Compose, CI workflow, Makefile, or service unit file exists anywhere in the project (excluding third-party payload corpora).
- No `.env` file and no environment variables are read by the app.
- `app/extensions/` contains only `.pyc` files with no `.py` sources and is not imported by current code.

See [development_workflow.md](development_workflow.md) for the edit/test cycle and [maintenance_guide.md](maintenance_guide.md) for long-term upkeep.
