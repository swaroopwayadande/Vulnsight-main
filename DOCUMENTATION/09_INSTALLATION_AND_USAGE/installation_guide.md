# Installation Guide

## Beginner explanation

Installation means creating a private Python environment and installing the listed libraries. No compiler or database server is needed.

## Technical explanation

### From the project directory

```bash
cd /home/swaroop/vulnviaopencode
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Development dependencies (tests and lint)

```bash
pip install -r requirements-dev.txt
```

`requirements-dev.txt` contains `-r requirements.txt`, so it installs runtime dependencies too.

### Optional browser discovery

```bash
playwright install chromium
```

The Playwright **Python package** is installed by `requirements.txt`; the Chromium binary is a separate download. If skipped, `/api/crawl` returns HTTP 503 and scans fall back to static field parsing with an error string.

### Verify the installation

```bash
python -c "import fastapi, uvicorn, pydantic, sqlalchemy, jinja2, playwright; print('imports ok')"
python -m pytest -q
ruff check app/ tests/
```

At audit time: 133 tests collected and passed. No test needs a live target.

### Start the app for the first time

```bash
source .venv/bin/activate
./start.sh
```

`start.sh` activates the venv, checks `python -m uvicorn --version`, and then runs:

```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Open <http://127.0.0.1:8000/>. The SQLite file `data/vulnsight.db` is created on first import and the `scans` table is created if absent.

### Optional local practice target

In a second terminal:

```bash
cd /home/swaroop/vulnviaopencode
python local_test_server.py 8080
```

Then in VulnSight use `http://127.0.0.1:8080/?id=1&search=foo&redirect=/home` with **Local lab mode** ticked.

### Fresh clone notes

- `.venv/`, caches, and `data/*.db` are git-ignored; a fresh clone starts with no stored scans.
- Payload directories (`payload/`, `payods/`, `PayloadsAllTheThings/`) must be present for category-based probing; the scanner has built-in fallback payloads if they are missing.
- There is no lock file with exact versions; the ranges in `requirements*.txt` are the source of truth.

### Uninstall / clean-up

Deactivate the venv with `deactivate`. To remove local data, delete `data/vulnsight.db` while the server is stopped. To remove the environment, delete `.venv/`.

See [running_the_application.md](running_the_application.md) and [troubleshooting.md](troubleshooting.md).
