# Programming Languages

## Beginner explanation

A programming language is the language people use to give instructions to a computer. VulnSight uses several, each with a different job:

- **Python** is the brain: it runs the server, checks targets, and writes reports.
- **JavaScript** is the waiter in the browser: it reacts to clicks and talks to the Python server.
- **HTML** is the page skeleton: the boxes, labels, and buttons you see.
- **CSS** is the paint and furniture: colors, spacing, and layout.
- **SQL** is the language used to ask the database for saved results.
- **Shell (Bash)** is the small script that starts the app.

## Technical explanation

| Language | Where it is used | Evidence in source |
|---|---|---|
| Python 3 | `app/main.py`, `app/database.py`, `app/core/*.py`, `app/scanner/*.py`, `tests/*.py`, `local_test_server.py` | All files use Python syntax; `pyproject.toml` sets Ruff `target-version = "py311"` |
| JavaScript (browser, no framework) | `app/static/app.js` | Plain DOM APIs: `document.getElementById`, `fetch`, `addEventListener` |
| HTML | `app/templates/index.html`, `app/templates/report.html`, `app/static/xss-cheatsheet.html`, `app/static/sqli-cheatsheet.html` | Static markup plus Jinja template tags in the two templates |
| CSS | `app/static/style.css` | Hand-written stylesheet, no preprocessor |
| SQL | `app/database.py` via SQLAlchemy; the SQLite file `data/vulnsight.db` | SQLAlchemy ORM/query calls; database file present |
| Bash | `start.sh` | `#!/bin/bash`, activates `.venv`, runs uvicorn |
| Mermaid | `DOCUMENTATION/02_SYSTEM_ARCHITECTURE/architecture_diagrams.md` and other docs | Diagrams are code blocks in Markdown, rendered by Markdown viewers |

### Version facts

- The virtual environment in this workspace runs **Python 3.13.5** (`.venv/bin/python --version`).
- The Ruff configuration targets **Python 3.11** (`pyproject.toml`, `target-version = "py311"`). This is the *minimum compatibility target* for lint rules, not a runtime requirement found in code.
- `requirements.txt` does not pin a Python version.
- There is no TypeScript, JSX, or frontend build step. `app/static/app.js` is served directly.

### Why these languages fit the project

Python has the standard library pieces the scanner needs (sockets, SSL, urllib, sqlite through SQLAlchemy) and a mature web framework in FastAPI. Plain JavaScript avoids a frontend build pipeline, which keeps the dashboard easy to run locally and explains why changes to `app.js` require only a cache-busting query string (`?v=24`) rather than a rebuild.
