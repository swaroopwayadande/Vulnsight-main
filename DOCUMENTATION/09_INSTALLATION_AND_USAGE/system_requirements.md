# System Requirements

## Beginner explanation

You need a computer with Python installed. A modern browser is needed to use the dashboard. For the optional field-discovery feature, a hidden Chromium browser is also needed. Nothing needs to run in the cloud.

## Technical explanation

### Required

| Requirement | Detail | Evidence |
|---|---|---|
| Python | 3.11+ recommended; working venv was 3.13.5 | `pyproject.toml` Ruff target `py311`; code uses `datetime.UTC` (3.11+) and `X | None` (3.10+) |
| pip | Installs `requirements.txt` | standard venv workflow |
| Modern browser | Chrome/Firefox/Edge for the dashboard | plain HTML/JS, no build step |
| Loopback access | App binds `127.0.0.1:8000` | `start.sh:41-44` |
| Writable project directory | `data/` folder created at import | `app/database.py:11-18` |

### Python packages (runtime)

`fastapi>=0.115,<1`, `uvicorn>=0.30,<1`, `pydantic>=2.9,<3`, `sqlalchemy>=2.0,<3`, `jinja2>=3.1,<4`, `playwright>=1.47,<2`.

### Python packages (development)

`pytest>=8.3,<9`, `ruff>=0.8,<1`, plus `-r requirements.txt`.

Observed versions in this workspace: FastAPI 0.165.0, Uvicorn 0.54.0, Pydantic 2.14.4, SQLAlchemy 2.1.9, Jinja2 3.1.6, Playwright 1.65.2, pytest 8.4.2, Ruff 0.17.2.

### Optional

| Item | Needed for | Consequence if missing |
|---|---|---|
| Playwright Chromium binary (`playwright install chromium`) | Browser field discovery (`use_browser`, `/api/crawl`) | API returns 503 with install command; engine logs error and falls back to static parsing |
| `sqlite3` CLI | Manual DB inspection | Use Python's `sqlite3` module instead |
| Node.js | Only for `node --check app/static/app.js` verification | Not needed to run VulnSight |
| Internet access | Google Fonts in `style.css`; external authorized targets | System fonts are fallback; local lab works offline |

### Not required

Docker, Docker Compose, Kubernetes, a web server such as Nginx, a message broker, Redis, PostgreSQL, Node/npm packages, a `.env` file, or any cloud account.

### Network access model

- The app listens only on loopback by default, so it is not reachable from other machines.
- Requests to targets are made by the Python server, not by the operator's browser directly (except static assets and the API itself).
- Private/loopback targets are blocked unless **Local lab mode** is explicitly enabled.

### Disk footprint

Source code, payload text files, and a small SQLite file. Playwright's Chromium download is the largest optional component. No log aggregation or large temporary files are produced by the application.

See [installation_guide.md](installation_guide.md).
