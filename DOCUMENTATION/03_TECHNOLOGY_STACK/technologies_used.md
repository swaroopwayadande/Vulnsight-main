# Technologies Used

## Beginner explanation

VulnSight is built from a few small, well-known pieces. Python does the thinking, FastAPI handles web requests, Jinja2 turns data into HTML pages, SQLite stores saved results, and Playwright can open a hidden browser to list form fields. The browser side uses plain JavaScript and CSS — no large framework.

## Technical explanation

| Technology | Role in VulnSight | Where to look |
|---|---|---|
| Python 3 | Server, scanner, tests, local test server | `app/`, `tests/`, `local_test_server.py` |
| FastAPI | HTTP routing, request validation, JSON responses | `app/main.py` |
| Pydantic v2 | Request model validation (`ScanRequest`, probe requests) | `app/main.py:183-306` |
| Uvicorn | ASGI server that runs the app | `start.sh:41-44` |
| Jinja2 | Server-side HTML templates | `app/templates/index.html`, `report.html` |
| SQLAlchemy 2 | SQLite ORM and session handling | `app/database.py` |
| SQLite | Single-file database | `data/vulnsight.db` |
| Playwright (Python) | Optional headless Chromium field discovery | `app/scanner/crawler.py` |
| Python standard library | Sockets, SSL, urllib, http.client, html.parser, json, logging, threading, uuid | `app/scanner/*.py`, `app/core/*.py` |
| Plain JavaScript | Dashboard behavior and API calls | `app/static/app.js` |
| CSS | Styling and responsive layout | `app/static/style.css` |
| HTML | Page and report structure | `app/templates/*.html`, `app/static/*cheatsheet.html` |
| Bash | Local launcher | `start.sh` |
| pytest | Test runner | `tests/`, `pyproject.toml` |
| Ruff | Linting and formatting | `pyproject.toml` |
| Mermaid | Diagrams in this documentation | `DOCUMENTATION/02_SYSTEM_ARCHITECTURE/architecture_diagrams.md` |

### Not used

- No React, Angular, Vue, TypeScript, webpack, or Vite.
- No requests library or BeautifulSoup in current code (the original build prompt suggested them, but `http_client.py` uses `http.client` with pinned sockets and `html.parser`).
- No Redis, Celery, RabbitMQ, or background worker.
- No Docker, Kubernetes, Terraform, or CI service.
- No authentication provider or OAuth.

### How the pieces fit

```mermaid
flowchart LR
    JS["Browser JavaScript"] -->|JSON over HTTP| FA["FastAPI + Pydantic"]
    FA --> ENG["Python scan engine"]
    ENG --> STD["stdlib socket / ssl / html.parser"]
    ENG --> PW["Playwright (optional)"]
    FA --> SA["SQLAlchemy → SQLite"]
    FA --> JI["Jinja2 → HTML"]
    FA --> JS
```

See [frameworks_and_libraries.md](frameworks_and_libraries.md) for details on each library and [dependencies_explained.md](dependencies_explained.md) for version ranges.
