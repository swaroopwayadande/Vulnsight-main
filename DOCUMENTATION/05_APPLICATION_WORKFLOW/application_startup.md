# Application Startup

## Beginner explanation

Starting VulnSight is like opening a shop: the program gets its tools ready, prepares the storage room, sets out the menu, and then waits for customers. Nothing scans anything until a user submits the form.

## Technical explanation

### Sequence

1. `start.sh` changes to the project directory, clears the terminal, and activates `.venv`.
2. It checks `python -m uvicorn --version`; if missing, it prints an error and waits for Enter.
3. It runs `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload`.
4. Uvicorn imports `app.main`.
5. `app/database.py` is imported first (via `main.py` imports):
   - `DATA_DIR` = project root `/data`; `DATA_DIR.mkdir(exist_ok=True)`.
   - `engine = create_engine("sqlite:///<root>/data/vulnsight.db", connect_args={"check_same_thread": False})`.
   - `SessionLocal = sessionmaker(bind=engine)`.
   - `Base.metadata.create_all(engine)` creates the `scans` table if absent.
6. `app/main.py` creates the `FastAPI` object, mounts `/static`, and creates `Jinja2Templates`.
7. Routes are registered in source order; FastAPI also generates `/docs`, `/redoc`, and `/openapi.json`.
8. Logging is configured at `INFO` with logger `vulnsight.api`.
9. The server listens on `127.0.0.1:8000`.

```mermaid
sequenceDiagram
    participant SH as start.sh
    participant UV as uvicorn
    participant DB as database.py
    participant M as main.py
    SH->>UV: launch app.main:app
    UV->>DB: import
    DB->>DB: mkdir data + create_engine + create_all
    UV->>M: import
    M->>M: FastAPI + mount /static + templates
    M->>M: register routes
    UV-->>SH: listening on 127.0.0.1:8000
```

### What happens on the first browser visit

`GET /` calls `list_scans()` (default limit 25) and renders `index.html` with the history list. `app.js` is deferred, so it runs after HTML parsing; it immediately calls `loadPayloadLibrary()` (`GET /api/payloads`) and clears five checkboxes to defeat browser form restoration.

### State at startup

| State | Initial value |
|---|---|
| `_EPHEMERAL_SCANS` | empty dict |
| `_STOP_REQUESTED` | `False` |
| payload manager cache | empty; built on first `get_payload_statistics()` / load call |
| payload usage counters | empty session/per-scan dicts |
| DB | existing file reused; table created if absent |

### Alternative command

Without auto-reload (used during verification):

```bash
./.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level warning
```

Restart is required after backend edits when not using `--reload`. Frontend asset edits require a `?v=` bump in `index.html` and a browser hard reload.

### Startup failure checklist

- `ModuleNotFoundError: playwright` — optional; only breaks browser discovery, install with `pip install playwright` and `playwright install chromium`.
- Port already in use — another uvicorn is running; stop it before restarting.
- Template or static file missing — `GET /` or asset requests fail with 404/500.
- DB path not writable — `DATA_DIR.mkdir` or `create_all` fails at import.

See [running_the_application.md](../09_INSTALLATION_AND_USAGE/running_the_application.md) and [troubleshooting.md](../09_INSTALLATION_AND_USAGE/troubleshooting.md).
