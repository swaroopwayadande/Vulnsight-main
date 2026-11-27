# Running the Application

## Beginner explanation

Start one terminal for VulnSight and, if you want a practice target, a second terminal for the local lab server. Then open the web page in your browser.

## Technical explanation

### Main server (recommended launcher)

```bash
cd /home/swaroop/vulnviaopencode
./start.sh
```

`start.sh` activates `.venv`, verifies uvicorn is installed, and runs the app with `--reload` on `127.0.0.1:8000`.

### Main server (manual command)

```bash
source .venv/bin/activate
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level warning
```

Use this when you do not want auto-reload. Any backend code edit requires a restart unless `--reload` is active.

### Practice target

```bash
python local_test_server.py 8080
```

`local_test_server.py` binds `127.0.0.1`, serves a page on every GET, and returns a fixed `OK - form submitted` for POST. It deliberately omits several security headers. It is not part of the FastAPI app.

### First run checklist

1. Open <http://127.0.0.1:8000/> — dashboard loads with an empty history.
2. Open <http://127.0.0.1:8000/docs> — 14 custom routes are listed plus automatic schema routes.
3. Check `GET /health` → `{"status": "ok"}`.
4. For the demo, use `http://127.0.0.1:8080/?id=1&search=foo&redirect=/home` and tick **Local lab mode**.
5. Tick **I am authorized** and press **Run Assessment**.
6. Optionally tick **Store this assessment** if you want the result in history; default is off.

### Ports and conflicts

- 8000: VulnSight API/UI.
- 8080: local demo target (only when started manually).
- If a port is in use, stop the existing process or edit `start.sh` / `local_test_server.py` arguments.

### Logs

`start.sh` uses uvicorn's default logging. The API logger is `vulnsight.api` at `INFO`. Probe starts are logged with exact field IDs and permitted hostname; scope violations are logged as warnings. There is no file-based log or audit database.

### Stopping

Press `Ctrl+C` in each terminal. `_EPHEMERAL_SCANS` is lost on restart; stored SQLite results remain in `data/vulnsight.db`.

### Browser cache note

If the layout or buttons look stale after a code edit, hard-reload (`Ctrl+Shift+R`). Bump the `?v=` query string in `index.html` when changing `app.js` or `style.css`.

See [user_manual.md](user_manual.md) and [troubleshooting.md](troubleshooting.md).
