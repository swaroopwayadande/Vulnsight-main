# Environment Variables

## Beginner explanation

An *environment variable* is a setting stored outside the program, in the computer's environment, rather than typed into a file. Many apps use them for secret keys. VulnSight does **not** read any environment variables. Everything it needs is either typed into the web form, stored in a SQLite file, or set as a constant in the source code.

Think of it like a coffee machine with fixed buttons instead of a settings menu: there is no hidden configuration panel; what you see on the form is what the scanner uses.

## Technical explanation

A source-wide search of `app/`, `tests/`, `local_test_server.py`, `start.sh`, `pyproject.toml`, and both requirements files found **no** use of:

- `os.environ`
- `os.getenv`
- `getenv(`
- hardcoded `API_KEY`, `TOKEN`, `PASSWORD`, `SECRET`, or `secret_key` values in application source

No `.env` file exists. `.gitignore` line 6 ignores `.env`, so one could be added without appearing in Git, but the current code would not read it.

### Settings that are *not* environment variables

| Setting | Where it actually lives | Example |
|---|---|---|
| Target URL | HTML input `#url` in `app/templates/index.html`, sent in the JSON body of `POST /api/scans` | `http://127.0.0.1:8080/?id=1` |
| Authorization confirmation | Checkbox `#authorized`, sent as `authorized` in request bodies | `true` |
| Local lab mode | Checkbox `#local-lab`, sent as `local_lab` | `true` only for loopback targets |
| Store result | Checkbox `#store-scan`, sent as `store` | `false` by default |
| Browser crawl | Checkbox `#use-browser`, sent as `use_browser` | opt-in |
| Payload categories | `categories` list in XSS/SQLi probe request bodies | `["error_based"]` |
| Bind host and port | Hardcoded in `start.sh` and in documented uvicorn commands | `127.0.0.1:8000` |
| Database location | Hardcoded in `app/database.py` | `data/vulnsight.db` |
| Scan time budget | Hardcoded constant in `app/scanner/engine.py` | 8 seconds (`scan_deadline`) |
| UI dashboard deadline | Hardcoded in `app/static/app.js` | 10 seconds |
| Payload ceilings | Hardcoded constants in scanner modules | `MAX_PROBE_PAYLOADS = 5`, `XSS_BATCH_SIZE = 5`, `XSS_MAX_BATCHES = 3` |
| Playwright browser | Installed separately with `playwright install chromium` | external tool, not an env var |

### Safe change points

If you want to make configuration external later, the natural places to add reads are:

1. `app/main.py` — for API-level defaults such as the database path or bind address.
2. `app/database.py` — for the SQLite file location.
3. `app/scanner/engine.py` — for time budgets and default check flags.

Until that change is made, do not expect setting an environment variable to alter VulnSight's behavior. It will be ignored.

### Secrets

There are no secrets to configure. Do not paste API keys, session cookies, or credentials into the target URL field: `app/scanner/engine.py` redacts the query string from stored results, but the live request may still contain what you typed. See [application_security.md](../10_SECURITY_AND_LIMITATIONS/application_security.md).

**Verified:** search of application source and config files. **Unverified:** binary `.pyc` files in `app/extensions/__pycache__/` and third-party payload corpora were not scanned for embedded secret strings.
