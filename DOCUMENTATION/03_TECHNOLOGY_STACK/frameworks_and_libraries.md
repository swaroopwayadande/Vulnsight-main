# Frameworks and Libraries

## Beginner explanation

A framework is a ready-made structure that saves you from writing everything yourself. FastAPI gives VulnSight the web server plumbing; Jinja2 fills HTML templates; SQLAlchemy talks to SQLite; Playwright drives a browser. The rest is ordinary Python.

## Technical explanation

### Runtime libraries (declared in `requirements.txt`)

| Library | Declared range | Observed installed | Actual use |
|---|---|---|---|
| FastAPI | `>=0.115,<1` | 0.165.0 | `@app.get/post/delete` decorators, `HTTPException`, `StaticFiles`, `Jinja2Templates`, auto `/docs` |
| Uvicorn | `>=0.30,<1` | 0.54.0 | ASGI server launched by `start.sh` |
| Pydantic | `>=2.9,<3` | 2.14.4 | `BaseModel`, `Field` constraints on all request models |
| SQLAlchemy | `>=2.0,<3` | 2.1.9 (dist-info audit also saw 2.1.6) | `create_engine`, `DeclarativeBase`, `Mapped`, `sessionmaker`, `SessionLocal` |
| Jinja2 | `>=3.1,<4` | 3.1.6 | `TemplateResponse` for `index.html` and `report.html` |
| Playwright | `>=1.47,<2` | 1.65.2 | `sync_playwright`, `chromium.launch`, `page.goto`, `page.evaluate` |

### Development libraries (`requirements-dev.txt`)

| Library | Declared range | Observed installed | Use |
|---|---|---|---|
| pytest | `>=8.3,<9` | 8.4.2 | 133 tests, `monkeypatch`, `tmp_path` |
| Ruff | `>=0.8,<1` | 0.17.2 | Lint/format per `pyproject.toml` |

Notably absent: `requests`, `beautifulsoup4`, `httpx` (as an application dependency), `pytest-cov`, `python-dotenv`.

### Standard library modules doing real work

| Module | Used for |
|---|---|
| `http.client` | `HTTPConnection` / `HTTPSConnection` in `SafeClient` |
| `socket`, `ssl` | Address pinning, timeouts, certificate verification |
| `ipaddress` | Public/private address classification in `target_validation.py` |
| `urllib.parse` | URL splitting, query encoding, `urljoin`, `urlunsplit` |
| `html.parser` | Form and script parsing in `_FormParser` / `_ScriptAnalyzer` |
| `json`, `uuid`, `datetime` | Result serialization, IDs, timestamps |
| `threading` | Stop flag lock, payload manager lock |
| `logging`, `difflib.SequenceMatcher` | Logs and response similarity scoring |
| `re`, `time` | Signature matching and deadlines |

### Browser side

- No library: `app.js` uses `fetch`, DOM APIs, `setInterval`, `navigator.clipboard`, and inline `onclick` for table toggles.
- `style.css` imports the Inter font from Google Fonts (an external network request at page load) with system fallbacks. This is the only external frontend asset.

### Configuration of the tools

`pyproject.toml` sets:

```toml
[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-ra"
pythonpath = ["."]

[tool.ruff]
line-length = 100
target-version = "py311"

[tool.ruff.lint]
select = ["E", "F", "I", "UP"]
ignore = ["E501"]
```

There is no `package-lock.json`, no `poetry.lock`, and no `uv.lock`; exact dependency versions are not pinned beyond the ranges above.
