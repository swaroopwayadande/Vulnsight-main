# Configuration Guide

## Beginner explanation

There is no settings screen or `.env` file. You configure each scan with checkboxes, and you change the tool's built-in limits by editing Python constants and restarting.

## Technical explanation

### Per-scan configuration via the UI

| Control | ID | Default | Backend field |
|---|---|---|---|
| URL | `url` | empty | `ScanRequest.url` |
| Authorization | `authorized` | unchecked (required) | `authorized` |
| Local lab mode | `local-lab` | unchecked, reset on load | `local_lab` |
| Use browser | `use-browser` | unchecked, reset on load | `use_browser` |
| Store assessment | `store-scan` | unchecked, reset on load | `store` |
| Deep checks | `deep-checks` | unchecked, **disabled** | `deep_checks` and `path_checks` |
| Active SQLi | `active-sqli` | unchecked, **disabled** | `active_sqli` |
| Time-based SQLi | `inj-time-based-toggle` | off | `SqliProbeRequest.time_based` |
| Payload categories | generated checkboxes | unchecked | `categories` / `sqli_categories` |

On page load `app.js:1602-1607` clears `deep-checks`, `active-sqli`, `local-lab`, `store-scan`, and `use-browser` to defeat browser form restoration. `authorized` is intentionally preserved.

### Server constants (edit code, then restart)

| Purpose | Constant | File |
|---|---|---|
| Engine time budget | `scan_deadline = time.monotonic() + 8` | `app/scanner/engine.py:68` |
| Initial HTTP request budget | `MAX_HTTP_REQUESTS = 5`, `_SSRF_PROBE_BUDGET = 2`, `_PATH_BUDGET = 2` | `engine.py:32-37` |
| Timeout / response cap | `SafeClient(timeout=5, max_bytes=65536)` | `app/scanner/http_client.py:36` |
| SQLi payload cap | `MAX_PROBE_PAYLOADS = 5` | `app/scanner/sql_injection.py:355` |
| XSS batching | `XSS_BATCH_SIZE = 5`, `XSS_MAX_BATCHES = 3`, `MAX_XSS_PROBE_PAYLOADS = 15` | `app/scanner/script_injection.py:346-348` |
| Timing thresholds | 1.8 s confirmed / 0.8 s suspicious | `sql_injection.py:980-981`, `response_analyzer.py:391-392` |
| Ephemeral capacity | `_EPHEMERAL_LIMIT = 25` | `app/main.py:43` |
| Payload roots | `DEFAULT_PAYLOAD_ROOTS = ("payload", "payods", "PayloadsAllTheThings")` | `app/core/payload_manager.py:40` |
| Bind address | `127.0.0.1:8000` | `start.sh:41-44` |
| Asset cache version | `?v=24` | `app/templates/index.html:9,176` |

### Tool configuration

`pyproject.toml`:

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

### What is not configurable

No environment variables, CLI flags for the server, settings file, user accounts, or runtime toggles exist for host/port, timeout, time budget, payload roots, or DB path. See [environment_variables.md](../04_CODEBASE_EXPLANATION/environment_variables.md).

### Safe change checklist

1. Change the constant in source.
2. Update the matching tests (`tests/test_payload_usage.py` for XSS batches, `tests/test_engine.py` for scan behavior, etc.).
3. Update this documentation and `configuration_explanation.md`.
4. If `app.js` or `style.css` changed, bump `?v=` in `index.html`.
5. Restart the server (or rely on `--reload`) and rerun `python -m pytest -q`.

See [configuration_explanation.md](../04_CODEBASE_EXPLANATION/configuration_explanation.md).
