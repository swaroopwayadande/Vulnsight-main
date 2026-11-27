# Data Storage

## Beginner explanation

VulnSight has two places to keep results. By default it uses a temporary notepad in the server's memory that disappears when the server stops. If you tick *Store this assessment*, it copies the result into a small filing cabinet on disk that survives restarts.

## Technical explanation

### Two stores

| Store | Code location | Capacity | Lifetime | Enabled by |
|---|---|---|---|---|
| `_EPHEMERAL_SCANS` | `app/main.py:42` | 25 entries, FIFO eviction | Server process | Default (`store=False`) |
| SQLite `data/vulnsight.db` | `app/database.py` | unlimited rows | Until deleted | `store=True` |

`_cache_ephemeral(scan_id, result)` inserts a key and evicts the oldest entries while the dict has more than 25 keys. Python dicts preserve insertion order, so the "oldest" is the first key.

### What is stored in a result

`engine.run_scan()` returns a dict with `scan_id`, `timestamp_utc`, `target`, `scanned_url`, `hostname`, `permitted_scope`, `tool_version`, `checks_performed`, `checks_skipped`, `summary`, `findings`, `injection_points`, `api_hints`, `browser_crawl`, `sqli_probe_results`, `errors`, `tls`, and `disclaimer`. The API adds `payloads_used`, `payload_usage`, and `vulnerabilities` before storing.

`app/database.py` serializes the whole dict into the `result_json` TEXT column using `json.dumps(..., default=_json_default)`.

### Selection logic

- `create_scan()` (`app/main.py:402-405`): `save_scan(result)` if `payload.store`, else `_cache_ephemeral(...)`.
- `_load_result(scan_id)` (`app/main.py:46-48`): `get_scan(scan_id) or _EPHEMERAL_SCANS.get(scan_id)` — database wins if a row exists.
- `_finalise_probe()` (`app/main.py:101-149`): updates via `save_scan()` only when `get_scan(scan_id) is not None`; otherwise refreshes the ephemeral cache. A probe never accidentally persists a non-stored scan.
- `DELETE /api/scans` clears only the database (`clear_scans()`); ephemeral results remain until eviction or restart.

### Privacy details

- `scanned_url` is produced by `urlunsplit((scheme, netloc, path, "", ""))`, so the query string and fragment are removed before storage.
- Cookie values are replaced by the text `value redacted` in `cookies.py`.
- No credentials read from environment variables; no `.env` file exists.
- Response snippets in probe results can contain whatever the target echoed, so treat stored reports as sensitive.

### Operational facts

- `Base.metadata.create_all(engine)` runs at import time; no migration framework exists.
- SQLite is opened with `check_same_thread=False`.
- `data/*.db` is git-ignored.
- There is no backup, encryption at rest, or retention policy in code.

See [database_schema.md](database_schema.md) and [data_lifecycle.md](data_lifecycle.md).
