# Data Lifecycle

## Beginner explanation

A result is created during a scan, may be probed afterwards, can be opened or downloaded, and eventually disappears. When it disappears depends on whether you saved it.

## Technical explanation

### Lifecycle stages

| Stage | Ephemeral (default) | Stored (`store=True`) |
|---|---|---|
| Create | `run_scan()` → `_cache_ephemeral()` | `run_scan()` → `save_scan()` |
| Probe | `_finalise_probe()` refreshes the cache entry | `_finalise_probe()` calls `save_scan()` because `get_scan()` is non-None |
| Read | `_load_result()` finds the dict | `_load_result()` finds the DB row first |
| Report | detail/report routes enrich on read | same |
| List | not in `/api/scans` or dashboard history | listed by `list_scans(limit=25)` |
| Clear | `DELETE /api/scans` does not remove it | `DELETE /api/scans` calls `clear_scans()` |
| Expiry | evicted after 25 newer results or on server restart | persists until explicitly deleted or DB file removed |

### Creation details

`create_scan()` calls `reset_scan_usage(scan_id)` before recording usage, sets `payloads_used` to the count of SQLi probe rows (normally zero for a fresh scan), and records `vulnerabilities`. Then it chooses exactly one store.

### Merge details

`_finalise_probe()`:

1. records payload usage with `replace_scan=False` so counts accumulate across probe runs,
2. builds a vulnerability summary from the new findings,
3. loads the existing result,
4. dedupes rows and findings,
5. recomputes `summary` and `vulnerabilities`,
6. writes back to the same store where the scan lives.

### Read details

`scan_details`, `report_json`, and `report_html` all call `_with_payload_context(result)`, which recomputes `payloads_used` from stored rows and reconciles `payload_usage` values with `max(existing, recomputed)`. This keeps the display consistent after several probe runs.

### Cleanup behavior

```bash
# Clear stored history only (ephemeral results remain until eviction/restart)
curl -X DELETE http://127.0.0.1:8000/api/scans
```

The UI asks the operator to type `CLEAR` before calling this endpoint. There is no automatic retention job.

### Payload data lifecycle (separate from scan results)

Payload text files are read by `PayloadManager` on first use and cached by a signature of `(path, mtime_ns, size)`. `/api/payloads/reload` clears the cache key and rereads all roots. Editing a `.txt` file is picked up after reload or after the signature changes on the next load.

### Stop flag lifecycle

`reset_stop()` is called on scan start and at the beginning of both probe endpoints. `request_stop()` sets the flag via `POST /api/scans/stop`. The flag is process-wide and cleared on the next scan/probe, so it is not a per-scan persistent state.

See [data_storage.md](data_storage.md) and [maintenance_guide.md](../11_DEVELOPER_DOCUMENTATION/maintenance_guide.md).
