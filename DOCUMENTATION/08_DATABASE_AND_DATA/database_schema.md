# Database Schema

## Beginner explanation

The database has one table, like a single drawer with four columns. Each row is one stored assessment.

## Technical explanation

### Model definition

`app/database.py` defines:

```python
class Base(DeclarativeBase):
    pass

class ScanRecord(Base):
    __tablename__ = "scans"
    scan_id: Mapped[str] = mapped_column(String, primary_key=True)
    timestamp_utc: Mapped[str] = mapped_column(String)
    hostname: Mapped[str] = mapped_column(String)
    result_json: Mapped[str] = mapped_column(Text)
```

### Table `scans`

| Column | SQL type (SQLite) | Constraints | Content |
|---|---|---|---|
| `scan_id` | VARCHAR | PRIMARY KEY | UUID string from `engine.run_scan()` |
| `timestamp_utc` | VARCHAR | none | ISO 8601 string from `datetime.now(UTC).isoformat()` |
| `hostname` | VARCHAR | none | Target hostname from `parts.hostname` |
| `result_json` | TEXT | none | Full result dict serialized with `_json_default` |

There are no foreign keys, relationships, or custom indexes. The primary key has SQLite's implicit index.

```mermaid
erDiagram
    SCANS {
        VARCHAR scan_id PK
        VARCHAR timestamp_utc
        VARCHAR hostname
        TEXT result_json
    }
```

The live database at audit time matched this model when inspected with `PRAGMA table_info`; it contained one row. Row contents were not examined.

### Serialization helper

`_json_default(value)` handles:

- dataclasses → `dataclasses.asdict(value)` (this serializes `Finding` objects),
- enums → `value.value`,
- sets and tuples → lists,
- anything else → `TypeError`.

### Data access functions

| Function | Behavior |
|---|---|
| `save_scan(result)` | `SessionLocal()` context; `database.merge(ScanRecord(...))`; `commit()` — upsert by primary key |
| `get_scan(scan_id)` | `database.get(ScanRecord, scan_id)`; `json.loads(record.result_json)`; returns `None` if absent |
| `list_scans(limit=25)` | `select(ScanRecord).order_by(ScanRecord.timestamp_utc.desc()).limit(limit)`; parses JSON |
| `clear_scans()` | `query(ScanRecord).delete()`; `commit()` |

### Sorting note

`timestamp_utc` is text, not a SQL `DATETIME`. Ordering is lexicographic and correct only because every code path writes the same ISO 8601 format. There is no timezone normalization on read.

### Inspection example

```bash
sqlite3 data/vulnsight.db "PRAGMA table_info(scans);"
sqlite3 data/vulnsight.db "SELECT scan_id, timestamp_utc FROM scans ORDER BY timestamp_utc DESC LIMIT 5;"
```

`sqlite3` is not a project dependency; use Python's `sqlite3` module if the CLI is unavailable.

See [data_flow.md](data_flow.md).
