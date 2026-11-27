# Important Classes

## Beginner explanation

A class is a blueprint for a bundle of information and behavior. In VulnSight, classes describe requests from the browser, findings about a website, HTTP replies, and discovered fields.

## Technical explanation

### Request models (`app/main.py`, Pydantic v2)

| Class | Fields / defaults |
|---|---|
| `ScanRequest` | `url` (1–2048), `authorized`, `local_lab=False`, `path_checks=False`, `deep_checks=False`, `active_sqli=False`, `use_browser=False`, `sqli_categories=[]`, `store=False` |
| `CrawlRequest` | `url` (1–2048), `authorized`, `local_lab=False`, `timeout_ms=15000` (3000–60000) |
| `SqliProbeRequest` | `authorized`, `selected_field_ids=[]`, `selected_params=[]`, `manual_fields=[]`, `manual_values={}`, `local_lab=False`, `time_based=False`, `categories=[]` |
| `XssProbeRequest` | Same selection fields, `local_lab=False`, `categories=[]` (no `time_based`) |
| `ManualFieldDescriptor` | `field_id`, `name`, `route=""`, `method="GET"`, `action=""`, `input_type="text"` |

### Findings (`app/scanner/findings.py`)

`Finding` is a dataclass with required `id`, `title`, `category`, `severity`, `rationale`, `evidence`, `impact`, `remediation`; defaults `confidence="Medium"`, `limitations="Automated observation; validate in application context."`, `status="Needs Verification"`, empty `vulnerability`, `parameter`, `method`, `url`, `payload`, `technique`, `manual_verification`, and `None` for baseline/test status, length, and time. `to_dict()` uses `dataclasses.asdict`.

`Severity` is a `Literal` of `Informational`, `Low`, `Medium`, `High`, `Critical`.

### HTTP (`app/scanner/http_client.py`)

| Class | Role |
|---|---|
| `HeaderCollection(dict)` | Keeps raw header pairs and offers `getlist(name)` for repeated `Set-Cookie` |
| `ScanResponse` | Holds `status_code`, `headers`, `raw`, `content`, and `is_redirect`; no body beyond 64 KiB |
| `SafeClient` | Pinned-address HTTP/HTTPS client with `get()` and `post()` |

### Discovery (`app/scanner/crawler.py`)

- `CrawlResult` dataclass: `fields`, `api_hints`, `page_title`, `final_url`, `errors`.
- `PlaywrightUnavailable(ImportError)` raised when the Playwright package is missing.

### Analysis (`app/core/response_analyzer.py`)

| Class | Important fields |
|---|---|
| `ResponseSnapshot` | `status_code=200`, `content_type`, `body`, `length`, `elapsed_ms`, `is_redirect`, `headers`, `error_messages`, `payload_present`; `from_response()` and `text()` |
| `ResponseComparison` | baseline/test snapshots plus status, length, error introduced/resolved, similarity |
| `DetectedError` | `error_type`, `severity`, `pattern`, `snippet`, `seen_in_baseline` |
| `BooleanDetection` | similarity values, confidence `Medium`, status `Needs Verification` |
| `TimeDetection` | baseline/probe ms, delta ms, status, confidence |
| `UnionDetection` | digit runs found, confidence `Low` |

### Payloads (`app/core/payload_manager.py`)

- `Payload` (frozen dataclass): `payload`, `category`, `vulnerability`, `source`; `to_dict()`.
- `PayloadManager`: roots, signature cache, `load_all_payloads`, `load_payloads_by_type`, `load_payloads_by_category`, `get_payload_statistics`, `reload_payloads`.

### Persistence (`app/database.py`)

- `Base(DeclarativeBase)` — declarative base.
- `ScanRecord(Base)` — table `scans`, columns `scan_id` (PK), `timestamp_utc`, `hostname`, `result_json`.

### Exceptions

- `TargetError(ValueError)` in `target_validation.py` — mapped to HTTP 422.
- `PlaywrightUnavailable(ImportError)` in `crawler.py` — mapped to HTTP 503.

### Nested local classes worth knowing

- `_FormParser(HTMLParser)` in `sql_injection.py` — extracts form fields from static HTML.
- `_ScriptAnalyzer(HTMLParser)` in `script_injection.py` — collects script bodies and attribute values.
- `PinnedHTTPConnection` / `PinnedHTTPSConnection` inside `SafeClient._request` — bind to the validated address.

There is no `Finding` subclass hierarchy and no inheritance beyond the two exceptions and the SQLAlchemy base.
