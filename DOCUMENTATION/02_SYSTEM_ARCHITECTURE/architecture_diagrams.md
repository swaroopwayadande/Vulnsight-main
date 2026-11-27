# Architecture Diagrams

All diagrams below are Mermaid code blocks. They are derived from the source files listed in each caption. Most Markdown viewers render them automatically.

## Beginner explanation

A diagram is a map. Instead of reading many pages of text, you can see at a glance who talks to whom and where results go.

## Technical explanation

This file contains 9 Mermaid diagrams; 18 other Markdown files in this folder add one diagram each, for 27 total. Every diagram is labeled with the source files it was derived from, and no diagram includes a component that is absent from source (no queue, WebSocket, modal, or canvas).

## 1. High-level system architecture

Source: `app/main.py`, `app/scanner/engine.py`, `app/database.py`, `app/static/app.js`.

```mermaid
flowchart TD
    U["Operator"] --> FE["Browser UI<br/>index.html + app.js"]
    FE --> API["FastAPI API<br/>app/main.py"]
    API --> ENG["Scan engine"]
    ENG --> T["Authorized target"]
    ENG --> DET["Detection modules"]
    API --> PROBE["Active probe endpoints"]
    PROBE --> T
    API --> CACHE["_EPHEMERAL_SCANS<br/>default"]
    API --> DB["SQLite data/vulnsight.db<br/>opt-in"]
    API --> RPT["report.html / report.json"]
```

## 2. Frontend architecture

Source: `app/templates/index.html`, `app/static/app.js`.

```mermaid
flowchart LR
    FORM["scan-form"] --> VAL["validation in app.js"]
    VAL --> FETCH["fetch wrappers"]
    FETCH --> RENDER["renderResult"]
    RENDER --> FIND["findings + severity cards"]
    RENDER --> SEL["SQLi / XSS field selectors"]
    SEL --> PROBEUI["probe buttons + per-payload tables"]
    HIST["history + clear"] --> FETCH
    PAY["payload panel + reload"] --> FETCH
    CR["Discover Fields"] --> FETCH
```

## 3. Backend architecture

Source: `app/main.py`, `app/core/*.py`.

```mermaid
flowchart TD
    APP["FastAPI app"] --> UI["GET / and /health"]
    APP --> SCAN["POST /api/scans"]
    APP --> CRAWL["POST /api/crawl"]
    APP --> PROBES["SQLi / XSS probe routes"]
    APP --> HISTORY["history + report routes"]
    APP --> PAYLOAD["payload status + reload"]
    APP --> STOP["POST /api/scans/stop"]
    APP --> MODELS["Pydantic request models"]
    APP --> HELPERS["_load_result, _finalise_probe,<br/>_with_payload_context, _enforce_scope"]
    STOP --> FLAG["scan_control stop flag"]
```

## 4. Complete request-response lifecycle

Source: `app/static/app.js:289-395`, `app/main.py:371-406`.

```mermaid
sequenceDiagram
    actor U
    participant JS
    participant API
    participant ENG
    participant ST
    U->>JS: submit form
    JS->>JS: validate + set scanInFlight
    JS->>API: POST /api/scans JSON
    API->>API: validate + authorize
    API->>ENG: run_scan
    ENG-->>API: result dict
    API->>ST: cache or save
    API-->>JS: JSON result
    JS->>JS: renderResult
    Note over JS: at 10s, fallback shell may open<br/>but fetch is not aborted
```

## 5. Scan execution workflow

Source: `app/scanner/engine.py`.

```mermaid
flowchart TD
    S["run_scan"] --> V["validate_target"]
    V --> H["SafeClient.get target"]
    H --> P["passive checks"]
    P --> T{"HTTPS and time left?"}
    T -->|yes| TLS["inspect_tls"]
    T -->|no| SK1["skip TLS"]
    TLS --> D{"deep_checks and time left?"}
    SK1 --> D
    D -->|yes| SSRF["SSRF indicators"]
    D -->|no| SK2["skip SSRF"]
    SSRF --> PA{"path_checks and time left?"}
    SK2 --> PA
    PA -->|yes| PATH["robots.txt / sitemap.xml"]
    PA -->|no| SK3["skip paths"]
    PATH --> B{"use_browser?"}
    SK3 --> B
    B -->|yes| CR["Playwright 5s crawl"]
    B -->|no| SP["static field parse"]
    CR --> RES["result dict"]
    SP --> RES
```

## 6. Database relationship diagram

Source: `app/database.py`, live `PRAGMA table_info` of `data/vulnsight.db`.

```mermaid
erDiagram
    SCANS {
        VARCHAR scan_id PK
        VARCHAR timestamp_utc
        VARCHAR hostname
        TEXT result_json
    }
```

There is exactly one table and no relationships. Ephemeral results are not represented in the database diagram because they never touch SQLite.

## 7. Scanner module interaction

Source: `app/scanner/*.py`, `app/core/*.py`.

```mermaid
flowchart TD
    E["engine.run_scan"] --> HC["http_client.SafeClient"]
    E --> TV["target_validation.validate_target"]
    E --> HD["headers.check_headers"]
    E --> CK["cookies.check_cookies"]
    E --> SI["sql_injection.check_sql_injection"]
    E --> XSS["script_injection.check_script_injection"]
    E --> SSRF["ssrf_indicators.check_ssrf_indicators"]
    E --> EP["exposed_paths.classify_path_response"]
    E --> TLS["tls_checks.inspect_tls"]
    E --> CR["crawler.crawl_page"]
    F["findings.Finding + severity_summary"] --> E
    SP["sql_injection.probe_injection_points"] --> RA["response_analyzer"]
    XP["script_injection.probe_xss_points"] --> PM["payload_manager"]
    PM --> PU["payload_usage counters"]
    SC["scan_control stop flag"] --> SP
    SC --> XP
```

## 8. Application startup sequence

Source: `app/database.py`, `app/main.py:173-180`, `start.sh`.

```mermaid
sequenceDiagram
    participant SH as start.sh
    participant PY as Python/uvicorn
    participant DB as database.py
    participant API as main.py
    SH->>SH: cd to project root
    SH->>SH: source .venv/bin/activate
    SH->>PY: python -m uvicorn app.main:app --reload
    PY->>DB: import database
    DB->>DB: DATA_DIR.mkdir + create_engine
    DB->>DB: Base.metadata.create_all
    PY->>API: import main
    API->>API: mount /static, register templates
    API->>API: register routes
    API-->>SH: listening on 127.0.0.1:8000
```

## 9. Data flow from user input to final report

Source: `app/static/app.js`, `app/main.py`, `app/templates/report.html`.

```mermaid
flowchart LR
    IN["Typed URL + options"] --> JSON["POST /api/scans body"]
    JSON --> RESULT["engine result dict<br/>findings, injection_points, errors"]
    RESULT --> STORE["DB row or ephemeral dict"]
    STORE --> DETAIL["GET /api/scans/{scan_id}"]
    DETAIL --> DASH["dashboard: cards + selectors"]
    DASH --> SEL["selected field IDs"]
    SEL --> PROBE["probe endpoints"]
    PROBE --> MERGE["_finalise_probe"]
    MERGE --> STORE
    STORE --> RPT["GET /api/scans/{scan_id}/report.html"]
    RPT --> HTML["HTML report with evidence tables"]
```

## Diagram accuracy note

No diagram includes a background worker, queue, WebSocket, modal, or canvas because none exists in the audited source. The stop button is represented as a cooperative flag, not an abort.
