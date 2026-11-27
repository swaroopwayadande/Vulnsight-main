# Complete Folder Structure

## Beginner explanation

This is a map of the project folder. Files are grouped by job: the `app/` folder is the program, `tests/` checks it, `data/` holds saved results, and the payload folders hold reference text used to build test strings.

## Technical explanation

```text
/home/swaroop/vulnviaopencode/
├── app/
│   ├── __init__.py                 # package marker
│   ├── main.py                     # FastAPI app, routes, request models, result helpers
│   ├── database.py                 # SQLAlchemy engine, ScanRecord, CRUD helpers
│   ├── core/
│   │   ├── __init__.py
│   │   ├── payload_manager.py      # file-backed payload library + cache + reload
│   │   ├── payload_usage.py        # session/per-scan payload counters
│   │   ├── response_analyzer.py    # baseline comparison, error/timing/union/XSS logic
│   │   └── scan_control.py         # cooperative stop flag
│   ├── scanner/
│   │   ├── __init__.py
│   │   ├── engine.py               # run_scan orchestration and 8-second budget
│   │   ├── target_validation.py    # URL rules and public-address checks
│   │   ├── http_client.py          # SafeClient, ScanResponse, HeaderCollection
│   │   ├── crawler.py              # Playwright field discovery, CrawlResult
│   │   ├── headers.py              # passive header findings
│   │   ├── cookies.py              # passive cookie findings (values redacted)
│   │   ├── exposed_paths.py        # robots.txt / sitemap.xml classification
│   │   ├── ssrf_indicators.py      # SSRF parameter and metadata probes
│   │   ├── tls_checks.py           # certificate/hostname inspection
│   │   ├── sql_injection.py        # passive SQLi + active SQLi probes
│   │   ├── script_injection.py     # passive script checks + batched XSS probes
│   │   └── findings.py             # Finding dataclass and severity_summary
│   ├── static/
│   │   ├── app.js                  # all browser behavior (served as ?v=24)
│   │   ├── style.css               # design system and layout (served as ?v=24)
│   │   ├── sqli-cheatsheet.html    # standalone reference page
│   │   └── xss-cheatsheet.html     # standalone reference page
│   └── templates/
│       ├── index.html              # dashboard shell and form
│       └── report.html             # standalone HTML report
├── tests/                          # 10 test files, 133 tests
│   ├── test_api.py
│   ├── test_engine.py
│   ├── test_payload_api.py
│   ├── test_payload_manager.py
│   ├── test_payload_usage.py
│   ├── test_reports.py
│   ├── test_response_analyzer.py
│   ├── test_scanner.py
│   ├── test_sqli_probe.py
│   └── test_vuln_checks.py
├── data/
│   └── vulnsight.db                # SQLite file (git-ignored, created on startup)
├── payload/                        # curated small payload text files
├── payods/                         # extended payload text files
├── PayloadsAllTheThings/           # third-party payload knowledge base (untracked)
├── XSS Injection/                  # third-party XSS reference material
├── reports/
│   ├── MANUAL.md                   # older manual (contains stale counts)
│   ├── PROJECT_REPORT.md           # older MVP report (stale in places)
│   └── RESUME_SUMMARY.md           # short summary (stale in places)
├── DOCUMENTATION/                  # this folder
├── local_test_server.py            # practice target on 127.0.0.1:8080
├── start.sh                        # local launcher
├── requirements.txt
├── requirements-dev.txt
├── pyproject.toml                  # pytest + Ruff config
├── .gitignore
├── LICENSE                         # MIT
├── README.md                       # older project README (stale in places)
└── VulnSight_AI_Development_Prompt.md  # original build specification
```

### Excluded from this map

`.venv/`, `__pycache__/`, `.pytest_cache/`, `.ruff_cache/`, `.git/`, and binary payload assets are not application source and are intentionally not documented file by file. `app/extensions/` contains only 11 stale `.pyc` files with no `.py` sources and is not imported.

### Reading order for a newcomer

1. `app/templates/index.html` — see what the user sees.
2. `app/static/app.js:289-395` — see what happens on submit.
3. `app/main.py:371-406` — see what the server does with the request.
4. `app/scanner/engine.py:40-286` — see the scan.
5. `tests/test_api.py` and `tests/test_engine.py` — see the expected behavior.
