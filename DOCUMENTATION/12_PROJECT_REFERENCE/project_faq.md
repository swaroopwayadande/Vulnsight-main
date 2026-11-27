# Project FAQ

## Beginner explanation

Quick answers to the questions people ask most often. Each answer points to the file with the full source-based explanation.

## Technical explanation

### General

**What is VulnSight?** A local FastAPI web app that performs bounded, authorized-only security observations and interactive safe probes. See [project_introduction.md](../01_PROJECT_OVERVIEW/project_introduction.md).

**Where does it run?** `http://127.0.0.1:8000/` by default. See [running_the_application.md](../09_INSTALLATION_AND_USAGE/running_the_application.md).

**Do I need Docker or a database server?** No. SQLite is embedded and Docker files do not exist. See [system_requirements.md](../09_INSTALLATION_AND_USAGE/system_requirements.md).

**Can I scan any website?** Only systems you own or have written permission to test. The app requires an authorization checkbox and blocks private targets by default. See [safe_scanning_practices.md](../10_SECURITY_AND_LIMITATIONS/safe_scanning_practices.md).

### Scanning

**Why does the dashboard appear before results?** `SCAN_UI_TIMEOUT_MS = 10000` opens a warning shell. The `fetch()` continues; real JSON replaces the shell. See [frontend_architecture.md](../02_SYSTEM_ARCHITECTURE/frontend_architecture.md).

**Why are results empty on a well-configured site?** Passive checks report missing or weak controls. If nothing is missing, there are no findings. See [detection_logic.md](../06_SCANNER_DOCUMENTATION/detection_logic.md).

**Why are deep checks disabled?** The shipped UI intentionally exposes only the fast assessment. API clients can still set `deep_checks` / `path_checks`. See [configuration_explanation.md](../04_CODEBASE_EXPLANATION/configuration_explanation.md).

**Does active SQLi run during the first scan?** No. `active_sqli` is recorded as skipped in `run_scan()`; real probing happens through `/api/scans/{scan_id}/sqli-probe`. See [scan_execution_lifecycle.md](../05_APPLICATION_WORKFLOW/scan_execution_lifecycle.md).

**Why only 5 SQLi payloads?** `MAX_PROBE_PAYLOADS = 5` keeps probing fast and bounded. XSS uses 5 per batch × 3 batches. See [scanning_methodology.md](../06_SCANNER_DOCUMENTATION/scanning_methodology.md).

**Are findings proven vulnerabilities?** No. `Finding.status` defaults to `Needs Verification`. See [false_positive_handling.md](../06_SCANNER_DOCUMENTATION/false_positive_handling.md).

### Data

**Are results stored by default?** No. `store=False` uses `_EPHEMERAL_SCANS` (25 entries, process-local). See [data_storage.md](../08_DATABASE_AND_DATA/data_storage.md).

**How do I save a scan?** Tick **Store this assessment** (`store=True`) or set it in the API body. See [database_schema.md](../08_DATABASE_AND_DATA/database_schema.md).

**Why did a saved result disappear?** `DELETE /api/scans` clears the DB; ephemeral results are lost on restart or after 25 newer results. See [data_lifecycle.md](../08_DATABASE_AND_DATA/data_lifecycle.md).

**Are cookies or query strings stored?** Cookie values are redacted and query strings are removed from `scanned_url`. Response snippets may still contain echoed target content. See [evidence_collection.md](../06_SCANNER_DOCUMENTATION/evidence_collection.md).

### Development

**How many tests are there?** 133 collected in 10 files; no live target needed. See [development_workflow.md](../11_DEVELOPER_DOCUMENTATION/development_workflow.md).

**Is there a settings file?** No. Environment variables are not read; constants are in source, and per-scan options are form fields. See [environment_variables.md](../04_CODEBASE_EXPLANATION/environment_variables.md).

**Is there an sqlmap or brute-force feature?** No active source. `app/extensions/` has stale `.pyc` files only and is not imported. See [known_limitations.md](../10_SECURITY_AND_LIMITATIONS/known_limitations.md).

**Where do I start when adding a check?** Follow [adding_new_scanner_modules.md](../11_DEVELOPER_DOCUMENTATION/adding_new_scanner_modules.md), then update tests and this documentation.

**Which docs are stale?** Root `README.md`, `reports/MANUAL.md`, `reports/PROJECT_REPORT.md`, `reports/RESUME_SUMMARY.md`, and the original build prompt describe an earlier stage. This folder follows current source. See [references.md](references.md).
