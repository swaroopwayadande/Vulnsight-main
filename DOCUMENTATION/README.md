# VulnSight Documentation

This folder is the complete, source-verified documentation for **VulnSight**, a local web application that performs controlled, authorized-only web security checks and turns the results into a readable dashboard and report.

> **Read this first.** This documentation was written by inspecting the actual source code in `/home/swaroop/vulnviaopencode` on 27 November 2026. No application code was changed to create it. Where the source code does not answer a question, the answer is marked *unverified* rather than guessed.

## Beginner explanation

Start with the [project introduction](01_PROJECT_OVERVIEW/project_introduction.md) if you are new, then follow the links for your role below. Every topic page begins with a plain-English explanation before the exact implementation details.

## Technical explanation

This index covers 67 Markdown files across 12 numbered folders, including 27 Mermaid diagrams and a 45-question implementation-based interview guide. All relative links in this folder resolve, and each topic page follows the two-level beginner/technical format.

---

## Who this documentation is for

| Reader | Start here |
|---|---|
| Complete beginner | [01_PROJECT_OVERVIEW/project_introduction.md](01_PROJECT_OVERVIEW/project_introduction.md) → [how_vulnsight_works.md](01_PROJECT_OVERVIEW/how_vulnsight_works.md) → [09_INSTALLATION_AND_USAGE/user_manual.md](09_INSTALLATION_AND_USAGE/user_manual.md) |
| Developer maintaining the project | [02_SYSTEM_ARCHITECTURE/complete_system_architecture.md](02_SYSTEM_ARCHITECTURE/complete_system_architecture.md) → [04_CODEBASE_EXPLANATION/file_by_file_explanation.md](04_CODEBASE_EXPLANATION/file_by_file_explanation.md) → [11_DEVELOPER_DOCUMENTATION/maintenance_guide.md](11_DEVELOPER_DOCUMENTATION/maintenance_guide.md) |
| Security reviewer | [06_SCANNER_DOCUMENTATION/scanner_overview.md](06_SCANNER_DOCUMENTATION/scanner_overview.md) → [detection_logic.md](06_SCANNER_DOCUMENTATION/detection_logic.md) → [scanner_limitations.md](06_SCANNER_DOCUMENTATION/scanner_limitations.md) |
| Interview candidate | [12_PROJECT_REFERENCE/interview_preparation.md](12_PROJECT_REFERENCE/interview_preparation.md) |
| Future contributor | [11_DEVELOPER_DOCUMENTATION/adding_new_scanner_modules.md](11_DEVELOPER_DOCUMENTATION/adding_new_scanner_modules.md) |

---

## Documentation map

### 01 — Project overview
- [project_introduction.md](01_PROJECT_OVERVIEW/project_introduction.md) — what VulnSight is, in plain English and in technical terms.
- [problem_statement.md](01_PROJECT_OVERVIEW/problem_statement.md) — the problems it was built to solve.
- [objectives_and_features.md](01_PROJECT_OVERVIEW/objectives_and_features.md) — implemented goals and features.
- [how_vulnsight_works.md](01_PROJECT_OVERVIEW/how_vulnsight_works.md) — end-to-end story of one scan.
- [glossary.md](01_PROJECT_OVERVIEW/glossary.md) — every term explained from zero.

### 02 — System architecture
- [complete_system_architecture.md](02_SYSTEM_ARCHITECTURE/complete_system_architecture.md)
- [frontend_architecture.md](02_SYSTEM_ARCHITECTURE/frontend_architecture.md)
- [backend_architecture.md](02_SYSTEM_ARCHITECTURE/backend_architecture.md)
- [database_architecture.md](02_SYSTEM_ARCHITECTURE/database_architecture.md)
- [component_interactions.md](02_SYSTEM_ARCHITECTURE/component_interactions.md)
- [application_execution_flow.md](02_SYSTEM_ARCHITECTURE/application_execution_flow.md)
- [architecture_diagrams.md](02_SYSTEM_ARCHITECTURE/architecture_diagrams.md) — all Mermaid diagrams in one place.

### 03 — Technology stack
- [technologies_used.md](03_TECHNOLOGY_STACK/technologies_used.md)
- [programming_languages.md](03_TECHNOLOGY_STACK/programming_languages.md)
- [frameworks_and_libraries.md](03_TECHNOLOGY_STACK/frameworks_and_libraries.md)
- [external_tools.md](03_TECHNOLOGY_STACK/external_tools.md)
- [dependencies_explained.md](03_TECHNOLOGY_STACK/dependencies_explained.md)

### 04 — Codebase explanation
- [complete_folder_structure.md](04_CODEBASE_EXPLANATION/complete_folder_structure.md)
- [file_by_file_explanation.md](04_CODEBASE_EXPLANATION/file_by_file_explanation.md)
- [important_functions.md](04_CODEBASE_EXPLANATION/important_functions.md)
- [important_classes.md](04_CODEBASE_EXPLANATION/important_classes.md)
- [configuration_explanation.md](04_CODEBASE_EXPLANATION/configuration_explanation.md)
- [environment_variables.md](04_CODEBASE_EXPLANATION/environment_variables.md)

### 05 — Application workflow
- [application_startup.md](05_APPLICATION_WORKFLOW/application_startup.md)
- [user_workflow.md](05_APPLICATION_WORKFLOW/user_workflow.md)
- [frontend_to_backend_communication.md](05_APPLICATION_WORKFLOW/frontend_to_backend_communication.md)
- [api_request_lifecycle.md](05_APPLICATION_WORKFLOW/api_request_lifecycle.md)
- [scan_execution_lifecycle.md](05_APPLICATION_WORKFLOW/scan_execution_lifecycle.md)
- [result_processing.md](05_APPLICATION_WORKFLOW/result_processing.md)
- [report_generation.md](05_APPLICATION_WORKFLOW/report_generation.md)

### 06 — Scanner documentation
- [scanner_overview.md](06_SCANNER_DOCUMENTATION/scanner_overview.md)
- [scanner_modules.md](06_SCANNER_DOCUMENTATION/scanner_modules.md)
- [scanning_methodology.md](06_SCANNER_DOCUMENTATION/scanning_methodology.md)
- [detection_logic.md](06_SCANNER_DOCUMENTATION/detection_logic.md)
- [vulnerability_severity.md](06_SCANNER_DOCUMENTATION/vulnerability_severity.md)
- [evidence_collection.md](06_SCANNER_DOCUMENTATION/evidence_collection.md)
- [false_positive_handling.md](06_SCANNER_DOCUMENTATION/false_positive_handling.md)
- [scanner_limitations.md](06_SCANNER_DOCUMENTATION/scanner_limitations.md)

### 07 — API documentation
- [api_overview.md](07_API_DOCUMENTATION/api_overview.md)
- [api_endpoints.md](07_API_DOCUMENTATION/api_endpoints.md)
- [request_response_examples.md](07_API_DOCUMENTATION/request_response_examples.md)
- [error_codes_and_handling.md](07_API_DOCUMENTATION/error_codes_and_handling.md)

### 08 — Database and data
- [data_storage.md](08_DATABASE_AND_DATA/data_storage.md)
- [database_schema.md](08_DATABASE_AND_DATA/database_schema.md)
- [data_flow.md](08_DATABASE_AND_DATA/data_flow.md)
- [data_lifecycle.md](08_DATABASE_AND_DATA/data_lifecycle.md)

### 09 — Installation and usage
- [system_requirements.md](09_INSTALLATION_AND_USAGE/system_requirements.md)
- [installation_guide.md](09_INSTALLATION_AND_USAGE/installation_guide.md)
- [configuration_guide.md](09_INSTALLATION_AND_USAGE/configuration_guide.md)
- [running_the_application.md](09_INSTALLATION_AND_USAGE/running_the_application.md)
- [user_manual.md](09_INSTALLATION_AND_USAGE/user_manual.md)
- [troubleshooting.md](09_INSTALLATION_AND_USAGE/troubleshooting.md)

### 10 — Security and limitations
- [application_security.md](10_SECURITY_AND_LIMITATIONS/application_security.md)
- [security_controls.md](10_SECURITY_AND_LIMITATIONS/security_controls.md)
- [safe_scanning_practices.md](10_SECURITY_AND_LIMITATIONS/safe_scanning_practices.md)
- [known_limitations.md](10_SECURITY_AND_LIMITATIONS/known_limitations.md)
- [future_improvements.md](10_SECURITY_AND_LIMITATIONS/future_improvements.md)

### 11 — Developer documentation
- [development_environment.md](11_DEVELOPER_DOCUMENTATION/development_environment.md)
- [development_workflow.md](11_DEVELOPER_DOCUMENTATION/development_workflow.md)
- [adding_new_scanner_modules.md](11_DEVELOPER_DOCUMENTATION/adding_new_scanner_modules.md)
- [debugging_guide.md](11_DEVELOPER_DOCUMENTATION/debugging_guide.md)
- [maintenance_guide.md](11_DEVELOPER_DOCUMENTATION/maintenance_guide.md)

### 12 — Project reference
- [technical_summary.md](12_PROJECT_REFERENCE/technical_summary.md)
- [interview_preparation.md](12_PROJECT_REFERENCE/interview_preparation.md)
- [project_faq.md](12_PROJECT_REFERENCE/project_faq.md)
- [references.md](12_PROJECT_REFERENCE/references.md)

---

## Quick start (verified commands)

```bash
cd /home/swaroop/vulnviaopencode
source .venv/bin/activate
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --log-level warning
```

Open <http://127.0.0.1:8000/>. If a browser shows an old layout, hard-reload with `Ctrl+Shift+R`; the current asset version string in `app/templates/index.html` is `v=24`.

Optional local practice target:

```bash
python local_test_server.py 8080
```

Use `http://127.0.0.1:8080/?id=1&search=foo&redirect=/home` and tick **Local lab mode** only for that local URL.

Tests and lint:

```bash
python -m pytest -q
ruff check app/ tests/
```

At audit time pytest collected **133 tests**; a full run in this workspace reported **133 passed**. No test needs a live network target.

---

## Safety boundary

VulnSight is an **authorized-only** scanner. The UI requires an authorization confirmation, blocks private/loopback targets unless *Local lab mode* is explicitly enabled, uses safe canary payloads, has request counts and time budgets, and labels probe results as **Needs Verification** rather than proven exploitation. Scanning systems you do not own or have written permission to test is illegal in many places. See [safe_scanning_practices.md](10_SECURITY_AND_LIMITATIONS/safe_scanning_practices.md).

---

## Documentation status

- All documented paths, function names, classes, routes, and constants were read from the source tree.
- `app/extensions/` contains only stale `.pyc` bytecode with no `.py` sources and is not imported by current code; it is documented as a legacy artifact, not a feature.
- Deployment files (Docker, CI, service units) are **absent** and are documented as such.
- No environment variables or secrets are read by the application; this is verified in [environment_variables.md](04_CODEBASE_EXPLANATION/environment_variables.md).
- Older files in `reports/` and the original build prompt describe an earlier stage of the project and contain stale test counts and feature lists. This folder is the current source of truth.
