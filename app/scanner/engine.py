"""Bounded orchestration for passive, low-impact checks."""

import http.client
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

from ..core.scan_control import reset_stop
from .cookies import check_cookies
from .crawler import CrawlResult, PlaywrightUnavailable, crawl_page
from .exposed_paths import SAFE_PATHS, classify_path_response
from .findings import severity_summary
from .headers import check_headers
from .http_client import SafeClient
from .script_injection import check_script_injection
from .sql_injection import (
    check_sql_injection,
    find_injection_points,
    probe_injection_points,
)
from .ssrf_indicators import check_ssrf_indicators
from .target_validation import validate_target
from .tls_checks import inspect_tls

VERSION = "0.1.0"

# Maximum HTTP requests per scan:
#  1  → main URL
#  2  → SSRF metadata probes (up to 2)
#  2  → fixed public metadata paths (robots.txt, sitemap.xml)
MAX_HTTP_REQUESTS = 5

# Budget for SSRF metadata probes (deducted from the total cap after main request)
_SSRF_PROBE_BUDGET = 2
# Budget for path checks (remaining after main + SSRF probes)
_PATH_BUDGET = MAX_HTTP_REQUESTS - 1 - _SSRF_PROBE_BUDGET


def run_scan(
    raw_url: str,
    *,
    local_lab: bool = False,
    path_checks: bool = False,
    deep_checks: bool = False,
    active_sqli: bool = False,
    use_browser: bool = False,
    sqli_categories: "list[str] | None" = None,
) -> dict:
    """Run one fixed set of checks with bounded requests and response handling.

    When *active_sqli* is True the scanner sends up to 5 bounded, non-destructive
    probe requests per candidate injection point and records behavioural differences
    (error messages, HTTP status changes).  This increases the request count.

    When *use_browser* is True the page is rendered by a headless Chromium browser
    via Playwright before field discovery, so JavaScript-injected fields are captured.
    Falls back to the static HTML parser if Playwright is unavailable.

    When *sqli_categories* is provided, only payloads from those categories
    (e.g. ``["error_based"]``) are used for the active SQL injection probes;
    ``None`` means automatic (all payloads for the vulnerability type).
    """
    reset_stop()
    # Hard server-side assessment budget. The UI opens the dashboard at 10s;
    # this cap ensures the backend also returns (or cleanly skips slow stages)
    # inside that window instead of running for minutes.
    scan_deadline = time.monotonic() + 8
    target = validate_target(raw_url, local_lab=local_lab)
    parts = urlsplit(target)
    report_target = urlunsplit((parts.scheme, parts.netloc, "/", "", ""))
    client = SafeClient(local_lab=local_lab)
    findings = []
    errors = []
    checks = [
        "target validation",
        "HTTP security headers",
        "cookie attributes",
        "TLS certificate connection",
        "SQL injection exposure indicators",
        "script injection indicators",
    ]
    skipped = []

    def out_of_time() -> bool:
        return time.monotonic() >= scan_deadline

    # Quick assessment is the default: SSRF and public-path probes are the two
    # slowest stages (~4s together) and are opt-in as "deep checks".
    if deep_checks:
        checks.insert(-1, "SSRF exposure indicators")
        checks.append("fixed public metadata paths")
        if not path_checks:
            skipped.append("fixed public metadata paths (disabled by operator)")
    else:
        skipped.append("fixed public metadata paths (disabled by operator)")

    # -----------------------------------------------------------------------
    # Main request — headers, cookies, SQL injection, script injection
    # -----------------------------------------------------------------------
    response_body: bytes = b""
    response_content_type: str = ""
    has_csp: bool = False
    injection_points: list[dict] = []

    try:
        response = client.get(target)
        response_body = response.content
        response_content_type = response.headers.get("Content-Type", "")
        if response.status_code >= 500:
            errors.append(
                f"Target returned HTTP {response.status_code}. The site may be "
                "unavailable or blocking this request; no reliable field data "
                "can be discovered until it responds normally."
            )

        header_findings = check_headers(dict(response.headers), https=parts.scheme == "https")
        findings.extend(header_findings)
        # Determine if a CSP was reported as present (i.e. no finding with id header.content-security-policy)
        has_csp = not any(f.id == "header.content-security-policy" for f in header_findings)

        findings.extend(
            check_cookies(
                response.raw.headers.getlist("Set-Cookie"),
                https=parts.scheme == "https",
            )
        )

        # SQL injection — passive body scan
        findings.extend(check_sql_injection(response_body, response_content_type))

        # Field discovery: prefer headless browser (use_browser=True), fall back to static
        if use_browser:
            try:
                import logging as _logging

                _log = _logging.getLogger("vulnsight.engine")
                crawl_result: CrawlResult = crawl_page(
                    target,
                    local_lab=local_lab,
                    timeout_ms=5000,
                    wait_until="domcontentloaded",
                )
                injection_points = crawl_result.fields
                if crawl_result.errors:
                    for ce in crawl_result.errors:
                        errors.append(f"Browser crawler: {ce}")
                _log.info(
                    "Browser crawl found %d fields, %d API hints for %s",
                    len(injection_points),
                    len(crawl_result.api_hints),
                    target,
                )
            except PlaywrightUnavailable:
                errors.append(
                    "Playwright not installed — falling back to static HTML parser. "
                    "Run: pip install 'playwright>=1.49' && playwright install chromium"
                )
                injection_points = find_injection_points(response_body, target)
                crawl_result = CrawlResult()
            except Exception as exc:
                errors.append(f"Browser crawl failed ({type(exc).__name__}), using static parser.")
                injection_points = find_injection_points(response_body, target)
                crawl_result = CrawlResult()
        else:
            injection_points = find_injection_points(response_body, target)
            crawl_result = CrawlResult()

        # Script injection — passive HTML analysis
        findings.extend(
            check_script_injection(response_body, response_content_type, has_csp=has_csp)
        )

        if response.is_redirect:
            errors.append(
                "A redirect was observed and not followed; its destination remains unassessed."
            )
    except (http.client.HTTPException, ValueError, OSError) as exc:
        errors.append(f"Main request incomplete: {type(exc).__name__}.")

    # -----------------------------------------------------------------------
    # TLS check — bounded by the same assessment budget.
    # -----------------------------------------------------------------------
    if parts.scheme == "https" and not out_of_time():
        tls_result = inspect_tls(target, local_lab=local_lab)
    else:
        if parts.scheme == "https":
            skipped.append("TLS certificate inspection (assessment time budget)")
        tls_result = {
            "used": False,
            "ok": False,
            "detail": (
                "HTTPS is not in use."
                if parts.scheme != "https"
                else "Skipped: assessment time budget reached."
            ),
        }

    # -----------------------------------------------------------------------
    # Optional deep checks are the slowest stages, so they are skipped
    # automatically when the assessment budget is nearly exhausted.
    # -----------------------------------------------------------------------
    if deep_checks and not out_of_time():
        try:
            findings.extend(
                check_ssrf_indicators(
                    base_body=response_body,
                    base_url=target,
                    client=client,
                    remaining_budget=_SSRF_PROBE_BUDGET,
                )
            )
        except (http.client.HTTPException, ValueError, OSError) as exc:
            errors.append(f"SSRF probe incomplete: {type(exc).__name__}.")
    elif deep_checks:
        skipped.append("SSRF exposure indicators (assessment time budget)")

    # -----------------------------------------------------------------------
    # Fixed public metadata paths (robots.txt, sitemap.xml)
    # -----------------------------------------------------------------------
    if deep_checks and path_checks and not out_of_time():
        origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        for path in SAFE_PATHS[:_PATH_BUDGET]:
            if out_of_time():
                skipped.append("Remaining public path checks (assessment time budget)")
                break
            try:
                response = client.get(origin + path)
                finding = classify_path_response(
                    path,
                    response.status_code,
                    response.headers.get("Content-Type", ""),
                    len(response.content),
                )
                if finding is not None:
                    findings.append(finding)
            except (http.client.HTTPException, ValueError, OSError) as exc:
                errors.append(f"Path check {path} incomplete: {type(exc).__name__}.")
    elif deep_checks and path_checks:
        skipped.append("Fixed public metadata paths (assessment time budget)")

    # -----------------------------------------------------------------------
    # Active SQL injection is deliberately deferred to the dashboard. Sending
    # thousands of library payloads during the initial assessment is what made
    # it appear to hang. Select fields in the dashboard for bounded probing.
    # -----------------------------------------------------------------------
    sqli_probe_results: list[dict] = []
    if active_sqli and injection_points:
        skipped.append(
            "Active SQL injection in the initial assessment (use the dashboard SQLi probe after field discovery)"
        )
        # Escalate any confirmed probe findings into the main findings list.
        # Normalise the nested probe finding too, otherwise the raw Finding
        # dataclass makes json.dumps() fail when the scan is persisted.
        for probe in sqli_probe_results:
            finding = probe.get("finding")
            if finding:
                findings.append(finding)
                probe["finding"] = finding.to_dict()

    # Redact query string from the stored URL so tokens/credentials are not persisted.
    safe_scanned_url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))

    return {
        "scan_id": str(uuid4()),
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "target": report_target,
        "scanned_url": safe_scanned_url,
        "hostname": parts.hostname,
        "permitted_scope": parts.hostname,
        "tool_version": VERSION,
        "checks_performed": checks,
        "checks_skipped": skipped,
        "summary": severity_summary(findings),
        "findings": [finding.to_dict() for finding in findings],
        "injection_points": injection_points,
        "api_hints": crawl_result.api_hints,
        "browser_crawl": use_browser,
        "sqli_probe_results": sqli_probe_results,
        "errors": errors,
        "tls": tls_result,
        "disclaimer": (
            "Automated limited assessment; findings require human validation. "
            "Severity is an estimate, not a confirmed business-impact rating."
        ),
    }
