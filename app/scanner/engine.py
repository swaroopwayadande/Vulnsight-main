"""Bounded orchestration for passive, low-impact checks."""

import http.client
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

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
    path_checks: bool = True,
    active_sqli: bool = False,
    use_browser: bool = False,
) -> dict:
    """Run one fixed set of checks with bounded requests and response handling.

    When *active_sqli* is True the scanner sends up to 5 bounded, non-destructive
    probe requests per candidate injection point and records behavioural differences
    (error messages, HTTP status changes).  This increases the request count.

    When *use_browser* is True the page is rendered by a headless Chromium browser
    via Playwright before field discovery, so JavaScript-injected fields are captured.
    Falls back to the static HTML parser if Playwright is unavailable.
    """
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
        "SSRF exposure indicators",
        "script injection indicators",
    ]
    skipped = []
    if path_checks:
        checks.append("fixed public metadata paths")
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
                crawl_result: CrawlResult = crawl_page(target, local_lab=local_lab)
                injection_points = crawl_result.fields
                if crawl_result.errors:
                    for ce in crawl_result.errors:
                        errors.append(f"Browser crawler: {ce}")
                _log.info(
                    "Browser crawl found %d fields, %d API hints for %s",
                    len(injection_points), len(crawl_result.api_hints), target,
                )
            except PlaywrightUnavailable as exc:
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
    # TLS check
    # -----------------------------------------------------------------------
    if parts.scheme == "https":
        tls_result = inspect_tls(target, local_lab=local_lab)
    else:
        tls_result = {
            "used": False,
            "ok": False,
            "detail": "HTTPS is not in use.",
        }

    # -----------------------------------------------------------------------
    # SSRF indicators — metadata path probes + URL param scan
    # -----------------------------------------------------------------------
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

    # -----------------------------------------------------------------------
    # Fixed public metadata paths (robots.txt, sitemap.xml)
    # -----------------------------------------------------------------------
    if path_checks:
        origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        for path in SAFE_PATHS[:_PATH_BUDGET]:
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

    # -----------------------------------------------------------------------
    # Active SQL injection probing (optional, opt-in)
    # -----------------------------------------------------------------------
    sqli_probe_results: list[dict] = []
    if active_sqli and injection_points:
        sqli_probe_results = probe_injection_points(
            injection_points=injection_points,
            client=client,
            base_url=target,
        )
        # Escalate any confirmed probe findings into the main findings list
        for probe in sqli_probe_results:
            if probe.get("finding"):
                findings.append(probe["finding"])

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
