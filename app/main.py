"""Local VulnSight web application and API."""

import logging
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from starlette.requests import Request

from .database import clear_scans, get_scan, list_scans, save_scan
from .scanner.crawler import CrawlResult, PlaywrightUnavailable, crawl_page
from .scanner.engine import run_scan
from .scanner.http_client import SafeClient
from .scanner.script_injection import probe_xss_points
from .scanner.sql_injection import probe_injection_points, probe_time_based
from .scanner.target_validation import TargetError, validate_target

# Configure structured logging for probe operations so operators can audit
# exactly which field IDs, parameters and endpoints were tested.
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("vulnsight.api")

APP_DIR = Path(__file__).resolve().parent
app = FastAPI(
    title="VulnSight",
    description="Local, low-impact web security assessment for authorized targets",
    version="0.1.0",
)
app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")
templates = Jinja2Templates(directory=APP_DIR / "templates")


class ScanRequest(BaseModel):
    """Validated request for one authorized target assessment."""

    url: str = Field(min_length=1, max_length=2048)
    authorized: bool
    local_lab: bool = False
    path_checks: bool = True
    active_sqli: bool = False
    use_browser: bool = Field(
        default=False,
        description="Render the page with a headless Chromium browser (Playwright) "
                    "to capture JS-injected fields. Falls back to static HTML parser "
                    "if Playwright is not installed.",
    )


class ManualFieldDescriptor(BaseModel):
    """Optional structured descriptor for a manually added field.

    When the frontend sends manual fields (M-prefixed IDs) it may include
    full descriptors so the backend can build a correct injection point
    rather than synthesising one from just the parameter name.
    """

    field_id: str                   # M001, M002 …
    name: str                       # parameter name
    route: str = ""                 # target route supplied by user
    method: str = "GET"             # HTTP method
    action: str = ""                # form action / endpoint (defaults to route)
    input_type: str = "text"


class SqliProbeRequest(BaseModel):
    """Request to run targeted SQL injection probes on selected fields."""

    authorized: bool
    selected_field_ids: list[str] = Field(
        default_factory=list,
        description="Unique field IDs (F001, M002, …) of the fields to probe. "
                    "Takes priority over selected_params when both are provided.",
    )
    selected_params: list[str] = Field(
        default_factory=list,
        description="Positional match for M-prefixed IDs: parameter names for each M-ID.",
    )
    manual_fields: list[ManualFieldDescriptor] = Field(
        default_factory=list,
        description="Full descriptors for manually added fields (M-prefixed IDs). "
                    "When present, used instead of synthesising from selected_params.",
    )
    manual_values: dict[str, str] = Field(
        default_factory=dict,
        description="{field_id: literal_value} for Manual-mode fields. "
                    "These values are held constant across the whole run "
                    "(sibling field filling) while the target field is fuzzed.",
    )
    local_lab: bool = False
    time_based: bool = False


class XssProbeRequest(BaseModel):
    """Request to run targeted XSS reflection probes on selected URL parameters."""

    authorized: bool
    selected_field_ids: list[str] = Field(
        default_factory=list,
        description="Unique field IDs (F001, M002, …) of the fields to XSS-probe.",
    )
    selected_params: list[str] = Field(
        default_factory=list,
        description="Positional match for M-prefixed IDs: parameter names.",
    )
    manual_fields: list[ManualFieldDescriptor] = Field(
        default_factory=list,
        description="Full descriptors for manually added fields.",
    )
    manual_values: dict[str, str] = Field(
        default_factory=dict,
        description="{field_id: literal_value} for Manual-mode fields — held constant "
                    "during XSS probing while the target field receives payloads.",
    )
    local_lab: bool = False


class CrawlRequest(BaseModel):
    """Request to crawl a page for input fields using a headless browser."""

    url: str = Field(min_length=1, max_length=2048)
    authorized: bool
    local_lab: bool = False
    timeout_ms: int = Field(default=15000, ge=3000, le=60000)


def _enforce_scope(injection_points: list[dict], permitted_hostname: str) -> None:
    """Raise HTTPException(422) if any injection point targets a different hostname.

    This prevents probe requests from escaping the originally scanned scope,
    even if the scan record was tampered with or contained unexpected form actions.
    """
    for point in injection_points:
        location = point.get("location", "")
        if not location:
            continue
        if not (location.startswith("http://") or location.startswith("https://")):
            continue  # relative path — safe
        point_host = urlsplit(location).hostname or ""
        if point_host and point_host != permitted_hostname:
            log.warning(
                "Scope violation blocked: field_id=%s param=%s location=%s — "
                "expected hostname=%s, got %s",
                point.get("field_id", "?"), point.get("name", "?"),
                location, permitted_hostname, point_host,
            )
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Scope violation: field '{point.get('field_id', '?')}' targets "
                    f"{point_host!r} which is outside the authorized scope "
                    f"{permitted_hostname!r}."
                ),
            )



@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    """Render the dashboard and latest scan history."""
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"history": list_scans()},
    )


@app.get("/health")
def health() -> dict[str, str]:
    """Return a local process health response."""
    return {"status": "ok"}


@app.get("/api/scans")
def history() -> list[dict]:
    """Return recent scans in local history."""
    return list_scans()


@app.delete("/api/scans")
def clear_history() -> dict[str, bool]:
    """Delete all locally stored scan history."""
    clear_scans()
    return {"ok": True}


@app.post("/api/scans")
def create_scan(payload: ScanRequest) -> dict:
    """Validate authorization, run one bounded scan, and persist its result."""
    if not payload.authorized:
        raise HTTPException(
            status_code=400,
            detail="Confirm that you own or are authorized to assess this target.",
        )
    try:
        result = run_scan(
            payload.url,
            local_lab=payload.local_lab,
            path_checks=payload.path_checks,
            active_sqli=payload.active_sqli,
            use_browser=payload.use_browser,
        )
    except TargetError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    save_scan(result)
    return result


@app.post("/api/crawl")
def crawl_target(payload: CrawlRequest) -> dict:
    """Discover all input fields on a page using a headless browser (Playwright).

    This is a *discovery-only* endpoint — no payloads are injected.  Call it
    before a scan to preview the fields that will be available for testing.
    The returned ``fields`` list uses the same schema as ``injection_points``
    so it can be passed directly to the probe endpoints.

    Authorized use only: confirm you own or have permission to crawl this target.
    """
    if not payload.authorized:
        raise HTTPException(
            status_code=400,
            detail="Confirm authorization before crawling a target.",
        )
    try:
        target = validate_target(payload.url, local_lab=payload.local_lab)
    except TargetError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    try:
        result: CrawlResult = crawl_page(
            target,
            local_lab=payload.local_lab,
            timeout_ms=payload.timeout_ms,
        )
    except PlaywrightUnavailable:
        raise HTTPException(
            status_code=503,
            detail=(
                "Playwright is not installed. "
                "Run: pip install 'playwright>=1.49' && playwright install chromium"
            ),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Crawl failed: {type(exc).__name__}: {exc}",
        ) from exc

    return {
        "url": target,
        "page_title": result.page_title,
        "final_url": result.final_url,
        "field_count": len(result.fields),
        "fields": result.fields,
        "api_hints": result.api_hints,
        "errors": result.errors,
    }


@app.post("/api/scans/{scan_id}/sqli-probe")
def run_sqli_probe(scan_id: str, payload: SqliProbeRequest) -> dict:
    """Run targeted SQL injection probes on selected fields from a completed scan.

    Field selection uses *selected_field_ids* (e.g. ["F001", "M002"]) which map
    unambiguously to individual injection points. The legacy *selected_params*
    name-list is accepted as a fallback but cannot distinguish two fields with
    the same parameter name in different forms.

    Manual fields (not in the scan's injection_points) are synthesized from the
    *selected_field_ids* that start with 'M', using *selected_params* as the
    corresponding names (positional match by index).

    Returns:
        {
            "scan_id":            original scan identifier,
            "target":             the scanned URL base,
            "probed_field_ids":   list of field IDs that were probed,
            "probed_params":      list of param names (for display),
            "results":            list of probe result dicts,
            "time_based_results": list of time-based probe dicts,
        }
    """
    if not payload.authorized:
        raise HTTPException(
            status_code=400,
            detail="Confirm authorization before running targeted probes.",
        )

    scan = get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    if not payload.selected_field_ids and not payload.selected_params:
        raise HTTPException(
            status_code=422,
            detail="Select at least one field to probe.",
        )

    scanned_url: str = scan.get("scanned_url") or scan.get("target", "")
    if not scanned_url:
        raise HTTPException(status_code=422, detail="Scan has no recorded URL.")

    permitted_hostname = scan.get("permitted_scope") or urlsplit(scanned_url).hostname or ""

    base_parts = urlsplit(scanned_url)
    base_location = f"{base_parts.scheme}://{base_parts.netloc}{base_parts.path}"

    # Start with the injection_points stored in the scan result.
    injection_points: list[dict] = list(scan.get("injection_points", []))
    detected_field_ids = {p.get("field_id", "") for p in injection_points}
    detected_names = {p["name"] for p in injection_points}

    # Build a lookup map from manual_fields descriptors (preferred over positional selected_params)
    manual_desc_map: dict[str, dict] = {}
    for mfd in (payload.manual_fields or []):
        action_url = mfd.action or mfd.route or base_location
        # Resolve relative action to absolute
        if action_url and not (action_url.startswith("http://") or action_url.startswith("https://")):
            action_url = f"{base_parts.scheme}://{base_parts.netloc}{action_url if action_url.startswith('/') else '/' + action_url}"
        manual_desc_map[mfd.field_id] = {
            "field_id": mfd.field_id,
            "source": "Manual entry",
            "name": mfd.name,
            "element_id": "",
            "form_id": "",
            "form_index": 0,
            "input_type": mfd.input_type or "text",
            "location": action_url or base_location,
            "method": (mfd.method or "GET").upper(),
            "risk": "Medium",
            "note": f"Manual field '{mfd.field_id}': parameter '{mfd.name}' via {mfd.method} to {action_url}.",
        }

    # Synthesize injection points for M-prefixed IDs not in the detected set
    if payload.selected_field_ids:
        # Preferred path: field_id-based selection
        m_ids_ordered = [f for f in payload.selected_field_ids if f.startswith("M")]
        for m_index, fid in enumerate(m_ids_ordered):
            if fid in detected_field_ids:
                continue  # already in scan results — no synthesis needed

            if fid in manual_desc_map:
                # Use the full descriptor provided by the frontend
                point = manual_desc_map[fid]
            else:
                # Fallback: build from positional selected_params name
                custom_name = (
                    payload.selected_params[m_index]
                    if m_index < len(payload.selected_params)
                    else fid
                )
                point = {
                    "field_id": fid,
                    "source": "URL parameter",
                    "name": custom_name,
                    "element_id": "",
                    "form_id": "",
                    "form_index": 0,
                    "input_type": "url-param",
                    "location": base_location,
                    "method": "GET",
                    "risk": "Medium",
                    "note": f"Manual field '{fid}': parameter '{custom_name}' entered by operator.",
                }
            injection_points.append(point)
            detected_field_ids.add(fid)
    else:
        # Legacy path: name-based selection — synthesize for unrecognized names
        legacy_counter = sum(1 for fid in detected_field_ids if fid.startswith("M"))
        for custom_name in payload.selected_params:
            if custom_name not in detected_names:
                legacy_counter += 1
                fid = f"M{legacy_counter:03d}"
                injection_points.append(
                    {
                        "field_id": fid,
                        "source": "URL parameter",
                        "name": custom_name,
                        "element_id": "",
                        "form_id": "",
                        "form_index": 0,
                        "input_type": "url-param",
                        "location": base_location,
                        "method": "GET",
                        "risk": "Medium",
                        "note": f"Custom parameter '{custom_name}' entered manually by operator.",
                    }
                )

    # Enforce scope: all injection point locations must be on the permitted hostname
    _enforce_scope(injection_points, permitted_hostname)

    # Determine effective selection filter — always prefer field_id-based selection
    effective_field_ids = payload.selected_field_ids if payload.selected_field_ids else None
    effective_names = payload.selected_params if not effective_field_ids else None

    # Audit log: show EXACTLY which field IDs will be tested
    will_test = [
        f"{p.get('field_id','?')}({p['name']})"
        for p in injection_points
        if effective_field_ids is None or p.get('field_id','') in effective_field_ids
    ]
    log.info(
        "sqli-probe START: scan_id=%s permitted=%s testing=[%s] field_ids=%s",
        scan_id, permitted_hostname,
        ', '.join(will_test),
        payload.selected_field_ids or '(name-based)',
    )

    local_lab = payload.local_lab
    try:
        client = SafeClient(local_lab=local_lab)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Could not create HTTP client: {exc}") from exc

    try:
        results = probe_injection_points(
            injection_points=injection_points,
            client=client,
            base_url=scanned_url,
            selected_names=effective_names,
            selected_field_ids=effective_field_ids,
            manual_values=payload.manual_values or None,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"Probe failed: {type(exc).__name__}: {exc}"
        ) from exc

    # Optional: time-based blind SQLi probing
    time_based_results: list[dict] = []
    if payload.time_based and injection_points:
        try:
            time_based_results = probe_time_based(
                injection_points=injection_points,
                client=client,
                base_url=scanned_url,
                selected_names=effective_names,
                selected_field_ids=effective_field_ids,
                manual_values=payload.manual_values or None,
            )
        except Exception as exc:
            # Non-fatal — still return error-based results
            time_based_results = [
                {
                    "point": None,
                    "payload": "",
                    "status": "error",
                    "detail": f"Time-based probe failed: {type(exc).__name__}: {exc}",
                    "timing": None,
                    "finding": None,
                }
            ]

    def _serialise(result_list: list[dict]) -> list[dict]:
        """Convert Finding objects to dicts for JSON serialisation."""
        out: list[dict] = []
        for r in result_list:
            entry = {k: v for k, v in r.items() if k != "finding"}
            f = r.get("finding")
            entry["finding"] = f.to_dict() if f is not None else None
            out.append(entry)
        return out

    return {
        "scan_id": scan_id,
        "target": scanned_url,
        "probed_field_ids": payload.selected_field_ids,
        "probed_params": payload.selected_params,
        "results": _serialise(results),
        "time_based_results": _serialise(time_based_results),
    }


@app.post("/api/scans/{scan_id}/xss-probe")
def run_xss_probe(scan_id: str, payload: XssProbeRequest) -> dict:
    """Run targeted XSS reflection probes on selected fields from a completed scan.

    Uses *selected_field_ids* for unique-field disambiguation, with
    *selected_params* as a legacy fallback.

    Returns:
        {
            "scan_id":            original scan identifier,
            "target":             the scanned URL base,
            "probed_field_ids":   list of field IDs that were probed,
            "probed_params":      list of param names (for display),
            "results":            list of XSS probe result dicts,
        }
    """
    if not payload.authorized:
        raise HTTPException(
            status_code=400,
            detail="Confirm authorization before running targeted XSS probes.",
        )

    scan = get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found.")

    if not payload.selected_field_ids and not payload.selected_params:
        raise HTTPException(
            status_code=422,
            detail="Select at least one field to XSS-probe.",
        )

    scanned_url: str = scan.get("scanned_url") or scan.get("target", "")
    if not scanned_url:
        raise HTTPException(status_code=422, detail="Scan has no recorded URL.")

    permitted_hostname = scan.get("permitted_scope") or urlsplit(scanned_url).hostname or ""

    base_parts = urlsplit(scanned_url)
    base_location = f"{base_parts.scheme}://{base_parts.netloc}{base_parts.path}"

    xss_points: list[dict] = list(scan.get("injection_points", []))
    detected_field_ids = {p.get("field_id", "") for p in xss_points}
    detected_names = {p["name"] for p in xss_points}

    # Build a lookup map from manual_fields descriptors
    manual_desc_map: dict[str, dict] = {}
    for mfd in (payload.manual_fields or []):
        action_url = mfd.action or mfd.route or base_location
        if action_url and not (action_url.startswith("http://") or action_url.startswith("https://")):
            action_url = f"{base_parts.scheme}://{base_parts.netloc}{action_url if action_url.startswith('/') else '/' + action_url}"
        manual_desc_map[mfd.field_id] = {
            "field_id": mfd.field_id,
            "source": "Manual entry",
            "name": mfd.name,
            "element_id": "",
            "form_id": "",
            "form_index": 0,
            "input_type": mfd.input_type or "text",
            "location": action_url or base_location,
            "method": (mfd.method or "GET").upper(),
            "risk": "Medium",
            "note": f"Manual XSS field '{mfd.field_id}': parameter '{mfd.name}' via {mfd.method} to {action_url}.",
        }

    # Synthesize injection points for M-prefixed IDs not in the detected set
    if payload.selected_field_ids:
        m_ids_ordered = [f for f in payload.selected_field_ids if f.startswith("M")]
        for m_index, fid in enumerate(m_ids_ordered):
            if fid in detected_field_ids:
                continue
            if fid in manual_desc_map:
                point = manual_desc_map[fid]
            else:
                custom_name = (
                    payload.selected_params[m_index]
                    if m_index < len(payload.selected_params)
                    else fid
                )
                point = {
                    "field_id": fid,
                    "source": "URL parameter",
                    "name": custom_name,
                    "element_id": "",
                    "form_id": "",
                    "form_index": 0,
                    "input_type": "url-param",
                    "location": base_location,
                    "method": "GET",
                    "risk": "Medium",
                    "note": f"Manual XSS field '{fid}': parameter '{custom_name}' entered by operator.",
                }
            xss_points.append(point)
            detected_field_ids.add(fid)
    else:
        legacy_counter = sum(1 for fid in detected_field_ids if fid.startswith("M"))
        for custom_name in payload.selected_params:
            if custom_name not in detected_names:
                legacy_counter += 1
                fid = f"M{legacy_counter:03d}"
                xss_points.append(
                    {
                        "field_id": fid,
                        "source": "URL parameter",
                        "name": custom_name,
                        "element_id": "",
                        "form_id": "",
                        "form_index": 0,
                        "input_type": "url-param",
                        "location": base_location,
                        "method": "GET",
                        "risk": "Medium",
                        "note": f"Custom XSS parameter '{custom_name}' entered manually by operator.",
                    }
                )

    _enforce_scope(xss_points, permitted_hostname)

    # Determine effective selection filter
    effective_field_ids = payload.selected_field_ids if payload.selected_field_ids else None
    effective_names = payload.selected_params if not effective_field_ids else None

    # Audit log: show EXACTLY which field IDs will be XSS-tested
    will_test = [
        f"{p.get('field_id','?')}({p['name']})"
        for p in xss_points
        if effective_field_ids is None or p.get('field_id','') in effective_field_ids
    ]
    log.info(
        "xss-probe START: scan_id=%s permitted=%s testing=[%s] field_ids=%s",
        scan_id, permitted_hostname,
        ', '.join(will_test),
        payload.selected_field_ids or '(name-based)',
    )

    local_lab = payload.local_lab
    try:
        client = SafeClient(local_lab=local_lab)
    except Exception as exc:
        raise HTTPException(
            status_code=422, detail=f"Could not create HTTP client: {exc}"
        ) from exc

    try:
        results = probe_xss_points(
            xss_points=xss_points,
            client=client,
            base_url=scanned_url,
            selected_names=effective_names,
            selected_field_ids=effective_field_ids,
            manual_values=payload.manual_values or None,
        )

    except Exception as exc:
        raise HTTPException(
            status_code=500, detail=f"XSS probe failed: {type(exc).__name__}: {exc}"
        ) from exc

    def _serialise(result_list: list[dict]) -> list[dict]:
        """Convert Finding objects to dicts for JSON serialisation."""
        out: list[dict] = []
        for r in result_list:
            entry = {k: v for k, v in r.items() if k != "finding"}
            f = r.get("finding")
            entry["finding"] = f.to_dict() if f is not None else None
            out.append(entry)
        return out

    return {
        "scan_id": scan_id,
        "target": scanned_url,
        "probed_field_ids": payload.selected_field_ids,
        "probed_params": payload.selected_params,
        "results": _serialise(results),
    }


@app.get("/api/scans/{scan_id}")
def scan_details(scan_id: str) -> dict:
    """Return one scan result or a 404 response."""
    result = get_scan(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return result


@app.get("/api/scans/{scan_id}/report.json")
def report_json(scan_id: str) -> JSONResponse:
    """Download one scan result as JSON."""
    result = get_scan(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    headers = {"Content-Disposition": f'attachment; filename="vulnsight-{scan_id}.json"'}
    return JSONResponse(result, headers=headers)


@app.get("/api/scans/{scan_id}/report.html", response_class=HTMLResponse)
def report_html(scan_id: str, request: Request) -> HTMLResponse:
    """Render one escaped, printable HTML report."""
    result = get_scan(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return templates.TemplateResponse(
        request=request,
        name="report.html",
        context={"report": result},
    )
