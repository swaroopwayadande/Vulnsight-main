"""Passive SQL injection exposure indicators from response body analysis.

This module does NOT send any payloads or attempt exploitation.
It inspects the response body for patterns that suggest the application
is leaking database error messages or stack traces, which often indicates
SQL injection susceptibility.

It also provides find_injection_points() to surface form fields and URL
parameters that are candidate locations for manual SQL injection testing.
"""

from __future__ import annotations

import html.parser
import re
from urllib.parse import parse_qs, urlsplit

from ..core import response_analyzer as _response_analyzer
from ..core.response_analyzer import (
    ResponseSnapshot,
    assess_time_delay,
    detect_boolean_based,
    detect_union_based,
    find_new_error,
)
from ..core.scan_control import is_stop_requested, reset_stop
from .findings import Finding

# DB error fingerprints and severity ranking now live in app.core.response_analyzer
# and are re-exported here so existing scanner internals keep working.
_SQL_ERROR_PATTERNS = _response_analyzer._SQL_ERROR_PATTERNS
_COMPILED = _response_analyzer._COMPILED
_SEV_RANK = _response_analyzer._SEVERITY_RANK

# ---------------------------------------------------------------------------
# Injection point detection
# ---------------------------------------------------------------------------

# Input types that typically feed into backend queries
_HIGH_RISK_INPUT_TYPES = {
    "text",
    "search",
    "email",
    "number",
    "tel",
    "url",
    "password",
    "hidden",
    "textarea",
}

# Parameter names that commonly map to database lookups
_HIGH_RISK_PARAM_NAMES = re.compile(
    r"""^(?:id|user(?:name|_id)?|uid|pid|product|item|cat(?:egory)?|
    search|q|query|keyword|page|limit|offset|sort|order|filter|
    name|email|login|pass(?:word)?|token|ref|from|to|date|
    start|end|type|status|role|group|tag|slug|sku|code|key|hash|
    account|profile|customer|invoice|order|report|view|mode|
    lang|locale|currency|price|amount|qty|quantity)$""",
    re.VERBOSE | re.IGNORECASE,
)


class _FormParser(html.parser.HTMLParser):
    """Collect form actions and their input fields, capturing all identity attributes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.forms: list[dict] = []
        self._current_form: dict | None = None
        self._form_index: int = 0  # sequential index for forms without an id

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = dict(attrs)
        tag = tag.lower()

        if tag == "form":
            self._form_index += 1
            form_id = attr.get("id", "").strip() or f"form-{self._form_index}"
            self._current_form = {
                "action": attr.get("action", ""),
                "method": (attr.get("method") or "GET").upper(),
                "form_id": form_id,
                "form_index": self._form_index,
                "inputs": [],
            }
            self.forms.append(self._current_form)

        elif tag in ("input", "textarea", "select") and self._current_form is not None:
            name = attr.get("name", "").strip()
            if not name:
                return
            itype = (attr.get("type") or "text").lower()
            placeholder = attr.get("placeholder", "")
            element_id = attr.get("id", "").strip()
            self._current_form["inputs"].append(
                {
                    "tag": tag,
                    "name": name,
                    "type": itype,
                    "placeholder": placeholder,
                    "element_id": element_id,
                }
            )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current_form = None


def find_injection_points(body: bytes, url: str) -> list[dict]:
    """Parse the page and URL to find candidate SQL injection testing points.

    Every returned point has a unique ``field_id`` ("F001", "F002", …) that
    persists with the scan result and is used to identify exactly which field
    to probe later.  Two inputs with the same ``name`` but different forms will
    always receive different ``field_id`` values.

    Returns a list of dicts, each representing one testable location:
        {
            "field_id":    unique identifier, e.g. "F001",
            "source":      "URL parameter" | "Form field" | "Form field (hidden)",
            "name":        parameter or field name,
            "element_id":  HTML element id attribute (may be empty),
            "form_id":     parent form id attribute or "form-N" (empty for URL params),
            "form_index":  sequential form number (0 for URL params),
            "input_type":  HTML input type ("text", "password", etc.),
            "location":    URL or form action path,
            "method":      "GET" | "POST",
            "risk":        "High" | "Medium" | "Low",
            "note":        human-readable explanation,
        }
    """
    points: list[dict] = []
    _field_counter = 0

    def _next_field_id() -> str:
        nonlocal _field_counter
        _field_counter += 1
        return f"F{_field_counter:03d}"

    # ------------------------------------------------------------------
    # 1. URL query parameters
    # ------------------------------------------------------------------
    parts = urlsplit(url)
    base_location = f"{parts.scheme}://{parts.netloc}{parts.path}"
    if parts.query:
        params = parse_qs(parts.query, keep_blank_values=True)
        for param_name in params:
            risk = "High" if _HIGH_RISK_PARAM_NAMES.match(param_name) else "Medium"
            points.append(
                {
                    "field_id": _next_field_id(),
                    "source": "URL parameter",
                    "name": param_name,
                    "element_id": "",
                    "form_id": "",
                    "form_index": 0,
                    "input_type": "url-param",
                    "location": base_location,
                    "method": "GET",
                    "risk": risk,
                    "note": (
                        f"Query string parameter ?{param_name}=... "
                        "Try appending ' or 1=1-- to test for SQL injection."
                        if risk == "High"
                        else f"Query parameter ?{param_name}=... (less common target — verify manually)."
                    ),
                }
            )

    # ------------------------------------------------------------------
    # 2. HTML form inputs
    # ------------------------------------------------------------------
    try:
        text = body[:65536].decode("utf-8", errors="replace")
    except Exception:
        return points

    parser = _FormParser()
    try:
        parser.feed(text)
    except Exception:
        pass

    for form in parser.forms:
        raw_action = form["action"] or parts.path or "/"
        # Resolve relative action URLs against the scanned page URL
        if raw_action.startswith("http://") or raw_action.startswith("https://"):
            action_url = raw_action
        elif raw_action.startswith("/"):
            action_url = f"{parts.scheme}://{parts.netloc}{raw_action}"
        else:
            # relative path — resolve against current page path
            base_path = parts.path.rsplit("/", 1)[0] if "/" in parts.path else ""
            action_url = f"{parts.scheme}://{parts.netloc}{base_path}/{raw_action}"

        method = form["method"]
        form_id = form["form_id"]
        form_index = form["form_index"]

        for inp in form["inputs"]:
            name = inp["name"]
            itype = inp["type"]
            if itype in ("submit", "button", "image", "reset", "file", "checkbox", "radio"):
                continue
            is_hidden = itype == "hidden"
            is_high_risk_name = bool(_HIGH_RISK_PARAM_NAMES.match(name))
            is_high_risk_type = itype in _HIGH_RISK_INPUT_TYPES

            if is_high_risk_name and is_high_risk_type:
                risk = "High"
            elif is_high_risk_name or is_high_risk_type:
                risk = "Medium"
            else:
                risk = "Low"

            source = "Form field (hidden)" if is_hidden else "Form field"
            points.append(
                {
                    "field_id": _next_field_id(),
                    "source": source,
                    "name": name,
                    "element_id": inp.get("element_id", ""),
                    "form_id": form_id,
                    "form_index": form_index,
                    "input_type": itype,
                    "location": action_url,
                    "method": method,
                    "risk": risk,
                    "note": (
                        f'{method} field "{name}" in form "{form_id}" → {action_url}. '
                        + (
                            "High-value target: name matches common DB lookup parameters."
                            if is_high_risk_name
                            else "Standard input — test with a single quote to observe errors."
                        )
                    ),
                }
            )

    # Sort: High first, then Medium, then Low; stable within group
    _rank = {"High": 0, "Medium": 1, "Low": 2}
    points.sort(key=lambda p: _rank.get(p["risk"], 3))
    return points


# ---------------------------------------------------------------------------
# Known DB error fingerprints (case-insensitive patterns) — owned by
# app.core.response_analyzer.py and re-exported here for scanner compatibility.
# ---------------------------------------------------------------------------

# Severity order for picking the worst match
_SEV_RANK = _response_analyzer._SEVERITY_RANK


def _body_text(body: bytes) -> str:
    """Decode up to 64 KiB of response body for pattern matching."""
    try:
        return body[:65536].decode("utf-8", errors="replace")
    except Exception:
        return ""


def check_sql_injection(body: bytes, content_type: str = "") -> list[Finding]:
    """Return findings if the response body leaks SQL error messages.

    Patterns are matched case-insensitively. Only the worst-severity
    match group is reported to avoid duplicate noise.
    """
    text = _body_text(body)
    if not text:
        return []

    matched: list[tuple[str, str]] = []  # (label, severity)
    for pattern, label, sev in _COMPILED:
        if pattern.search(text):
            matched.append((label, sev))

    if not matched:
        return []

    # Pick the highest severity seen
    best_sev = max(matched, key=lambda m: _SEV_RANK.get(m[1], 0))[1]
    labels = sorted({m[0] for m in matched})
    label_str = ", ".join(labels)

    # Extract a short evidence snippet (first ~120 chars around a match)
    snippet = ""
    for pattern, _, _ in _COMPILED:
        m = pattern.search(text)
        if m:
            start = max(0, m.start() - 30)
            end = min(len(text), m.end() + 90)
            raw = text[start:end].replace("\n", " ").replace("\r", " ").strip()
            snippet = raw[:200]
            break

    return [
        Finding(
            id="vuln.sql-injection-exposure",
            title="SQL error message exposed in response",
            category="SQL Injection",
            severity=best_sev,  # type: ignore[arg-type]
            rationale=(
                "The response body contains patterns matching known database "
                "error messages or stack traces. Applications that surface raw "
                "database errors often have unvalidated SQL query construction "
                "and may be vulnerable to SQL injection."
            ),
            evidence=(
                f'Matched DB signatures: {label_str}. Snippet: "{snippet}"'
                if snippet
                else f"Matched: {label_str}."
            ),
            impact=(
                "SQL injection can allow an attacker to read, modify, or delete "
                "database contents, bypass authentication, or execute OS commands "
                "depending on the database configuration."
            ),
            remediation=(
                "Use parameterized queries or prepared statements exclusively. "
                "Suppress database error details in production responses. "
                "Apply the principle of least privilege to database accounts."
            ),
            confidence="Medium",
            limitations=(
                "Pattern match on response text only — no payload was sent. "
                "False positives are possible (e.g. documentation pages, error logs "
                "rendered as HTML). Manual validation is required."
            ),
        )
    ]


# ---------------------------------------------------------------------------
# Active probe — sends bounded, non-destructive payloads to candidate points
# ---------------------------------------------------------------------------

# Safe detection payloads: each triggers a parse/syntax error in common DBs
# without modifying data.  We use always-false conditions and quote-break probes
# only — never UPDATE/INSERT/DROP/SLEEP variants.
_PROBE_PAYLOADS: list[tuple[str, str]] = [
    # (payload_value, description)
    ("'", "single-quote break"),
    ("''", "escaped-quote probe"),
    ("1 AND 1=2--", "boolean false (numeric context)"),
    ("1' AND '1'='2", "boolean false (string context)"),
    ("\\", "backslash escape probe"),
]

# Hard ceiling for dashboard probes. The full payload library is a research
# corpus (thousands of entries); sending all of it from the browser makes the
# dashboard appear to hang. Small, safe batches keep probing interactive.
MAX_PROBE_PAYLOADS = 5


def _contains_new_sql_error(original_text: str, probe_text: str) -> tuple[bool, str]:
    """Return (triggered, snippet) — True when the probe response contains a new SQL error."""
    return find_new_error(original_text, probe_text)


def _build_coparams(
    all_points: list[dict],
    target_field_id: str,
    payload_value: str,
    manual_values: dict[str, str] | None,
    default_fill: str = "test",
) -> dict:
    """Build a complete {name: value} dict for a form submission.

    For the target field: injects *payload_value*.
    For other form fields that share the same form_id/location:
      - If their field_id is in *manual_values*: use the literal.
      - Otherwise: use a sensible default (*default_fill* or the field's own
        ``default_value`` if present).
    """
    params: dict[str, str] = {}
    target_point = next((p for p in all_points if p.get("field_id") == target_field_id), None)
    if target_point is None:
        return {target_field_id: payload_value}

    # Collect co-located fields (same form action + method)
    t_loc = target_point.get("location", "")
    t_method = target_point.get("method", "GET").upper()

    for p in all_points:
        if p.get("location") != t_loc or p.get("method", "GET").upper() != t_method:
            continue
        fid = p.get("field_id", "")
        name = p.get("name", "")
        if not name:
            continue
        if fid == target_field_id:
            params[name] = payload_value
        elif manual_values and fid in manual_values:
            params[name] = manual_values[fid]
        else:
            params[name] = p.get("default_value") or default_fill
    return params


def _resolve_probe_payloads(
    *,
    categories: list[str] | None,
    vulnerability_type: str,
    fallback: list[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Resolve probe payloads through the dynamic payload manager.

    Uses explicitly requested categories when supplied, otherwise loads every
    payload registered for the vulnerability type, and finally falls back to the
    built-in safe probe list so existing behaviour is preserved.
    """
    from ..core.payload_manager import load_payloads_by_category, load_payloads_by_type

    try:
        if categories:
            selected: list[tuple[str, str]] = []
            seen: set[str] = set()
            for category in categories:
                for payload in load_payloads_by_category(
                    str(category), vulnerability_type=vulnerability_type
                ):
                    if payload.payload in seen:
                        continue
                    seen.add(payload.payload)
                    selected.append((payload.payload, f"{vulnerability_type}:{category}"))
            if selected:
                return selected[:MAX_PROBE_PAYLOADS]
        managed = load_payloads_by_type(vulnerability_type)
        if managed:
            return [(p.payload, f"{p.vulnerability}:{p.category}") for p in managed][:MAX_PROBE_PAYLOADS]
    except Exception:
        pass
    return list(fallback)[:MAX_PROBE_PAYLOADS]


def probe_injection_points(
    injection_points: list[dict],
    client: object,
    base_url: str,
    selected_names: list[str] | None = None,
    selected_field_ids: list[str] | None = None,
    manual_values: dict[str, str] | None = None,
    payloads: list[tuple[str, str]] | None = None,
    categories: list[str] | None = None,
    vulnerability_type: str = "sqli",
) -> list[dict]:
    """Send bounded, non-destructive probes to candidate injection points.

    Returns a list of probe result dicts:
        {
            "point":    the injection_point dict that was tested,
            "payload":  the payload string sent,
            "status":   "triggered" | "no-change" | "error" | "skipped" | "not-selected",
            "detail":   human-readable summary,
            "finding":  Finding | None  (set when a SQL error was triggered),
        }

    Field selection is controlled by *selected_field_ids* (preferred) or
    *selected_names* (legacy fallback).  When *selected_field_ids* is provided
    (non-None), only injection points whose ``field_id`` is in that list are
    actively probed — this is the correct way to distinguish two inputs that
    share the same parameter name but belong to different forms.

    When only *selected_names* is provided (backward compat), points are
    filtered by ``name`` membership — this will probe ALL matching names.

    When *categories* is provided the probe payloads are resolved from the
    dynamic payload manager (``app/core/payload_manager.py``) for the given
    vulnerability type; individual categories such as ``error_based`` can be
    enabled/disabled per scan.  When *payloads* is provided it is used directly.
    When neither is provided the built-in safe probe list is used.

    All non-selected points still appear in results with
    ``status = "not-selected"`` so the UI can display them in context.

    Every resolved payload is sent for every selected field — there are no
    per-field caps or throttling.  A stop request is still honoured between
    requests, and all triggered payloads are reported.

    - GET URL-parameter points are probed directly.
    - POST form-field points are probed via POST form submission.
    """
    import logging
    import time
    from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

    log = logging.getLogger("vulnsight.sqli_probe")
    results: list[dict] = []
    reset_stop()

    def _stop_check() -> bool:
        """Honour an operator stop request between probes."""
        return is_stop_requested()

    if payloads is None:
        payloads = _resolve_probe_payloads(
            categories=categories,
            vulnerability_type=vulnerability_type,
            fallback=_PROBE_PAYLOADS,
        )

    # Fetch baseline response text for comparison
    try:
        _t0 = time.monotonic()
        baseline = client.get(base_url)  # type: ignore[attr-defined]
        baseline_time_ms = (time.monotonic() - _t0) * 1000
        baseline_text = _body_text(baseline.content)
        baseline_status = baseline.status_code
        baseline_length = len(baseline.content)
        baseline_snapshot = ResponseSnapshot.from_response(baseline, elapsed_ms=baseline_time_ms)
    except Exception as exc:
        return [
            {
                "point": None,
                "payload": "",
                "status": "error",
                "detail": f"Baseline request failed: {type(exc).__name__}",
                "finding": None,
            }
        ]

    # Build lookup sets for field selection.
    # selected_field_ids takes priority over selected_names (legacy).
    _id_filter: set[str] | None = (
        set(selected_field_ids) if selected_field_ids is not None else None
    )
    _name_filter: set[str] | None = (
        set(selected_names) if (selected_names is not None and _id_filter is None) else None
    )

    def _is_selected(point: dict) -> bool:
        """Return True if this point was explicitly selected by the operator."""
        if _id_filter is not None:
            return point.get("field_id", "") in _id_filter
        if _name_filter is not None:
            return point["name"] in _name_filter
        return True  # no filter = probe everything

    def _timed(fn, *args, **kwargs):
        """Invoke a scanner request helper and return (response, elapsed_ms)."""
        start = time.monotonic()
        resp = fn(*args, **kwargs)
        return resp, (time.monotonic() - start) * 1000

    _post_baselines: dict[tuple, dict] = {}

    def _baseline_for_post(point: dict) -> dict:
        """Capture one clean POST baseline per endpoint for form-field probes.

        Comparing a POST response against a GET baseline produces false
        positives, so POST fields get their own baseline with sibling fields
        filled from defaults / manual constants and the target field empty.
        """
        key = (point.get("location", ""), point.get("method", "GET").upper())
        if key in _post_baselines:
            return _post_baselines[key]
        snapshot: dict = {
            "text": baseline_text,
            "status": baseline_status,
            "length": baseline_length,
            "time": baseline_time_ms,
            "response_snapshot": baseline_snapshot,
        }
        try:
            loc_parts = urlsplit(
                point["location"] if str(point.get("location", "")).startswith("http") else base_url
            )
            post_url = urlunsplit((loc_parts.scheme, loc_parts.netloc, loc_parts.path, "", ""))
            form_data = _build_coparams(
                injection_points, point.get("field_id", ""), "", manual_values
            )
            start = time.monotonic()
            response = client.post(post_url, data=form_data)  # type: ignore[attr-defined]
            elapsed = (time.monotonic() - start) * 1000
            snapshot = {
                "text": _body_text(response.content),
                "status": response.status_code,
                "length": len(response.content),
                "time": elapsed,
                "response_snapshot": ResponseSnapshot.from_response(response, elapsed_ms=elapsed),
            }
        except Exception as exc:
            snapshot["error"] = f"{type(exc).__name__}: {exc}"
        _post_baselines[key] = snapshot
        return snapshot

    for point in injection_points:
        if is_stop_requested():
            break

        param_name = point["name"]
        field_id = point.get("field_id", "?")
        location = point["location"]
        method = point.get("method", "GET").upper()

        # Honour the user's field selection; skip non-selected fields
        if not _is_selected(point):
            log.debug(
                "field_id=%s param=%s — not selected, skipping",
                field_id,
                param_name,
            )
            results.append(
                {
                    "point": point,
                    "payload": "",
                    "status": "not-selected",
                    "detail": "Not selected for probing.",
                    "finding": None,
                }
            )
            continue

        # Use a method-matched baseline for POST form fields.
        if method == "POST":
            post_baseline = _baseline_for_post(point)
            if "error" not in post_baseline:
                baseline_text = post_baseline["text"]
                baseline_status = post_baseline["status"]
                baseline_length = post_baseline["length"]
                baseline_time_ms = post_baseline["time"]
                baseline_snapshot = post_baseline["response_snapshot"]

        log.info(
            "Testing field_id=%s param=%s endpoint=%s %s",
            field_id,
            param_name,
            method,
            location,
        )

        for payload_value, payload_desc in payloads:
            if _stop_check():
                break

            try:
                if method != "POST":
                    # GET probe: inject payload + hold sibling fields constant
                    loc_parts = urlsplit(location if location.startswith("http") else base_url)
                    existing_qs = parse_qs(loc_parts.query, keep_blank_values=True)
                    # Apply manual/default values for co-located params
                    co = _build_coparams(injection_points, field_id, payload_value, manual_values)
                    for k, v in co.items():
                        existing_qs[k] = [v]
                    new_qs = urlencode(existing_qs, doseq=True)
                    probe_url = urlunsplit(
                        (loc_parts.scheme, loc_parts.netloc, loc_parts.path, new_qs, "")
                    )
                    request_summary = f"GET {probe_url[:200]}"
                    resp, test_time_ms = _timed(client.get, probe_url)
                else:
                    # POST probe: submit a form body with payload + sibling constants
                    loc_parts = urlsplit(location if location.startswith("http") else base_url)
                    post_url = urlunsplit(
                        (loc_parts.scheme, loc_parts.netloc, loc_parts.path, "", "")
                    )
                    form_data = _build_coparams(
                        injection_points, field_id, payload_value, manual_values
                    )
                    request_summary = f"POST {post_url[:200]} body={list(form_data.keys())}"
                    if hasattr(client, "post"):
                        resp, test_time_ms = _timed(lambda: client.post(post_url, data=form_data))  # type: ignore[attr-defined]
                    else:
                        # Fallback: append as GET param if POST not supported
                        new_qs = urlencode(form_data, doseq=False)
                        probe_url = urlunsplit(
                            (loc_parts.scheme, loc_parts.netloc, loc_parts.path, new_qs, "")
                        )
                        request_summary = f"GET {probe_url[:200]} (POST fallback)"
                        resp, test_time_ms = _timed(client.get, probe_url)

                probe_text = _body_text(resp.content)

                triggered, snippet = _contains_new_sql_error(baseline_text, probe_text)
                status_changed = resp.status_code != baseline_status

                if triggered:
                    log.warning(
                        "TRIGGERED field_id=%s param=%s payload=%r endpoint=%s %s",
                        field_id,
                        param_name,
                        payload_value,
                        method,
                        location,
                    )
                    finding = Finding(
                        id="vuln.sql-injection-active-probe",
                        title=f"SQL error triggered by active probe on parameter '{param_name}'",
                        category="SQL Injection",
                        severity="High",
                        rationale=(
                            f"Sending payload '{payload_value}' to field '{field_id}' "
                            f"(parameter '{param_name}', {method} {location}) caused a new "
                            f"SQL error pattern to appear in the response that was absent "
                            "in the baseline. This strongly indicates the parameter is "
                            "passed unsanitised into a SQL query."
                        ),
                        evidence=(
                            f"Field: {field_id}. Payload: {payload_value!r}. New error pattern: {snippet}"
                        ),
                        impact=(
                            "An attacker may be able to read, modify, or delete database "
                            "contents, bypass authentication, or escalate privileges."
                        ),
                        remediation=(
                            "Replace string interpolation with parameterised queries or "
                            "prepared statements. Suppress raw database error output in "
                            "production responses."
                        ),
                        confidence="High",
                        status="Needs Verification",
                        vulnerability="SQL Injection",
                        parameter=param_name,
                        method=method,
                        url=location,
                        payload=payload_value,
                        baseline_status=baseline_status,
                        test_status=resp.status_code,
                        baseline_length=baseline_length,
                        test_length=len(resp.content),
                        baseline_time=baseline_time_ms,
                        test_time=test_time_ms,
                        technique="Error-based SQL injection",
                        manual_verification=(
                            "Reproduce the request in a proxy, confirm the new database "
                            "error is caused by the injected parameter, and validate the "
                            "parameter is passed into a parameterised query."
                        ),
                        limitations=(
                            "Active probe — one specific payload triggered an error. "
                            "Confirm with a security professional before reporting as "
                            "confirmed exploitation."
                        ),
                    )
                    results.append(
                        {
                            "point": point,
                            "payload": payload_value,
                            "status": "triggered",
                            "detail": f"[{field_id}] SQL error triggered by payload '{payload_value}': {snippet}",
                            "request_summary": request_summary,
                            "response_status": resp.status_code,
                            "response_snippet": probe_text[:300],
                            "finding": finding,
                        }
                    )
                else:
                    detail = f"[{field_id}] No new SQL error (payload: '{payload_value}')"
                    if status_changed:
                        detail += f"; status changed {baseline_status}→{resp.status_code}"

                    # Union-based detection (manual verification only) runs on
                    # union_based payloads when no new SQL error was observed.
                    union_detection = None
                    if "union_based" in str(payload_desc):
                        union_detection = detect_union_based(
                            baseline_snapshot,
                            ResponseSnapshot.from_response(resp, elapsed_ms=test_time_ms),
                            payload_value,
                        )
                    if union_detection:
                        union_finding = Finding(
                            id="vuln.sql-injection-union-indicator",
                            title=f"Possible union-based SQL injection on parameter '{param_name}'",
                            category="SQL Injection",
                            severity="Medium",
                            rationale=(
                                f"The union-based payload '{payload_value}' changed the "
                                "response structure and introduced new data-like content "
                                "absent from the baseline. This may indicate that the "
                                "parameter is concatenated into a SQL UNION query."
                            ),
                            evidence=union_detection.evidence,
                            impact=(
                                "If confirmed, an attacker may be able to read arbitrary "
                                "data from other tables in the application database."
                            ),
                            remediation=(
                                "Use parameterised queries / prepared statements and apply "
                                "least-privilege database accounts. Suppress raw database "
                                "errors and unexpected query output in responses."
                            ),
                            confidence="Low",
                            status="Needs Verification",
                            vulnerability="SQL Injection",
                            parameter=param_name,
                            method=method,
                            url=location,
                            payload=payload_value,
                            baseline_status=baseline_status,
                            test_status=resp.status_code,
                            baseline_length=baseline_length,
                            test_length=len(resp.content),
                            baseline_time=baseline_time_ms,
                            test_time=test_time_ms,
                            technique="Union-based SQL injection",
                            manual_verification=(
                                "Confirm the injected value changes the result set with a "
                                "proxy and determine the column count/types manually."
                            ),
                            limitations="Heuristic content comparison — not proof of data extraction.",
                        )
                        results.append(
                            {
                                "point": point,
                                "payload": payload_value,
                                "status": "requires-verification",
                                "detail": union_detection.evidence,
                                "request_summary": request_summary,
                                "response_status": resp.status_code,
                                "response_snippet": probe_text[:300],
                                "finding": union_finding,
                            }
                        )

                    results.append(
                        {
                            "point": point,
                            "payload": payload_value,
                            "status": "no-change",
                            "detail": detail,
                            "request_summary": request_summary,
                            "response_status": resp.status_code,
                            "response_snippet": probe_text[:300],
                            "finding": None,
                        }
                    )
            except Exception as exc:
                results.append(
                    {
                        "point": point,
                        "payload": payload_value,
                        "status": "error",
                        "detail": f"[{field_id}] Request error: {type(exc).__name__}",
                        "request_summary": locals().get("request_summary", ""),
                        "response_status": None,
                        "response_snippet": "",
                        "finding": None,
                    }
                )

    # Boolean-based blind SQL injection: compare a true-condition and a
    # false-condition response.  Only performed when the operator explicitly
    # selected the boolean_based payload category, and always capped by the
    # same request budget as the other probes.
    if categories and any("boolean_based" in str(c) for c in categories):
        boolean_payloads = [p for p in payloads if "boolean_based" in str(p[1])]

        def _build_boolean_url(point: dict, payload_value: str) -> str:
            location = point.get("location", "")
            parts = urlsplit(location if location.startswith("http") else base_url)
            existing_qs = parse_qs(parts.query, keep_blank_values=True)
            sibling_values = _build_coparams(
                injection_points,
                point.get("field_id", "?"),
                payload_value,
                manual_values,
            )
            for name, value in sibling_values.items():
                existing_qs[name] = [value]
            return urlunsplit(
                (parts.scheme, parts.netloc, parts.path, urlencode(existing_qs, doseq=True), "")
            )

        for pair_index in range(0, len(boolean_payloads) - 1, 2):
            if is_stop_requested():
                break
            true_payload = boolean_payloads[pair_index][0]
            false_payload = boolean_payloads[pair_index + 1][0]
            for point in injection_points:
                if is_stop_requested():
                    break
                if not _is_selected(point):
                    continue
                if (
                    point.get("source") != "URL parameter"
                    and point.get("method", "GET").upper() != "GET"
                ):
                    continue
                try:
                    true_url = _build_boolean_url(point, true_payload)
                    false_url = _build_boolean_url(point, false_payload)
                    true_resp, _ = _timed(client.get, true_url)
                    false_resp, _ = _timed(client.get, false_url)
                except Exception:
                    continue

                detection = detect_boolean_based(
                    baseline_snapshot,
                    ResponseSnapshot.from_response(true_resp),
                    ResponseSnapshot.from_response(false_resp),
                )
                if detection is None:
                    continue

                param_name = point["name"]
                location = point.get("location", "")
                boolean_finding = Finding(
                    id="vuln.sql-injection-boolean-indicator",
                    title=f"Boolean-based blind SQL injection signal on '{param_name}'",
                    category="SQL Injection",
                    severity="Medium",
                    rationale=(
                        "True-condition and false-condition probes produced "
                        "materially different responses from the baseline. This "
                        "is consistent with boolean-based blind SQL injection."
                    ),
                    evidence=detection.evidence,
                    impact=(
                        "If confirmed, an attacker may infer database contents one "
                        "bit at a time through conditional responses."
                    ),
                    remediation=(
                        "Use parameterised queries / prepared statements and avoid "
                        "reflecting query-dependent state into responses."
                    ),
                    confidence=detection.confidence,
                    status=detection.status,
                    vulnerability="SQL Injection",
                    parameter=param_name,
                    method=point.get("method", "GET").upper(),
                    url=location,
                    payload=f"{true_payload!r} vs {false_payload!r}",
                    baseline_status=baseline_status,
                    test_status=getattr(false_resp, "status_code", None),
                    baseline_length=baseline_length,
                    test_length=len(getattr(false_resp, "content", b"") or b""),
                    baseline_time=baseline_time_ms,
                    technique="Boolean-based blind SQL injection",
                    manual_verification=(
                        "Repeat the true/false pair several times and confirm the "
                        "response difference is deterministic and parameter-driven."
                    ),
                    limitations="Response divergence heuristic — not proof of data extraction.",
                )
                results.append(
                    {
                        "point": point,
                        "payload": f"{true_payload!r} vs {false_payload!r}",
                        "status": "requires-verification",
                        "detail": detection.evidence,
                        "request_summary": f"GET {true_url[:120]} / {false_url[:120]}",
                        "response_status": getattr(false_resp, "status_code", None),
                        "response_snippet": _body_text(getattr(false_resp, "content", b"") or b"")[
                            :300
                        ],
                        "finding": boolean_finding,
                    }
                )

    return results


# ---------------------------------------------------------------------------
# Time-based blind SQL injection prober
# ---------------------------------------------------------------------------

# Delay payloads targeting different DB engines.
# Each payload requests a 2-second sleep; we detect it via response timing.
# All payloads are non-destructive read-only time-delay expressions.
_TIME_BASED_PAYLOADS: list[tuple[str, str]] = [
    # (payload_value, db_hint)
    # MySQL — SLEEP() function
    ("1' AND SLEEP(2)-- -", "MySQL string context"),
    ("1 AND SLEEP(2)-- -", "MySQL numeric context"),
    ("' OR SLEEP(2)#", "MySQL OR branch"),
    ("1' AND (SELECT * FROM (SELECT(SLEEP(2)))a)-- -", "MySQL subquery"),
    # PostgreSQL — pg_sleep()
    ("1' AND pg_sleep(2)-- -", "PostgreSQL string context"),
    ("1; SELECT pg_sleep(2)-- -", "PostgreSQL stacked"),
    # MSSQL — WAITFOR DELAY
    ("1'; WAITFOR DELAY '0:0:2'-- -", "MSSQL string context"),
    ("1; WAITFOR DELAY '0:0:2'-- -", "MSSQL numeric/stacked"),
]

# Timing thresholds (seconds)
_TIME_HIGH_CONFIDENCE_DELTA = 1.8  # >= this → "triggered" (High confidence)
_TIME_MED_CONFIDENCE_DELTA = 0.8  # >= this → "suspicious" (Medium confidence)

# Time-based probes also send every resolved payload for every selected field,
# with no per-field cap.  Stop requests are still honoured between sends.


def probe_time_based(
    injection_points: list[dict],
    client: object,
    base_url: str,
    selected_names: list[str] | None = None,
    selected_field_ids: list[str] | None = None,
    manual_values: dict[str, str] | None = None,
    payloads: list[tuple[str, str]] | None = None,
    categories: list[str] | None = None,
    vulnerability_type: str = "sqli",
) -> list[dict]:
    """Send time-delay payloads to candidate injection points and detect blind SQLi via timing.

    Returns a list of probe result dicts with the same schema as
    ``probe_injection_points``, plus an extra ``timing`` key:
        {
            "point":    injection_point dict,
            "payload":  payload string sent,
            "status":   "triggered" | "suspicious" | "no-change" | "skipped"
                        | "not-selected" | "error",
            "detail":   human-readable summary,
            "timing":   {"baseline_ms": N, "probe_ms": M, "delta_ms": D},
            "finding":  Finding | None,
        }

    ``status = "triggered"`` means delta >= _TIME_HIGH_CONFIDENCE_DELTA seconds.
    ``status = "suspicious"`` means delta >= _TIME_MED_CONFIDENCE_DELTA seconds.

    Every resolved time-delay payload is sent for every selected parameter —
    there are no per-field caps.  Stop requests are honoured between sends.
    Only GET parameters — including GET form fields — are probed (timing on POST
    bodies is unreliable).
    """
    from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

    results: list[dict] = []

    if payloads is None:
        payloads = _resolve_probe_payloads(
            categories=categories,
            vulnerability_type=vulnerability_type,
            fallback=_TIME_BASED_PAYLOADS,
        )

    # Measure baseline timing (average of two requests for stability)
    baseline_ms = _measure_baseline(client, base_url)
    if baseline_ms is None:
        return [
            {
                "point": None,
                "payload": "",
                "status": "error",
                "detail": "Baseline timing request failed — cannot run time-based probes.",
                "timing": None,
                "finding": None,
            }
        ]

    import logging

    log = logging.getLogger("vulnsight.time_probe")

    # Field selection: field_id takes priority over name
    _id_filter: set[str] | None = (
        set(selected_field_ids) if selected_field_ids is not None else None
    )
    _name_filter: set[str] | None = (
        set(selected_names) if (selected_names is not None and _id_filter is None) else None
    )

    def _is_selected(point: dict) -> bool:
        if _id_filter is not None:
            return point.get("field_id", "") in _id_filter
        if _name_filter is not None:
            return point["name"] in _name_filter
        return True

    for point in injection_points:
        if is_stop_requested():
            break

        param_name = point["name"]
        field_id = point.get("field_id", "?")
        location = point["location"]

        # Only probe GET parameters (including GET form fields); timing on POST bodies is unreliable.
        if point.get("method", "GET").upper() != "GET":
            results.append(
                {
                    "point": point,
                    "payload": "(skipped)",
                    "status": "skipped",
                    "detail": "Form field — POST body time-based testing requires Burp Suite / manual proxy.",
                    "timing": None,
                    "finding": None,
                }
            )
            continue

        # Honour field selection by field_id (or name fallback)
        if not _is_selected(point):
            log.debug("time_probe: field_id=%s param=%s — not selected", field_id, param_name)
            results.append(
                {
                    "point": point,
                    "payload": "",
                    "status": "not-selected",
                    "detail": "Not selected for time-based probing.",
                    "timing": None,
                    "finding": None,
                }
            )
            continue

        log.info(
            "time_probe: Testing field_id=%s param=%s endpoint=GET %s",
            field_id,
            param_name,
            location,
        )

        for payload_value, db_hint in payloads:
            if is_stop_requested():
                break

            # Build probe URL
            try:
                parts = urlsplit(location if location.startswith("http") else base_url)
                existing_qs = parse_qs(parts.query, keep_blank_values=True)
                existing_qs[param_name] = [payload_value]
                new_qs = urlencode(existing_qs, doseq=True)
                probe_url = urlunsplit((parts.scheme, parts.netloc, parts.path, new_qs, ""))
            except Exception:
                continue

            # Time the probe request
            probe_ms, error_msg = _timed_get(client, probe_url)

            if probe_ms is None:
                results.append(
                    {
                        "point": point,
                        "payload": payload_value,
                        "status": "error",
                        "detail": f"Request error: {error_msg}",
                        "timing": None,
                        "finding": None,
                    }
                )
                continue

            delta_ms = probe_ms - baseline_ms
            timing_info = {
                "baseline_ms": round(baseline_ms),
                "probe_ms": round(probe_ms),
                "delta_ms": round(delta_ms),
            }

            time_detection = assess_time_delay(
                baseline_ms,
                probe_ms,
                high_confidence_delta_ms=_TIME_HIGH_CONFIDENCE_DELTA * 1000,
                medium_confidence_delta_ms=_TIME_MED_CONFIDENCE_DELTA * 1000,
            )

            if time_detection.status == "confirmed":
                # Strong timing signal — confirmed blind SQLi
                finding = Finding(
                    id="vuln.sql-injection-time-based",
                    title=f"Time-based blind SQL injection on parameter '{param_name}'",
                    category="SQL Injection",
                    severity="High",
                    rationale=(
                        f"The parameter '{param_name}' caused the server response to be delayed "
                        f"by approximately {round(delta_ms)}ms when a time-delay SQL payload was "
                        f"injected. This indicates the payload was interpreted by the database "
                        f"engine. Time-based blind injection is confirmed even when SQL errors "
                        f"are suppressed in production."
                    ),
                    evidence=(
                        f"DB hint: {db_hint}. "
                        f"Payload: {payload_value!r}. "
                        f"Baseline: {round(baseline_ms)}ms, "
                        f"Probe: {round(probe_ms)}ms, "
                        f"Delta: +{round(delta_ms)}ms."
                    ),
                    impact=(
                        "Blind SQL injection allows an attacker to extract data character by "
                        "character using boolean or time-based inference. Full database "
                        "contents, credentials, and sensitive records may be exfiltrated."
                    ),
                    remediation=(
                        "Replace string interpolation with parameterised queries or "
                        "prepared statements. Suppress raw database error output in "
                        "production responses. Apply strict input validation."
                    ),
                    confidence=time_detection.confidence,
                    status="Needs Verification",
                    vulnerability="SQL Injection",
                    parameter=param_name,
                    method="GET",
                    url=location,
                    payload=payload_value,
                    baseline_time=baseline_ms,
                    test_time=probe_ms,
                    technique="Time-based blind SQL injection",
                    manual_verification=(
                        "Repeat the timing test several times and compare against a "
                        "second control payload to rule out network latency or server load."
                    ),
                    limitations=(
                        "Timing-based detection can produce false positives under high "
                        "network latency or server load. Confirm with repeated tests or "
                        "a manual proxy before reporting as confirmed exploitation."
                    ),
                )
                results.append(
                    {
                        "point": point,
                        "payload": payload_value,
                        "status": "triggered",
                        "detail": (
                            f"[{db_hint}] Response delayed {round(delta_ms)}ms "
                            f"(baseline {round(baseline_ms)}ms → probe {round(probe_ms)}ms) — "
                            f"time-based blind SQLi confirmed."
                        ),
                        "timing": timing_info,
                        "finding": finding,
                    }
                )

            elif time_detection.status == "suspicious":
                # Borderline signal — suspicious but not conclusive
                results.append(
                    {
                        "point": point,
                        "payload": payload_value,
                        "status": "suspicious",
                        "detail": (
                            f"[{db_hint}] Response delayed {round(delta_ms)}ms "
                            f"(baseline {round(baseline_ms)}ms → probe {round(probe_ms)}ms) — "
                            "suspicious but below high-confidence threshold. Retest manually."
                        ),
                        "timing": timing_info,
                        "finding": None,
                    }
                )
            else:
                results.append(
                    {
                        "point": point,
                        "payload": payload_value,
                        "status": "no-change",
                        "detail": (
                            f"[{db_hint}] No significant delay (delta {round(delta_ms)}ms, "
                            f"payload: {payload_value!r})."
                        ),
                        "timing": timing_info,
                        "finding": None,
                    }
                )

    return results


def _measure_baseline(client: object, url: str) -> float | None:
    """Measure the median response time (ms) over two baseline requests.

    Returns None if both requests fail.
    """

    times: list[float] = []
    for _ in range(2):
        t, _ = _timed_get(client, url)
        if t is not None:
            times.append(t)
    if not times:
        return None
    return sum(times) / len(times)


def _timed_get(client: object, url: str) -> tuple[float | None, str]:
    """Make a GET request and return (elapsed_ms, error_message).

    Returns (None, error_msg) if the request fails.
    Uses a longer timeout than normal GET to allow time-delay payloads to complete.
    """
    import time

    # Create a client clone with extended timeout for time-based probes
    # (we need at least 3s timeout to detect a 2s SLEEP)
    try:
        from .http_client import SafeClient

        timed_client = SafeClient(
            local_lab=getattr(client, "local_lab", False),
            timeout=5.0,
            max_bytes=getattr(client, "max_bytes", 65536),
        )
        t0 = time.monotonic()
        timed_client.get(url)
        elapsed = (time.monotonic() - t0) * 1000  # convert to ms
        return elapsed, ""
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"
