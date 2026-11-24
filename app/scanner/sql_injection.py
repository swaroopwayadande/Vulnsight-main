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

from .findings import Finding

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
# Known DB error fingerprints (case-insensitive patterns)
# ---------------------------------------------------------------------------

# Each entry: (pattern, db_label, severity_hint)
_SQL_ERROR_PATTERNS: list[tuple[str, str, str]] = [
    # MySQL
    (r"you have an error in your sql syntax", "MySQL", "High"),
    (r"warning: mysql_", "MySQL", "High"),
    (r"mysql_num_rows\(\)", "MySQL", "High"),
    (r"mysql_fetch_array\(\)", "MySQL", "High"),
    (r"supplied argument is not a valid mysql result", "MySQL", "High"),
    (r"com\.mysql\.jdbc", "MySQL", "Medium"),
    (r"org\.hibernate\.exception", "MySQL/Hibernate", "Medium"),
    # PostgreSQL
    (r"pg_query\(\)", "PostgreSQL", "High"),
    (r"pg_exec\(\)", "PostgreSQL", "High"),
    (r"postgresql.*error", "PostgreSQL", "High"),
    (r"error:.*\bpostgresql\b", "PostgreSQL", "High"),
    (r"org\.postgresql\.util\.psqlexception", "PostgreSQL", "High"),
    (r"unterminated quoted string at or near", "PostgreSQL", "High"),
    # MSSQL / SQL Server
    (r"microsoft sql server", "MSSQL", "High"),
    (r"odbc sql server driver", "MSSQL", "High"),
    (r"mssql_query\(\)", "MSSQL", "High"),
    (r"sqlserver.*exception", "MSSQL", "High"),
    (r"com\.microsoft\.sqlserver\.jdbc", "MSSQL", "High"),
    (r"unclosed quotation mark after the character string", "MSSQL", "High"),
    (r"incorrect syntax near", "MSSQL", "High"),
    # SQLite
    (r"sqlite_error", "SQLite", "High"),
    (r"sqlite3\.operationalerror", "SQLite", "High"),
    (r"no such table:", "SQLite", "High"),
    (r"\[sqlite\]", "SQLite", "High"),
    # Oracle
    (r"ora-\d{5}", "Oracle", "High"),
    (r"oracle driver", "Oracle", "High"),
    (r"oracle error", "Oracle", "High"),
    (r"oracle\.jdbc\.", "Oracle", "High"),
    (r"dynamic sql error", "Oracle/Firebird", "High"),
    # Generic SQL keywords in errors
    (r"syntax error.*\bselect\b", "Unknown DB", "Medium"),
    (r"syntax error.*\binsert\b", "Unknown DB", "Medium"),
    (r"syntax error.*\bupdate\b", "Unknown DB", "Medium"),
    (r"syntax error.*\bdelete\b", "Unknown DB", "Medium"),
    (r"sql command not properly ended", "Unknown DB", "Medium"),
    (r"sql syntax.*error", "Unknown DB", "Medium"),
    (r"database error", "Unknown DB", "Low"),
    (r"sql exception", "Unknown DB", "Low"),
    # Stack traces that commonly accompany SQL errors
    (r"at java\.sql\.", "Java SQL stack trace", "Medium"),
    (r"at org\.springframework\.jdbc", "Spring JDBC stack trace", "Medium"),
    (r"sqlalchemy\.exc\.", "SQLAlchemy error", "Medium"),
    (r"django\.db\.utils", "Django DB error", "Medium"),
    (r"activerecord::statementinvalid", "Ruby/Rails DB error", "Medium"),
]

_COMPILED: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(pattern, re.IGNORECASE), label, sev) for pattern, label, sev in _SQL_ERROR_PATTERNS
]

# Severity order for picking the worst match
_SEV_RANK = {"High": 3, "Medium": 2, "Low": 1, "Informational": 0}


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

# Maximum active probe requests per scan (across all injection points).
# Raised from 10 → 50 so that scans with many fields are not silently truncated.
_MAX_PROBE_REQUESTS = 50
# Maximum probes per individual injection point
_MAX_PROBES_PER_POINT = 3


def _contains_new_sql_error(original_text: str, probe_text: str) -> tuple[bool, str]:
    """Return (triggered, snippet) — True when the probe response contains a new SQL error."""
    for pattern, label, _ in _COMPILED:
        if pattern.search(probe_text) and not pattern.search(original_text):
            m = pattern.search(probe_text)
            if m:
                start = max(0, m.start() - 20)
                end = min(len(probe_text), m.end() + 80)
                snippet = probe_text[start:end].replace("\n", " ").strip()[:180]
                return True, f"[{label}] {snippet}"
    return False, ""


def _build_coparams(
    all_points: list[dict],
    target_field_id: str,
    payload_value: str,
    manual_values: "dict[str, str] | None",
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


def probe_injection_points(
    injection_points: list[dict],
    client: object,
    base_url: str,
    selected_names: list[str] | None = None,
    selected_field_ids: list[str] | None = None,
    manual_values: "dict[str, str] | None" = None,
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

    All non-selected points still appear in results with
    ``status = "not-selected"`` so the UI can display them in context.

    Limits:
    - At most _MAX_PROBE_REQUESTS total across the whole call.
    - At most _MAX_PROBES_PER_POINT payloads per point.
    - GET URL-parameter points are probed directly.
    - POST form-field points are probed via POST form submission.
    """
    import logging
    from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

    log = logging.getLogger("vulnsight.sqli_probe")
    results: list[dict] = []
    requests_used = 0

    # Fetch baseline response text for comparison
    try:
        baseline = client.get(base_url)  # type: ignore[attr-defined]
        baseline_text = _body_text(baseline.content)
        baseline_status = baseline.status_code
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
    _id_filter: set[str] | None = set(selected_field_ids) if selected_field_ids is not None else None
    _name_filter: set[str] | None = set(selected_names) if (selected_names is not None and _id_filter is None) else None

    def _is_selected(point: dict) -> bool:
        """Return True if this point was explicitly selected by the operator."""
        if _id_filter is not None:
            return point.get("field_id", "") in _id_filter
        if _name_filter is not None:
            return point["name"] in _name_filter
        return True  # no filter = probe everything

    for point in injection_points:
        if requests_used >= _MAX_PROBE_REQUESTS:
            break

        param_name = point["name"]
        field_id = point.get("field_id", "?")
        location = point["location"]
        method = point.get("method", "GET").upper()
        source = point.get("source", "")

        # Honour the user's field selection; skip non-selected fields
        if not _is_selected(point):
            log.debug(
                "field_id=%s param=%s — not selected, skipping",
                field_id, param_name,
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

        log.info(
            "Testing field_id=%s param=%s endpoint=%s %s",
            field_id, param_name, method, location,
        )

        probes_this_point = 0

        for payload_value, payload_desc in _PROBE_PAYLOADS:
            if requests_used >= _MAX_PROBE_REQUESTS:
                break
            if probes_this_point >= _MAX_PROBES_PER_POINT:
                break

            try:
                if method == "GET" or source == "URL parameter":
                    # GET probe: inject payload + hold sibling fields constant
                    loc_parts = urlsplit(location if location.startswith("http") else base_url)
                    existing_qs = parse_qs(loc_parts.query, keep_blank_values=True)
                    # Apply manual/default values for co-located params
                    co = _build_coparams(injection_points, field_id, payload_value, manual_values)
                    for k, v in co.items():
                        existing_qs[k] = [v]
                    new_qs = urlencode(existing_qs, doseq=True)
                    probe_url = urlunsplit((loc_parts.scheme, loc_parts.netloc, loc_parts.path, new_qs, ""))
                    request_summary = f"GET {probe_url[:200]}"
                    resp = client.get(probe_url)  # type: ignore[attr-defined]
                else:
                    # POST probe: submit a form body with payload + sibling constants
                    loc_parts = urlsplit(location if location.startswith("http") else base_url)
                    post_url = urlunsplit((loc_parts.scheme, loc_parts.netloc, loc_parts.path, "", ""))
                    form_data = _build_coparams(injection_points, field_id, payload_value, manual_values)
                    request_summary = f"POST {post_url[:200]} body={list(form_data.keys())}"
                    if hasattr(client, "post"):
                        resp = client.post(post_url, data=form_data)  # type: ignore[attr-defined]
                    else:
                        # Fallback: append as GET param if POST not supported
                        new_qs = urlencode(form_data, doseq=False)
                        probe_url = urlunsplit((loc_parts.scheme, loc_parts.netloc, loc_parts.path, new_qs, ""))
                        request_summary = f"GET {probe_url[:200]} (POST fallback)"
                        resp = client.get(probe_url)  # type: ignore[attr-defined]

                requests_used += 1
                probes_this_point += 1
                probe_text = _body_text(resp.content)

                triggered, snippet = _contains_new_sql_error(baseline_text, probe_text)
                status_changed = resp.status_code != baseline_status

                if triggered:
                    log.warning(
                        "TRIGGERED field_id=%s param=%s payload=%r endpoint=%s %s",
                        field_id, param_name, payload_value, method, location,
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
                        evidence=(f"Field: {field_id}. Payload: {payload_value!r}. New error pattern: {snippet}"),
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
                    # One confirmed hit per point is enough
                    break
                else:
                    detail = f"[{field_id}] No new SQL error (payload: '{payload_value}')"
                    if status_changed:
                        detail += f"; status changed {baseline_status}→{resp.status_code}"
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
                requests_used += 1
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

# Budget for time-based probes (fewer than error-based, they're slower)
# Raised from 8 → 30 so time-based probing doesn't skip fields.
_MAX_TIME_PROBE_REQUESTS = 30
_MAX_TIME_PROBES_PER_POINT = 3


def probe_time_based(
    injection_points: list[dict],
    client: object,
    base_url: str,
    selected_names: list[str] | None = None,
    selected_field_ids: list[str] | None = None,
    manual_values: "dict[str, str] | None" = None,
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

    Limits:
    - At most _MAX_TIME_PROBE_REQUESTS total probe requests.
    - At most _MAX_TIME_PROBES_PER_POINT payloads per parameter.
    - Only URL GET parameters are probed.
    """
    from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

    results: list[dict] = []
    requests_used = 0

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
    _id_filter: set[str] | None = set(selected_field_ids) if selected_field_ids is not None else None
    _name_filter: set[str] | None = set(selected_names) if (selected_names is not None and _id_filter is None) else None

    def _is_selected(point: dict) -> bool:
        if _id_filter is not None:
            return point.get("field_id", "") in _id_filter
        if _name_filter is not None:
            return point["name"] in _name_filter
        return True

    for point in injection_points:
        if requests_used >= _MAX_TIME_PROBE_REQUESTS:
            break

        param_name = point["name"]
        field_id = point.get("field_id", "?")
        location = point["location"]

        # Only probe GET URL parameters for time-based (timing on POST is unreliable)
        if point.get("source") not in ("URL parameter",):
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

        log.info("time_probe: Testing field_id=%s param=%s endpoint=GET %s", field_id, param_name, location)

        probes_this_point = 0
        confirmed = False

        for payload_value, db_hint in _TIME_BASED_PAYLOADS:
            if requests_used >= _MAX_TIME_PROBE_REQUESTS:
                break
            if probes_this_point >= _MAX_TIME_PROBES_PER_POINT:
                break
            if confirmed:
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
            requests_used += 1
            probes_this_point += 1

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

            if delta_ms >= _TIME_HIGH_CONFIDENCE_DELTA * 1000:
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
                    confidence="High",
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
                confirmed = True

            elif delta_ms >= _TIME_MED_CONFIDENCE_DELTA * 1000:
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
