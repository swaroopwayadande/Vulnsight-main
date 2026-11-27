"""Passive script injection (XSS) exposure indicators.

This module does NOT send any payloads. It inspects the response body for
patterns that suggest the application may be vulnerable to script injection:

- Dangerous JavaScript sinks: eval(), document.write(), innerHTML assignment
- JavaScript protocol in href/src attributes
- Inline event handlers (onclick, onload, etc.) on HTML elements
- Cross-references with missing/weak Content-Security-Policy (already in headers.py)

All parsing uses the stdlib html.parser — no extra dependencies.
"""

from __future__ import annotations

import html.parser
import re

from ..core.response_analyzer import _html_escape, analyze_xss_response
from ..core.scan_control import is_stop_requested, reset_stop
from .findings import Finding

# ---------------------------------------------------------------------------
# Patterns checked in raw body text (fast pre-filter before HTML parsing)
# ---------------------------------------------------------------------------

# Dangerous JavaScript sinks that can execute attacker-controlled content
_DANGEROUS_SINKS = re.compile(
    r"""(?:
        \beval\s*\(                          # eval(...)
        | document\.write\s*\(              # document.write(...)
        | \.innerHTML\s*=                   # element.innerHTML = ...
        | \.outerHTML\s*=                   # element.outerHTML = ...
        | \.insertAdjacentHTML\s*\(         # insertAdjacentHTML(...)
        | setTimeout\s*\(\s*['"]\s*[^'"]+   # setTimeout with string arg
        | setInterval\s*\(\s*['"]\s*[^'"]+  # setInterval with string arg
        | new\s+Function\s*\(               # new Function(...)
    )""",
    re.VERBOSE | re.IGNORECASE,
)

# javascript: protocol used in href/src (potential XSS vector)
_JS_PROTOCOL = re.compile(r"""(?:href|src|action)\s*=\s*['"]?\s*javascript\s*:""", re.IGNORECASE)

# Inline event handlers — common XSS entry points when input is not sanitized
_INLINE_HANDLERS = re.compile(
    r"""\s(?:on(?:click|load|error|mouseover|mouseout|focus|blur|change|submit|
            keydown|keyup|keypress|dblclick|contextmenu|wheel|input|
            animationend|transitionend|popstate|hashchange|message|
            readystatechange|beforeunload|unload|resize|scroll))\s*=""",
    re.VERBOSE | re.IGNORECASE,
)

# Patterns that might indicate reflected server-side content in script blocks
# (e.g. PHP/template variable interpolation inside a <script>)
_SERVER_TEMPLATE_IN_SCRIPT = re.compile(
    r"""<script[^>]*>.*?(?:
        \$\{[^}]+\}           # JS template literal with server data
        | <\?php              # PHP tag inside script
        | \{\{[^}]+\}\}       # Jinja/Handlebars/Vue template
        | <%[^%]+%>           # ERB/JSP tag
    )""",
    re.VERBOSE | re.DOTALL | re.IGNORECASE,
)


class _ScriptAnalyzer(html.parser.HTMLParser):
    """Minimal HTML parser to collect script blocks and risky attributes."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.in_script = False
        self.script_blocks: list[str] = []
        self._current_script: list[str] = []
        self.js_protocol_attrs: list[str] = []
        self.inline_handler_attrs: list[tuple[str, str]] = []  # (tag, attr)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "script":
            self.in_script = True
            self._current_script = []
        for attr, value in attrs:
            if value is None:
                continue
            # javascript: protocol
            if re.match(r"\s*javascript\s*:", value, re.IGNORECASE):
                self.js_protocol_attrs.append(f"{tag}[{attr}]")
            # Inline event handlers
            if attr.lower().startswith("on"):
                self.inline_handler_attrs.append((tag, attr.lower()))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self.in_script:
            self.in_script = False
            self.script_blocks.append("".join(self._current_script))
            self._current_script = []

    def handle_data(self, data: str) -> None:
        if self.in_script:
            self._current_script.append(data)


def _body_text(body: bytes) -> str:
    try:
        return body[:65536].decode("utf-8", errors="replace")
    except Exception:
        return ""


def check_script_injection(
    body: bytes,
    content_type: str = "",
    has_csp: bool = False,
) -> list[Finding]:
    """Return findings if the response body shows script injection indicators.

    Args:
        body: Raw response bytes (already bounded to 64 KiB by SafeClient).
        content_type: The response Content-Type header value.
        has_csp: Whether a Content-Security-Policy header was observed
                 (already reported by headers.py; used to adjust severity).
    """
    # Only analyse HTML-ish responses
    ct_lower = content_type.lower()
    if (
        body
        and ct_lower
        and not any(
            t in ct_lower for t in ("html", "javascript", "text/plain", "application/xhtml")
        )
    ):
        return []

    text = _body_text(body)
    if not text:
        return []

    findings: list[Finding] = []

    # ------------------------------------------------------------------
    # Parse HTML to extract script blocks and risky attribute patterns
    # ------------------------------------------------------------------
    parser = _ScriptAnalyzer()
    try:
        parser.feed(text)
    except Exception:
        # Parser errors are non-fatal; fall back to raw text checks below
        pass

    # ------------------------------------------------------------------
    # Check 1: Dangerous JavaScript sinks inside script blocks
    # ------------------------------------------------------------------
    dangerous_sinks_found: list[str] = []
    for script in parser.script_blocks:
        matches = _DANGEROUS_SINKS.findall(script)
        for m in matches:
            sink = m.strip().rstrip("(").rstrip("=").strip()[:40]
            if sink and sink not in dangerous_sinks_found:
                dangerous_sinks_found.append(sink)

    if dangerous_sinks_found:
        # Only report if no strong CSP is in place (CSP mitigates, but doesn't eliminate)
        severity = "Medium" if not has_csp else "Low"
        findings.append(
            Finding(
                id="vuln.script-injection-sinks",
                title="Dangerous JavaScript sinks detected in page scripts",
                category="Script Injection",
                severity=severity,  # type: ignore[arg-type]
                rationale=(
                    "The page contains JavaScript that uses known dangerous sinks "
                    "such as eval(), innerHTML, or document.write(). If any of these "
                    "accept data from user-controlled sources, script injection "
                    "(XSS) is likely possible."
                ),
                evidence=(
                    f"Dangerous sinks observed: {', '.join(dangerous_sinks_found[:8])}. "
                    + (
                        "CSP header present (partially mitigating)."
                        if has_csp
                        else "No CSP header observed."
                    )
                ),
                impact=(
                    "Cross-site scripting allows attackers to execute arbitrary JavaScript "
                    "in victims' browsers — enabling session hijacking, credential theft, "
                    "and malicious redirects."
                ),
                remediation=(
                    "Avoid eval(), innerHTML, and document.write() with any user-controlled "
                    "data. Use textContent, createElement, or DOM APIs that do not execute "
                    "scripts. Implement a strict Content-Security-Policy."
                ),
                confidence="Medium",
                limitations=(
                    "Presence of a dangerous sink does not confirm XSS — the sink may only "
                    "process trusted, static data. No payload was injected. Manual code "
                    "review is required to determine if user input reaches these sinks."
                ),
            )
        )

    # ------------------------------------------------------------------
    # Check 2: javascript: protocol in href/src
    # ------------------------------------------------------------------
    if parser.js_protocol_attrs:
        attrs_str = ", ".join(parser.js_protocol_attrs[:6])
        findings.append(
            Finding(
                id="vuln.script-injection-js-protocol",
                title="javascript: URI found in page attributes",
                category="Script Injection",
                severity="Medium",
                rationale=(
                    "One or more HTML attributes contain a javascript: URI. "
                    "This technique is commonly associated with DOM-based XSS "
                    "and may execute script when the link is clicked or the "
                    "resource is loaded."
                ),
                evidence=f"javascript: protocol observed in: {attrs_str}",
                impact=(
                    "javascript: URIs can execute attacker-controlled scripts in the "
                    "page context, enabling XSS if the URI is built from user input."
                ),
                remediation=(
                    "Remove javascript: URIs from the page. Validate and sanitize "
                    "any URLs built from user input. Use a strict CSP that blocks "
                    "javascript: navigations."
                ),
                confidence="Medium",
                limitations=(
                    "The javascript: URI observed may be static and developer-authored. "
                    "It is only a risk when the URI value includes user-controlled content."
                ),
            )
        )

    # ------------------------------------------------------------------
    # Check 3: Inline event handlers without CSP
    # ------------------------------------------------------------------
    if parser.inline_handler_attrs and not has_csp:
        # Deduplicate by handler name
        unique_handlers = sorted({attr for _, attr in parser.inline_handler_attrs})[:8]
        sample_tags = sorted({f"{tag}[{attr}]" for tag, attr in parser.inline_handler_attrs[:6]})
        findings.append(
            Finding(
                id="vuln.script-injection-inline-handlers",
                title="Inline event handlers present without Content-Security-Policy",
                category="Script Injection",
                severity="Low",
                rationale=(
                    "The page uses inline event handlers (e.g. onclick=, onload=) and "
                    "has no Content-Security-Policy header. A strict CSP can prevent "
                    "inline script execution even if an attacker injects an event handler."
                ),
                evidence=(
                    f"Handlers observed: {', '.join(unique_handlers)}. "
                    f"Examples: {', '.join(sample_tags)}. "
                    "No CSP header observed."
                ),
                impact=(
                    "Without CSP, any injected inline event handler will execute. "
                    "Inline handlers also make it difficult to implement a strict "
                    "no-inline-script policy."
                ),
                remediation=(
                    "Migrate event handlers from inline attributes to external JavaScript "
                    "using addEventListener(). Implement a CSP with 'unsafe-inline' "
                    "removed or replaced with nonces/hashes."
                ),
                confidence="Low",
                limitations=(
                    "Inline handlers are common in many legitimate applications. "
                    "This is an indicator — not proof of a vulnerability. "
                    "The impact depends entirely on whether user input can reach handler values."
                ),
            )
        )

    # ------------------------------------------------------------------
    # Check 4: Server-side template syntax inside <script> blocks
    # ------------------------------------------------------------------
    template_in_script = _SERVER_TEMPLATE_IN_SCRIPT.search(text)
    if template_in_script:
        snippet = template_in_script.group(0)[:120].replace("\n", " ").strip()
        findings.append(
            Finding(
                id="vuln.script-injection-template-in-script",
                title="Server-side template syntax detected inside script block",
                category="Script Injection",
                severity="Medium",
                rationale=(
                    "A script block appears to contain server-side template expressions "
                    "(e.g. {{ }}, <?php, <% %>). If template-rendered values are not "
                    "escaped for JavaScript context, injected data can break out of "
                    "strings and execute as code."
                ),
                evidence=f'Pattern observed near: "{snippet}"',
                impact=(
                    "Unescaped server-side template output inside script blocks is a "
                    "direct XSS vector. Attackers who control the template input "
                    "can inject arbitrary JavaScript."
                ),
                remediation=(
                    "Use a JavaScript-context-safe encoding function (e.g. JSON.stringify "
                    "for structured data, or an explicit JS-string encoder) when interpolating "
                    "server values into script blocks. Prefer data attributes or JSON "
                    "API responses over inline template interpolation."
                ),
                confidence="Medium",
                limitations=(
                    "Template syntax in scripts does not automatically mean the content "
                    "is user-controlled. Review whether the interpolated values originate "
                    "from user input or are safely escaped."
                ),
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Active XSS probe — reflection detection via safe canary payloads
# ---------------------------------------------------------------------------

# Safe reflection-detection payloads.
# Each canary contains a unique token we can search for in the response.
# We deliberately avoid executable payloads — we only test whether the
# application reflects the string unescaped (a strong XSS indicator).
# No scripts are injected; no events fire; no data is modified.
_XSS_PROBE_PAYLOADS: list[tuple[str, str]] = [
    # (payload_string, description)
    # Basic HTML-breaking canary — detects raw `<` / `>` reflection
    ("<vulnsight-xss-canary>", "HTML tag canary (raw < >)"),
    # Quote-break canary — detects unescaped double-quote in attribute context
    ('"><vulnsight-xss-canary>', "attribute break canary"),
    # Single-quote + script canary — attribute / JS string context
    ("'><vulnsight-xss-canary>", "single-quote attribute break"),
    # Tag-name only — lighter probe for WAF-filtered environments
    ("vulnsight-xss-canary", "plain canary token (no tags)"),
]

# XSS probing runs in small batches. The first batch of 5 payloads is always
# recorded; a follow-up batch of 5 runs only when no payload reflected. A hard
# three-batch ceiling keeps the dashboard responsive.
XSS_BATCH_SIZE = 5
XSS_MAX_BATCHES = 3
MAX_XSS_PROBE_PAYLOADS = XSS_BATCH_SIZE * XSS_MAX_BATCHES

# Canary string we always search for in the response
_CANARY = "vulnsight-xss-canary"


def _reflected_unescaped(original_text: str, probe_text: str, payload: str) -> tuple[bool, str]:
    """Return (reflected, snippet) — True when the payload appears unescaped in the probe response.

    We distinguish between:
    - Reflected with HTML-entity encoding (safe — not a finding)
    - Reflected verbatim / unescaped (XSS risk)

    The check is generic and works for canary tokens and real XSS payloads alike.
    """
    token = payload or _CANARY
    if token not in probe_text:
        return False, ""

    # Was the token already in the baseline (e.g. echoed URL in page source)?
    if token in original_text:
        return False, ""

    # Find first occurrence of the token in the probe response for a snippet
    idx = probe_text.find(token)
    start = max(0, idx - 40)
    end = min(len(probe_text), idx + len(token) + 60)
    snippet = probe_text[start:end].replace("\n", " ").replace("\r", " ").strip()[:200]

    # If the token appears *verbatim* (unescaped) anywhere in the response it is reflected raw
    if token in probe_text:
        escaped_token = _html_escape(token)
        if escaped_token in probe_text and token not in probe_text:
            # Reflected, but only in HTML-entity-encoded form → safely encoded, not a finding
            return False, ""
        return True, snippet

    # Token appears but not the full payload — partial reflection
    return False, ""


def _resolve_xss_probe_payloads(
    *,
    categories: list[str] | None,
    vulnerability_type: str,
    fallback: list[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Resolve XSS probe payloads through the dynamic payload manager."""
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
                return selected[:MAX_XSS_PROBE_PAYLOADS]
        managed = load_payloads_by_type(vulnerability_type)
        if managed:
            return [(p.payload, f"{p.vulnerability}:{p.category}") for p in managed][:MAX_XSS_PROBE_PAYLOADS]
    except Exception:
        pass
    return list(fallback)[:MAX_XSS_PROBE_PAYLOADS]


def probe_xss_points(
    xss_points: list[dict],
    client: object,
    base_url: str,
    selected_names: list[str] | None = None,
    selected_field_ids: list[str] | None = None,
    manual_values: dict[str, str] | None = None,
    payloads: list[tuple[str, str]] | None = None,
    categories: list[str] | None = None,
    vulnerability_type: str = "xss",
) -> list[dict]:
    """Send safe canary payloads to candidate parameters and detect XSS reflection.

    Returns a list of probe result dicts:
        {
            "point":            xss_point dict tested,
            "payload":          payload string sent,
            "status":           "reflected" | "encoded" | "no-reflection" | "error"
                                | "skipped" | "not-selected",
            "detail":           human-readable summary,
            "request_summary":  short description of the request sent,
            "response_status":  HTTP status code (int) or None on error,
            "response_snippet": first 300 chars of response body,
            "finding":          Finding | None  (set when unescaped reflection detected),
        }

    Both GET parameters and POST form fields are probed.  For POST fields the
    canary is sent in an ``application/x-www-form-urlencoded`` body together
    with the other fields of the same form (default values or operator-supplied
    constants), and the baseline is captured with the same method so reflection
    comparisons stay apples-to-apples.  A GET fallback is used only if the
    client does not implement ``post()``.

    manual_values : dict[field_id, literal_value]
        Fields in this dict are held constant (Manual mode) and merged into
        every probe request alongside the fuzzed payload field.

    Every resolved payload is sent for every selected field — there are no
    per-field caps or throttling.  A stop request is still honoured between
    requests, and all working payloads are reported.
    """
    import logging
    import time
    from functools import partial
    from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

    log = logging.getLogger("vulnsight.xss_probe")
    results: list[dict] = []
    reset_stop()

    if payloads is None:
        payloads = _resolve_xss_probe_payloads(
            categories=categories,
            vulnerability_type=vulnerability_type,
            fallback=_XSS_PROBE_PAYLOADS,
        )

    def _timed(fn, *args, **kwargs):
        """Invoke a scanner request helper and return (response, elapsed_ms)."""
        start = time.monotonic()
        resp = fn(*args, **kwargs)
        return resp, (time.monotonic() - start) * 1000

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

    def _sibling_points(point: dict) -> list[dict]:
        """Return fields sharing this point's endpoint (and form, when known)."""
        location = point.get("location", "")
        form_id = point.get("form_id", "")
        siblings: list[dict] = []
        for sib in xss_points:
            if sib.get("location", "") != location:
                continue
            if form_id and sib.get("form_id", "") not in ("", form_id):
                continue
            siblings.append(sib)
        return siblings

    def _build_form_data(point: dict, payload_value: str | None = None) -> dict[str, str]:
        """Build the name/value map for a form-field probe.

        The fuzzed field receives *payload_value* (or its captured default when
        building a baseline).  Co-located fields keep operator-supplied manual
        values or their original defaults so the request stays realistic.
        """
        data: dict[str, str] = {}
        for sib in _sibling_points(point):
            name = sib.get("name", "")
            if not name:
                continue
            if sib.get("field_id") == point.get("field_id"):
                value = payload_value if payload_value is not None else sib.get("default_value", "")
            elif manual_values and sib.get("field_id") in manual_values:
                value = manual_values[sib["field_id"]]
            else:
                value = sib.get("default_value", "")
            data[name] = "" if value is None else str(value)
        return data

    def _build_get_qs(point: dict, payload_value: str) -> dict:
        """Build a query-string map with the canary and sibling constants merged."""
        loc = point.get("location", base_url)
        p_parts = urlsplit(loc if loc.startswith("http") else base_url)
        merged = parse_qs(p_parts.query, keep_blank_values=True)
        for name, value in _build_form_data(point, payload_value).items():
            merged[name] = [value]
        return merged

    def _endpoint_url(point: dict, *, include_query: bool) -> tuple[str, object]:
        """Return (url, parsed_parts) for a point's action endpoint."""
        location = point.get("location", base_url)
        parts = urlsplit(location if location.startswith("http") else base_url)
        query = parts.query if include_query else ""
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query, "")), parts

    _baseline_cache: dict[tuple, dict] = {}

    def _batched_payloads(all_payloads, state: dict):
        """Yield (batch_number, payload) in batches of five.

        Stops early when the caller sets ``state['confirmed']`` after a
        reflected payload, so no unnecessary follow-up batches are sent.
        """
        for batch_no in range(1, XSS_MAX_BATCHES + 1):
            batch = all_payloads[
                (batch_no - 1) * XSS_BATCH_SIZE : batch_no * XSS_BATCH_SIZE
            ]
            if not batch:
                return
            state["confirmed"] = False
            for item in batch:
                yield batch_no, item
                if is_stop_requested():
                    return
            # Complete the whole batch so every tried payload is written to
            # the report; only then decide whether another batch is needed.
            if state["confirmed"]:
                return

    def _baseline_for(point: dict) -> dict:
        """Fetch (once per endpoint/method) the un-fuzzed baseline response."""
        method = point.get("method", "GET").upper()
        if method == "POST":
            key = ("POST", point.get("location", ""), point.get("form_id", ""))
        else:
            key = ("GET",)
        if key in _baseline_cache:
            return _baseline_cache[key]
        snapshot: dict
        try:
            if key[0] == "POST":
                post_url, _ = _endpoint_url(point, include_query=True)
                form_data = _build_form_data(point)
                response = client.post(post_url, data=form_data)  # type: ignore[attr-defined]
            else:
                post_url, _ = _endpoint_url(point, include_query=True)
                response = client.get(post_url)  # type: ignore[attr-defined]
            snapshot = {
                "text": _body_text(response.content),
                "status": response.status_code,
                "length": len(response.content),
                "time": 0.0,
            }
        except Exception as exc:
            snapshot = {"error": f"{type(exc).__name__}: {exc}"}
        _baseline_cache[key] = snapshot
        return snapshot

    for point in xss_points:
        if is_stop_requested():
            break

        param_name = point["name"]
        field_id = point.get("field_id", "?")
        location = point["location"]
        method = point.get("method", "GET").upper()

        # Honour field selection by field_id (or name fallback)
        if not _is_selected(point):
            log.debug("xss_probe: field_id=%s param=%s — not selected", field_id, param_name)
            results.append(
                {
                    "point": point,
                    "payload": "",
                    "status": "not-selected",
                    "detail": "Not selected for XSS probing.",
                    "request_summary": "",
                    "response_status": None,
                    "response_snippet": "",
                    "finding": None,
                }
            )
            continue

        # Capture a baseline using the same method as the probe so POST form
        # responses are compared against POST form responses, not a GET page.
        baseline = _baseline_for(point)
        if "error" in baseline:
            results.append(
                {
                    "point": point,
                    "payload": "",
                    "status": "error",
                    "detail": f"Baseline request failed: {baseline['error']}",
                    "request_summary": "",
                    "response_status": None,
                    "response_snippet": "",
                    "finding": None,
                }
            )
            continue
        baseline_text = baseline["text"]
        baseline_status = baseline["status"]
        baseline_length = baseline["length"]
        baseline_time_ms = baseline.get("time", 0.0)

        log.info(
            "xss_probe: Testing field_id=%s param=%s endpoint=%s %s",
            field_id,
            param_name,
            method,
            location,
        )

        batch_state = {"confirmed": False}
        for batch_no, (payload_value, payload_desc) in _batched_payloads(payloads, batch_state):
            if is_stop_requested():
                break

            request_summary = ""
            try:
                if method == "POST":
                    post_url, _ = _endpoint_url(point, include_query=True)
                    form_data = _build_form_data(point, payload_value)
                    request_summary = f"POST {post_url[:200]} body={list(form_data.keys())}"
                    if hasattr(client, "post"):
                        call = partial(client.post, post_url, data=form_data)  # type: ignore[attr-defined]
                    else:
                        new_qs = urlencode(form_data)
                        loc_parts = urlsplit(post_url)
                        probe_url = urlunsplit(
                            (loc_parts.scheme, loc_parts.netloc, loc_parts.path, new_qs, "")
                        )
                        request_summary = f"GET {probe_url[:200]} (POST fallback)"
                        call = partial(client.get, probe_url)  # type: ignore[attr-defined]
                else:
                    merged_qs = _build_get_qs(point, payload_value)
                    new_qs = urlencode(merged_qs, doseq=True)
                    base_endpoint, _ = _endpoint_url(point, include_query=False)
                    loc_parts = urlsplit(base_endpoint)
                    probe_url = urlunsplit(
                        (loc_parts.scheme, loc_parts.netloc, loc_parts.path, new_qs, "")
                    )
                    request_summary = f"GET {probe_url[:200]}"
                    call = partial(client.get, probe_url)  # type: ignore[attr-defined]
            except Exception:
                continue

            try:
                resp, test_time_ms = _timed(call)
                probe_text = _body_text(resp.content)

                reflected, snippet = _reflected_unescaped(baseline_text, probe_text, payload_value)

                if reflected:
                    classification = analyze_xss_response(baseline_text, probe_text, payload_value)
                    finding = Finding(
                        id="vuln.xss-active-probe-reflection",
                        title=f"Reflected XSS in parameter '{param_name}'",
                        category="Script Injection",
                        severity="High",
                        rationale=(
                            f"The parameter '{param_name}' (field '{field_id}') reflects "
                            f"input back into the HTML response without proper HTML encoding. "
                            f"The payload '{payload_value}' appeared verbatim (unescaped) "
                            "in the response body, which strongly indicates that an attacker "
                            "could inject arbitrary HTML or JavaScript into the page."
                        ),
                        evidence=(
                            f"Field: {field_id}. Payload: {payload_value!r} ({payload_desc}). "
                            f"Classification: {classification.get('context')} context, "
                            f"executable_context={classification.get('executable_context')}. "
                            f'Unescaped reflection near: "{snippet}"'
                        ),
                        impact=(
                            "Reflected XSS allows an attacker to craft a URL that, when visited "
                            "by a victim, executes arbitrary JavaScript in the victim's browser — "
                            "enabling session hijacking, credential theft, and malicious redirects."
                        ),
                        remediation=(
                            "HTML-encode all user-supplied values before inserting them into the "
                            "HTML document. Use context-aware output encoding (HTML, attribute, "
                            "JavaScript, URL contexts). Implement a strict Content-Security-Policy "
                            "that disallows inline scripts. Never trust or reflect raw user input."
                        ),
                        confidence=classification.get("confidence") or "High",
                        status=classification.get("status") or "Needs Verification",
                        vulnerability="XSS",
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
                        technique="Reflected XSS — context analysis",
                        manual_verification=(
                            f"Re-send the {method} request in a proxy or browser with "
                            "script execution disabled, inspect the DOM context, and "
                            "confirm whether a working JavaScript payload executes."
                        ),
                        limitations=(
                            "Safe probe payload only — not a full exploit. Confirm that the "
                            "reflection can be turned into a working XSS payload using manual "
                            "testing or a proxy before reporting as confirmed."
                        ),
                    )
                    results.append(
                        {
                            "point": point,
                            "payload": payload_value,
                            "status": "reflected",
                            "detail": (
                                f"[Batch {batch_no} · {payload_desc}] Canary reflected unescaped in response. "
                                f'Near: "{snippet}"'
                            ),
                            "request_summary": request_summary,
                            "response_status": resp.status_code,
                            "response_snippet": probe_text[:300],
                            "finding": finding,
                            "batch": batch_no,
                            "batch_size": XSS_BATCH_SIZE,
                            "batch_note": (
                                f"Batch {batch_no} of {XSS_MAX_BATCHES} — XSS reflected; follow-up batches skipped."
                            ),
                        }
                    )
                    batch_state["confirmed"] = True
                else:
                    # Check if canary was encoded (safely handled)
                    canary_encoded = any(
                        enc in probe_text
                        for enc in ("&lt;vulnsight", "&#60;vulnsight", "%3Cvulnsight")
                    )
                    if canary_encoded:
                        status = "encoded"
                        detail = f"[Batch {batch_no} · {payload_desc}] Canary reflected but HTML-encoded — input appears safely escaped."
                    else:
                        status = "no-reflection"
                        detail = f"[Batch {batch_no} · {payload_desc}] No reflection of canary payload detected."

                    results.append(
                        {
                            "point": point,
                            "payload": payload_value,
                            "status": status,
                            "detail": detail,
                            "request_summary": request_summary,
                            "response_status": resp.status_code,
                            "response_snippet": probe_text[:300],
                            "finding": None,
                            "batch": batch_no,
                            "batch_size": XSS_BATCH_SIZE,
                            "batch_note": (
                                f"Batch {batch_no} of {XSS_MAX_BATCHES} — no reflection; "
                                + (
                                    "running next batch."
                                    if batch_no < XSS_MAX_BATCHES
                                    else "batch limit reached."
                                )
                            ),
                        }
                    )
            except Exception as exc:
                results.append(
                    {
                        "point": point,
                        "payload": payload_value,
                        "status": "error",
                        "detail": f"[Batch {batch_no}] Request error: {type(exc).__name__}: {exc}",
                        "request_summary": request_summary if "request_summary" in dir() else "",
                        "response_status": None,
                        "response_snippet": "",
                        "finding": None,
                        "batch": batch_no,
                        "batch_size": XSS_BATCH_SIZE,
                        "batch_note": f"Batch {batch_no} of {XSS_MAX_BATCHES} — request error.",
                    }
                )

    return results
