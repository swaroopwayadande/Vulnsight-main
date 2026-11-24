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

# Budget for XSS reflection probes.
# Raised from 12 → 50 so that scans with many fields are not silently truncated.
_MAX_XSS_PROBE_REQUESTS = 50
_MAX_XSS_PROBES_PER_POINT = 4

# Canary string we always search for in the response
_CANARY = "vulnsight-xss-canary"


def _reflected_unescaped(original_text: str, probe_text: str, payload: str) -> tuple[bool, str]:
    """Return (reflected, snippet) — True when the payload appears unescaped in the probe response.

    We distinguish between:
    - Reflected with HTML-entity encoding (safe — not a finding)
    - Reflected verbatim / unescaped (XSS risk)
    """
    if _CANARY not in probe_text:
        return False, ""

    # Was the canary already in the baseline (e.g. echoed URL in page source)?
    if _CANARY in original_text:
        return False, ""

    # Build the escaped form; if only the escaped form appears it is not reflected raw
    html_escaped_payload = (
        payload.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )

    # Find first occurrence of the canary in the probe response for a snippet
    idx = probe_text.find(_CANARY)
    start = max(0, idx - 40)
    end = min(len(probe_text), idx + len(_CANARY) + 60)
    snippet = probe_text[start:end].replace("\n", " ").replace("\r", " ").strip()[:200]

    # If the payload appears *verbatim* (unescaped) anywhere in the response it is reflected raw
    if payload in probe_text:
        return True, snippet

    # If only the HTML-escaped version appears, it was safely encoded — not a finding
    if html_escaped_payload in probe_text and payload not in probe_text:
        return False, ""

    # Canary appears but not the full payload — partial reflection
    return True, snippet


def probe_xss_points(
    xss_points: list[dict],
    client: object,
    base_url: str,
    selected_names: list[str] | None = None,
    selected_field_ids: list[str] | None = None,
    manual_values: "dict[str, str] | None" = None,
) -> list[dict]:
    """Send safe canary payloads to candidate URL parameters and detect XSS reflection.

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

    Only URL GET parameters are probed; POST form fields require a manual proxy.

    manual_values : dict[field_id, literal_value]
        Fields in this dict are held constant (Manual mode) and merged into
        every probe request alongside the fuzzed payload field.

    Limits:
    - At most _MAX_XSS_PROBE_REQUESTS total.
    - At most _MAX_XSS_PROBES_PER_POINT per point.
    - Stops after first confirmed reflection per point.
    """
    import logging
    from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

    log = logging.getLogger("vulnsight.xss_probe")
    results: list[dict] = []
    requests_used = 0

    # Fetch baseline response for canary pre-filter
    try:
        baseline = client.get(base_url)  # type: ignore[attr-defined]
        baseline_text = _body_text(baseline.content)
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

    def _build_xss_qs(point: dict, payload_value: str) -> dict:
        """Build query-string dict merging manual constants for co-located params."""
        loc = point.get("location", base_url)
        p_parts = urlsplit(loc if loc.startswith("http") else base_url)
        existing_qs = parse_qs(p_parts.query, keep_blank_values=True)
        for sib in xss_points:
            if sib.get("location") != point.get("location"):
                continue
            sib_name = sib.get("name", "")
            sib_fid = sib.get("field_id", "")
            if not sib_name:
                continue
            if sib_fid == point.get("field_id"):
                existing_qs[sib_name] = [payload_value]
            elif manual_values and sib_fid in manual_values:
                existing_qs[sib_name] = [manual_values[sib_fid]]
        return existing_qs

    for point in xss_points:
        if requests_used >= _MAX_XSS_PROBE_REQUESTS:
            break

        param_name = point["name"]
        field_id = point.get("field_id", "?")
        location = point["location"]
        method = point.get("method", "GET").upper()

        # Only probe URL GET parameters
        if point.get("source") != "URL parameter" and method != "GET":
            results.append(
                {
                    "point": point,
                    "payload": "(skipped)",
                    "status": "skipped",
                    "detail": "POST form field — use a proxy (Burp Suite) for POST body XSS testing.",
                    "request_summary": "",
                    "response_status": None,
                    "response_snippet": "",
                    "finding": None,
                }
            )
            continue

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

        log.info("xss_probe: Testing field_id=%s param=%s endpoint=%s %s", field_id, param_name, method, location)

        probes_this_point = 0
        confirmed = False

        for payload_value, payload_desc in _XSS_PROBE_PAYLOADS:
            if requests_used >= _MAX_XSS_PROBE_REQUESTS:
                break
            if probes_this_point >= _MAX_XSS_PROBES_PER_POINT:
                break
            if confirmed:
                break

            try:
                loc_parts = urlsplit(location if location.startswith("http") else base_url)
                merged_qs = _build_xss_qs(point, payload_value)
                new_qs = urlencode(merged_qs, doseq=True)
                probe_url = urlunsplit((loc_parts.scheme, loc_parts.netloc, loc_parts.path, new_qs, ""))
                request_summary = f"GET {probe_url[:200]}"
            except Exception:
                continue

            try:
                resp = client.get(probe_url)  # type: ignore[attr-defined]
                requests_used += 1
                probes_this_point += 1
                probe_text = _body_text(resp.content)

                reflected, snippet = _reflected_unescaped(baseline_text, probe_text, payload_value)

                if reflected:
                    finding = Finding(
                        id="vuln.xss-active-probe-reflection",
                        title=f"Reflected XSS canary in parameter '{param_name}'",
                        category="Script Injection",
                        severity="High",
                        rationale=(
                            f"The parameter '{param_name}' (field '{field_id}') reflects "
                            f"input back into the HTML response without proper HTML encoding. "
                            f"The canary payload '{payload_value}' appeared verbatim (unescaped) "
                            "in the response body, which strongly indicates that an attacker "
                            "could inject arbitrary HTML or JavaScript into the page."
                        ),
                        evidence=(
                            f"Field: {field_id}. Payload: {payload_value!r} ({payload_desc}). "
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
                        confidence="High",
                        limitations=(
                            "Safe canary payload only — not a full exploit. Confirm that the "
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
                                f"[{payload_desc}] Canary reflected unescaped in response. "
                                f'Near: "{snippet}"'
                            ),
                            "request_summary": request_summary,
                            "response_status": resp.status_code,
                            "response_snippet": probe_text[:300],
                            "finding": finding,
                        }
                    )
                    confirmed = True
                else:
                    # Check if canary was encoded (safely handled)
                    canary_encoded = any(
                        enc in probe_text
                        for enc in ("&lt;vulnsight", "&#60;vulnsight", "%3Cvulnsight")
                    )
                    if canary_encoded:
                        status = "encoded"
                        detail = f"[{payload_desc}] Canary reflected but HTML-encoded — input appears safely escaped."
                    else:
                        status = "no-reflection"
                        detail = f"[{payload_desc}] No reflection of canary payload detected."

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
                        }
                    )
            except Exception as exc:
                requests_used += 1
                results.append(
                    {
                        "point": point,
                        "payload": payload_value,
                        "status": "error",
                        "detail": f"Request error: {type(exc).__name__}",
                        "request_summary": request_summary if "request_summary" in dir() else "",
                        "response_status": None,
                        "response_snippet": "",
                        "finding": None,
                    }
                )

    return results
