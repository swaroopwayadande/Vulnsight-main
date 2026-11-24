"""Headless-browser page crawler for VulnSight.

This module uses Playwright (Chromium) to render a page fully with JavaScript,
then extracts ALL input-capable elements including those injected dynamically by
frontend frameworks (React, Angular, Vue, etc.).

Graceful degradation
--------------------
If Playwright is not installed the caller receives a ``PlaywrightUnavailable``
exception, allowing the caller to fall back to the static HTML parser.

Separation of concerns
-----------------------
Crawling (field discovery) and testing (injection probing) are strictly separate:
``crawl_page()`` only reads — it never sends any test payload.

Authorized use only
-------------------
This tool is designed for use on systems the operator owns or has explicit written
permission to test.  Using it without authorization may be illegal.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urljoin, urlsplit


# ---------------------------------------------------------------------------
# Public exception
# ---------------------------------------------------------------------------

class PlaywrightUnavailable(ImportError):
    """Raised when playwright is not installed or browsers are not available."""


# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

@dataclass
class CrawlResult:
    """Everything discovered by crawling one page.

    ``fields`` uses the same dict schema as ``find_injection_points()`` so it
    can be passed directly to ``probe_injection_points()`` / ``probe_xss_points()``.
    """

    fields: list[dict] = field(default_factory=list)
    """Injection-point dicts with field_id, name, source, method, location, …"""

    api_hints: list[str] = field(default_factory=list)
    """API endpoint strings detected in inline script text (e.g. '/api/users')."""

    page_title: str = ""
    """<title> of the rendered page (after JS execution)."""

    final_url: str = ""
    """Actual URL after any JS-driven redirects."""

    errors: list[str] = field(default_factory=list)
    """Non-fatal warnings / errors encountered during crawl."""


# ---------------------------------------------------------------------------
# JS API-hint extractor
# ---------------------------------------------------------------------------

# Patterns that look like API endpoint strings in JS source
_API_HINT_RE = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|\.open)\s*\(\s*['"`]([^'"`\s]{3,200})['"`]"""
    r"""|['"`](/api/[^'"`\s]{2,200})['"`]"""
    r"""|['"`](/rest/[^'"`\s]{2,200})['"`]""",
    re.IGNORECASE,
)


def _extract_api_hints(scripts: list[str], base_url: str) -> list[str]:
    """Extract candidate API endpoint strings from inline/external script text."""
    seen: set[str] = set()
    hints: list[str] = []
    for src in scripts:
        for m in _API_HINT_RE.finditer(src):
            raw = next(g for g in m.groups() if g)
            # Resolve relative paths
            if raw.startswith("/") or raw.startswith("http"):
                canonical = urljoin(base_url, raw)
            else:
                continue  # skip relative non-path strings
            if canonical not in seen:
                seen.add(canonical)
                hints.append(canonical)
    return hints[:50]  # cap to 50 hints


# ---------------------------------------------------------------------------
# Field-ID counter (same scheme as find_injection_points)
# ---------------------------------------------------------------------------

def _make_field_id_factory() -> "function":  # type: ignore[return]
    counter = 0

    def next_id() -> str:
        nonlocal counter
        counter += 1
        return f"F{counter:03d}"

    return next_id


# ---------------------------------------------------------------------------
# Risk classification (mirrors sql_injection.py logic)
# ---------------------------------------------------------------------------

_HIGH_RISK_TYPES = {
    "text", "search", "email", "number", "tel", "url",
    "password", "hidden", "textarea", "contenteditable",
}

_HIGH_RISK_NAMES_RE = re.compile(
    r"""^(?:id|user(?:name|_id)?|uid|pid|product|item|cat(?:egory)?|
    search|q|query|keyword|page|limit|offset|sort|order|filter|
    name|email|login|pass(?:word)?|token|ref|from|to|date|
    start|end|type|status|role|group|tag|slug|sku|code|key|hash|
    account|profile|customer|invoice|order|report|view|mode|
    lang|locale|currency|price|amount|qty|quantity)$""",
    re.VERBOSE | re.IGNORECASE,
)


def _risk(name: str, itype: str) -> str:
    if itype in _HIGH_RISK_TYPES or _HIGH_RISK_NAMES_RE.match(name or ""):
        return "High"
    return "Low"


# ---------------------------------------------------------------------------
# Main crawl function
# ---------------------------------------------------------------------------

def crawl_page(
    url: str,
    *,
    local_lab: bool = False,
    timeout_ms: int = 15_000,
    wait_until: str = "networkidle",
) -> CrawlResult:
    """Render *url* with a headless Chromium browser and extract all input fields.

    Parameters
    ----------
    url:
        The page to crawl.  Must be a fully-qualified HTTP/HTTPS URL.
    local_lab:
        When ``True`` the browser is allowed to access loopback addresses.
    timeout_ms:
        Maximum milliseconds to wait for the page to reach *wait_until*.
    wait_until:
        Playwright ``wait_until`` value.  ``"networkidle"`` waits for no
        in-flight network requests for 500 ms after load.

    Returns
    -------
    CrawlResult
        Contains the discovered fields, API hints, page title, and final URL.

    Raises
    ------
    PlaywrightUnavailable
        When Playwright or the Chromium browser is not available.
    ValueError
        When *url* does not start with ``http://`` or ``https://``.
    """
    # Validate scheme before importing playwright so the error is clear
    if not (url.startswith("http://") or url.startswith("https://")):
        raise ValueError(f"URL must start with http:// or https://: {url!r}")

    if local_lab is False and urlsplit(url).hostname in ("localhost", "127.0.0.1", "::1"):
        raise ValueError(
            "Loopback addresses are only allowed in local-lab mode. "
            "Enable 'Local lab mode' to crawl localhost targets."
        )

    # Import Playwright lazily so the module can be imported even without it
    try:
        from playwright.sync_api import sync_playwright, Error as PlaywrightError  # noqa: PLC0415
    except ImportError as exc:
        raise PlaywrightUnavailable(
            "Playwright is not installed. Run: pip install 'playwright>=1.49' "
            "and then: playwright install chromium"
        ) from exc

    result = CrawlResult(final_url=url)
    _next_field_id = _make_field_id_factory()
    parts = urlsplit(url)
    base_origin = f"{parts.scheme}://{parts.netloc}"

    # -- URL query-string parameters (from the original URL) ----------------
    qs_params = parse_qs(parts.query, keep_blank_values=True)
    for param_name in qs_params:
        result.fields.append({
            "field_id": _next_field_id(),
            "source": "URL parameter",
            "name": param_name,
            "element_id": "",
            "form_id": "",
            "form_index": 0,
            "input_type": "url-param",
            "hidden": False,
            "default_value": qs_params[param_name][0] if qs_params[param_name] else "",
            "required": False,
            "maxlength": None,
            "pattern": None,
            "location": url,
            "method": "GET",
            "risk": _risk(param_name, "url-param"),
            "note": f"URL query-string parameter '{param_name}'.",
        })

    # -- Headless browser crawl ---------------------------------------------
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            context = browser.new_context(
                user_agent="VulnSight/0.1 (authorized assessment; headless crawler)",
                ignore_https_errors=True,
            )
            page = context.new_page()

            # Navigate
            try:
                response = page.goto(url, wait_until=wait_until, timeout=timeout_ms)
            except PlaywrightError as exc:
                # Try again with a more lenient wait
                try:
                    response = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                    result.errors.append(f"networkidle timed out, fell back to domcontentloaded: {exc}")
                except PlaywrightError as exc2:
                    result.errors.append(f"Navigation failed: {exc2}")
                    browser.close()
                    return result

            result.final_url = page.url
            result.page_title = page.title()

            # -- Extract inline script text for API hints -------------------
            script_texts: list[str] = page.evaluate("""() => {
                return [...document.querySelectorAll('script:not([src])')].map(s => s.textContent);
            }""")
            result.api_hints = _extract_api_hints(script_texts or [], result.final_url)

            # -- Extract all forms + their fields ---------------------------
            forms_data: list[dict] = page.evaluate("""() => {
                const results = [];
                const forms = [...document.forms];
                forms.forEach((form, formIndex) => {
                    const formInfo = {
                        form_id: form.id || form.getAttribute('name') || '',
                        form_index: formIndex + 1,
                        action: form.action || '',
                        method: (form.method || 'GET').toUpperCase(),
                        inputs: []
                    };
                    // All form-associated elements
                    const els = [...form.elements];
                    els.forEach(el => {
                        const tag = el.tagName.toLowerCase();
                        if (!['input', 'textarea', 'select'].includes(tag)) return;
                        const name = el.name || el.id || '';
                        if (!name) return;
                        formInfo.inputs.push({
                            tag,
                            name,
                            element_id: el.id || '',
                            type: el.type || (tag === 'textarea' ? 'textarea' : 'select'),
                            value: el.value || el.defaultValue || '',
                            placeholder: el.placeholder || '',
                            required: el.required,
                            maxlength: el.maxLength > 0 ? el.maxLength : null,
                            pattern: el.pattern || null,
                            hidden: el.type === 'hidden' || el.style.display === 'none',
                            disabled: el.disabled
                        });
                    });
                    results.push(formInfo);
                });
                return results;
            }""")

            # -- Extract contenteditable elements (outside forms) -----------
            editable_data: list[dict] = page.evaluate("""() => {
                return [...document.querySelectorAll('[contenteditable="true"],[contenteditable=""]')]
                    .filter(el => !el.closest('form'))
                    .map((el, i) => ({
                        name: el.id || el.getAttribute('aria-label') || el.getAttribute('data-field') || `contenteditable-${i+1}`,
                        element_id: el.id || '',
                        value: el.innerText || '',
                        placeholder: el.getAttribute('placeholder') || el.getAttribute('aria-placeholder') || ''
                    }));
            }""")

            # -- Extract standalone inputs outside any form -----------------
            orphan_data: list[dict] = page.evaluate("""() => {
                return [...document.querySelectorAll('input,textarea,select')]
                    .filter(el => !el.form)
                    .map(el => ({
                        tag: el.tagName.toLowerCase(),
                        name: el.name || el.id || '',
                        element_id: el.id || '',
                        type: el.type || el.tagName.toLowerCase(),
                        value: el.value || el.defaultValue || '',
                        placeholder: el.placeholder || '',
                        required: el.required,
                        maxlength: el.maxLength > 0 ? el.maxLength : null,
                        pattern: el.pattern || null,
                        hidden: el.type === 'hidden',
                        disabled: el.disabled
                    }))
                    .filter(el => el.name);
            }""")

            context.close()
            browser.close()

    except PlaywrightUnavailable:
        raise
    except Exception as exc:
        result.errors.append(f"Browser crawl error: {type(exc).__name__}: {exc}")
        return result

    # -- Convert raw browser data to injection-point dicts ------------------
    final_parts = urlsplit(result.final_url)

    for form in (forms_data or []):
        form_action = form.get("action", "") or result.final_url
        # Resolve relative action URLs
        if form_action and not (form_action.startswith("http://") or form_action.startswith("https://")):
            form_action = urljoin(result.final_url, form_action)
        method = (form.get("method") or "GET").upper()
        form_id = form.get("form_id", "") or f"form-{form.get('form_index', 0)}"
        form_index = form.get("form_index", 0)

        for inp in form.get("inputs", []):
            if inp.get("disabled"):
                continue
            name = inp.get("name", "").strip()
            if not name:
                continue
            itype = (inp.get("type") or "text").lower()
            result.fields.append({
                "field_id": _next_field_id(),
                "source": "Form field",
                "name": name,
                "element_id": inp.get("element_id", ""),
                "form_id": form_id,
                "form_index": form_index,
                "input_type": itype,
                "hidden": inp.get("hidden", False),
                "default_value": inp.get("value", ""),
                "placeholder": inp.get("placeholder", ""),
                "required": inp.get("required", False),
                "maxlength": inp.get("maxlength"),
                "pattern": inp.get("pattern"),
                "location": form_action,
                "method": method,
                "risk": _risk(name, itype),
                "note": (
                    f"Form field '{name}' (type={itype}) "
                    f"in form '{form_id}' → {method} {form_action}"
                ),
            })

    # Orphan inputs (outside any form) — treated as GET URL params
    for inp in (orphan_data or []):
        if inp.get("disabled"):
            continue
        name = inp.get("name", "").strip()
        if not name:
            continue
        itype = (inp.get("type") or "text").lower()
        result.fields.append({
            "field_id": _next_field_id(),
            "source": "Orphan input",
            "name": name,
            "element_id": inp.get("element_id", ""),
            "form_id": "",
            "form_index": 0,
            "input_type": itype,
            "hidden": inp.get("hidden", False),
            "default_value": inp.get("value", ""),
            "placeholder": inp.get("placeholder", ""),
            "required": inp.get("required", False),
            "maxlength": inp.get("maxlength"),
            "pattern": inp.get("pattern"),
            "location": result.final_url,
            "method": "GET",
            "risk": _risk(name, itype),
            "note": (
                f"Orphan input '{name}' (type={itype}) — not inside a form. "
                "Likely used via JavaScript fetch/XHR."
            ),
        })

    # Contenteditable elements
    for ce in (editable_data or []):
        name = ce.get("name", "").strip()
        if not name:
            continue
        result.fields.append({
            "field_id": _next_field_id(),
            "source": "contenteditable",
            "name": name,
            "element_id": ce.get("element_id", ""),
            "form_id": "",
            "form_index": 0,
            "input_type": "contenteditable",
            "hidden": False,
            "default_value": ce.get("value", ""),
            "placeholder": ce.get("placeholder", ""),
            "required": False,
            "maxlength": None,
            "pattern": None,
            "location": result.final_url,
            "method": "GET",
            "risk": "Medium",
            "note": f"contenteditable element '{name}' — may feed into JS-based submission.",
        })

    return result
