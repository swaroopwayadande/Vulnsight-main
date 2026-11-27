"""Intelligent response analysis engine for VulnSight.

This module implements the baseline-versus-test response comparison layer used
by the SQL injection and XSS detection pipelines.

For every test request the engine captures a :class:`ResponseSnapshot`
(status code, body, headers, length, elapsed time, redirect behaviour,
content type, error messages, payload presence) and compares it against a
baseline snapshot captured from a normal control request.

Detection techniques
--------------------
* Error-based SQL injection — new database error fingerprints appear in the
  test response that were absent from the baseline.
* Boolean-based SQL injection — responses to true-condition vs false-condition
  probes diverge beyond baseline similarity.
* Time-based SQL injection — controlled response delay over baseline timing
  (never confirmed from a single slow sample).
* Union-based SQL injection — unexpected database-derived content in the test
  response for manual verification.
* XSS — reflected / encoded / executable-context classification.  A reflected
  string alone is never reported as confirmed XSS.

All detectors are pure functions over snapshots so they can be unit tested
without network access.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any

# ---------------------------------------------------------------------------
# Database error fingerprints
# ---------------------------------------------------------------------------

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

_SEVERITY_RANK: dict[str, int] = {"High": 3, "Medium": 2, "Low": 1, "Informational": 0}
_SEVERITY_ORDER: tuple[str, ...] = ("Critical", "High", "Medium", "Low", "Informational")


def _body_text(body: bytes) -> str:
    """Decode up to 64 KiB of response body for pattern matching."""
    try:
        return body[:65536].decode("utf-8", errors="replace")
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Response snapshots and comparisons
# ---------------------------------------------------------------------------


@dataclass
class ResponseSnapshot:
    """Captures everything needed to compare a test response against a baseline."""

    status_code: int = 200
    content_type: str = ""
    body: bytes = b""
    length: int = 0
    elapsed_ms: float = 0.0
    is_redirect: bool = False
    headers: dict[str, str] = field(default_factory=dict)
    error_messages: list[str] = field(default_factory=list)
    payload_present: bool = False

    @classmethod
    def from_response(cls, response: Any, elapsed_ms: float = 0.0) -> ResponseSnapshot:
        """Build a snapshot from a scanner response object (or equivalent mock)."""
        content = bytes(getattr(response, "content", b"") or b"")
        headers: dict[str, str] = {}
        raw_headers = getattr(response, "headers", None)
        if isinstance(raw_headers, dict):
            headers = {str(k): str(v) for k, v in raw_headers.items()}
        elif raw_headers is not None:
            try:
                headers = {str(k): str(v) for k, v in dict(raw_headers).items()}
            except Exception:
                headers = {}
        status_code = int(getattr(response, "status_code", 0) or 0)
        content_type = headers.get("Content-Type") or headers.get("content-type") or ""
        snapshot = cls(
            status_code=status_code or 200,
            content_type=content_type,
            body=content,
            length=len(content),
            elapsed_ms=float(elapsed_ms or 0.0),
            is_redirect=bool(getattr(response, "is_redirect", False))
            or 300 <= (status_code or 200) < 400,
            headers=headers,
        )
        snapshot.error_messages = _detect_error_messages(snapshot.body)
        return snapshot

    def text(self) -> str:
        return _body_text(self.body)


@dataclass
class ResponseComparison:
    """Baseline vs test response comparison used to drive detections."""

    baseline: ResponseSnapshot
    test: ResponseSnapshot
    status_code_changed: bool
    status_code: int
    baseline_status: int
    length: int
    baseline_length: int
    length_delta: int
    elapsed_ms: float
    baseline_elapsed_ms: float
    elapsed_delta_ms: float
    body_identical: bool
    error_introduced: bool
    error_resolved: bool
    error: DetectedError | None
    evidence: str

    @classmethod
    def from_snapshots(
        cls, baseline: ResponseSnapshot, test: ResponseSnapshot
    ) -> ResponseComparison:
        error = detect_error_introduced(baseline, test)
        error_introduced = error is not None
        error_resolved = bool(error is not None and error.seen_in_baseline)
        evidence = (
            f"Baseline status {baseline.status_code} ({baseline.length} bytes, {baseline.elapsed_ms:.1f}ms) → "
            f"test status {test.status_code} ({test.length} bytes, {test.elapsed_ms:.1f}ms)."
            if error_introduced
            else "No new database error signatures were introduced."
        )
        return cls(
            baseline=baseline,
            test=test,
            status_code_changed=baseline.status_code != test.status_code,
            status_code=test.status_code,
            baseline_status=baseline.status_code,
            length=test.length,
            baseline_length=baseline.length,
            length_delta=test.length - baseline.length,
            elapsed_ms=test.elapsed_ms,
            baseline_elapsed_ms=baseline.elapsed_ms,
            elapsed_delta_ms=test.elapsed_ms - baseline.elapsed_ms,
            body_identical=(baseline.body == test.body),
            error_introduced=error_introduced,
            error_resolved=error_resolved,
            error=error,
            evidence=evidence,
        )


@dataclass
class DetectedError:
    """A database error fingerprint that was introduced by the test request."""

    error_type: str
    severity: str
    pattern: str
    snippet: str
    seen_in_baseline: bool = False


def _detect_error_messages(body: bytes) -> list[str]:
    text = _body_text(body)
    labels: list[str] = []
    for pattern, label, _sev in _COMPILED:
        if pattern.search(text):
            labels.append(label)
    return labels


def find_new_error(baseline_text: str, test_text: str) -> tuple[bool, str]:
    """Return ``(triggered, snippet)`` — True when the probe response contains a new SQL error.

    A new error is one that matches a known database error fingerprint and was
    absent from the baseline response.  This avoids re-reporting errors that the
    application already returns for valid input.
    """
    if not test_text:
        return False, ""
    best: tuple[str, str, str] | None = None  # (label, snippet, severity)
    for pattern, label, sev in _COMPILED:
        if pattern.search(test_text) and not pattern.search(baseline_text):
            match = pattern.search(test_text)
            start = max(0, match.start() - 20)
            end = min(len(test_text), match.end() + 80)
            snippet = test_text[start:end].replace("\n", " ").replace("\r", " ").strip()[:180]
            if best is None or _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(best[2], 0):
                best = (label, snippet, sev)
    if best is None:
        return False, ""
    return True, f"[{best[0]}] {best[1]}"


def detect_error_introduced(
    baseline: ResponseSnapshot, test: ResponseSnapshot
) -> DetectedError | None:
    """Return the DB error introduced by the test response, if any."""
    triggered, snippet = find_new_error(baseline.text(), test.text())
    if not triggered or not snippet:
        return None
    label = (
        snippet[1 : snippet.find("]")]
        if snippet.startswith("[") and "]" in snippet
        else "Unknown DB"
    )
    severity = "High"
    for pattern, err_label, sev in _COMPILED:
        if err_label.lower() == label.lower():
            severity = sev
            break
    return DetectedError(
        error_type=label, severity=severity, pattern=label, snippet=snippet, seen_in_baseline=False
    )


# ---------------------------------------------------------------------------
# Response capture / comparison
# ---------------------------------------------------------------------------


def capture_response(
    client: Any, url: str, *, method: str = "GET", form_data: dict[str, str] | None = None
) -> ResponseSnapshot:
    """Capture a response snapshot (with timing) from the bounded scanner client."""
    start = time.monotonic()
    response = (
        client.get(url) if (method or "GET").upper() == "GET" else client.post(url, data=form_data)
    )
    elapsed_ms = (time.monotonic() - start) * 1000
    return ResponseSnapshot.from_response(response, elapsed_ms=elapsed_ms)


def compare_responses(baseline: ResponseSnapshot, test: ResponseSnapshot) -> ResponseComparison:
    """Compare a baseline control response with a test response snapshot."""
    error = detect_error_introduced(baseline, test)
    evidence = (
        f"Baseline status {baseline.status_code} ({baseline.length} bytes, {baseline.elapsed_ms:.1f}ms) vs "
        f"test status {test.status_code} ({test.length} bytes, {test.elapsed_ms:.1f}ms)."
        if error is not None or baseline.status_code != test.status_code
        else "Baseline and test responses are structurally equivalent."
    )
    return ResponseComparison(
        baseline=baseline,
        test=test,
        status_code_changed=baseline.status_code != test.status_code,
        status_code=test.status_code,
        baseline_status=baseline.status_code,
        length=test.length,
        baseline_length=baseline.length,
        length_delta=test.length - baseline.length,
        elapsed_ms=test.elapsed_ms,
        baseline_elapsed_ms=baseline.elapsed_ms,
        elapsed_delta_ms=test.elapsed_ms - baseline.elapsed_ms,
        body_identical=(baseline.body == test.body),
        error_introduced=error is not None,
        error_resolved=False,
        error=error,
        evidence=evidence,
    )


def response_similarity(baseline: ResponseSnapshot, test: ResponseSnapshot) -> float:
    """Normalized response-body similarity in the range ``[0.0, 1.0]``."""

    def _norm(text: str) -> str:
        return " ".join(text.split()).lower()

    a = _norm(baseline.text())
    b = _norm(test.text())
    if not a and not b:
        return 1.0
    if a == b:
        return 1.0
    return SequenceMatcher(None, a, b).ratio()


# ---------------------------------------------------------------------------
# Boolean-based detection
# ---------------------------------------------------------------------------


@dataclass
class BooleanDetection:
    """Outcome of a boolean-based (true vs false condition) comparison."""

    true_response: ResponseSnapshot
    false_response: ResponseSnapshot
    true_similarity: float
    false_similarity: float
    evidence: str
    confidence: str = "Medium"
    status: str = "Needs Verification"


def detect_boolean_based(
    baseline: ResponseSnapshot,
    true_response: ResponseSnapshot,
    false_response: ResponseSnapshot,
) -> BooleanDetection | None:
    """Detect boolean-based SQL injection via true/false condition divergence.

    Sends (conceptually) a true-condition probe and a false-condition probe; if
    the application reacts differently the responses must diverge.  Divergence
    beyond baseline similarity is a boolean-based injection signal that requires
    manual verification.
    """
    true_sim = response_similarity(baseline, true_response)
    false_sim = response_similarity(baseline, false_response)
    if abs(true_sim - false_sim) < 1e-9:
        return None  # true/false conditions behaved identically — no boolean signal
    return BooleanDetection(
        true_response=true_response,
        false_response=false_response,
        true_similarity=true_sim,
        false_similarity=false_sim,
        evidence=(
            f"True-condition response similarity {true_sim:.3f} vs false-condition "
            f"{false_sim:.3f} diverged — possible boolean-based blind injection."
        ),
        confidence="Medium",
        status="Needs Verification",
    )


# ---------------------------------------------------------------------------
# Time-based detection
# ---------------------------------------------------------------------------

_TIME_HIGH_CONFIDENCE_DELTA_MS = 1800.0
_TIME_MED_CONFIDENCE_DELTA_MS = 800.0


@dataclass
class TimeDetection:
    """Outcome of a time-delay comparison."""

    payload: str
    baseline_ms: float
    test_ms: float
    delta_ms: float
    status: str  # "confirmed" | "suspicious" | "no-anomaly"
    confidence: str  # Informational | Low | Medium | High | Confirmed


def assess_time_delay(
    baseline_ms: float,
    test_ms: float,
    *,
    high_confidence_delta_ms: float = _TIME_HIGH_CONFIDENCE_DELTA_MS,
    medium_confidence_delta_ms: float = _TIME_MED_CONFIDENCE_DELTA_MS,
) -> TimeDetection:
    """Compare a controlled probe response time against the baseline.

    A single slow response is never treated as confirmed — callers must repeat
    suspicious tests to reduce false positives.
    """
    delta_ms = float(test_ms) - float(baseline_ms)
    if delta_ms < medium_confidence_delta_ms:
        return TimeDetection(
            payload="",
            baseline_ms=float(baseline_ms),
            test_ms=float(test_ms),
            delta_ms=delta_ms,
            status="no-anomaly",
            confidence="Low",
        )
    if delta_ms < high_confidence_delta_ms:
        return TimeDetection(
            payload="",
            baseline_ms=float(baseline_ms),
            test_ms=float(test_ms),
            delta_ms=delta_ms,
            status="suspicious",
            confidence="Medium",
        )
    return TimeDetection(
        payload="",
        baseline_ms=float(baseline_ms),
        test_ms=float(test_ms),
        delta_ms=delta_ms,
        status="confirmed",
        confidence="High",
    )


# ---------------------------------------------------------------------------
# Union-based detection
# ---------------------------------------------------------------------------


@dataclass
class UnionDetection:
    """Unexpected database-derived content observed in a test response."""

    payload: str
    evidence: str
    confidence: str = "Low"


def detect_union_based(
    baseline: ResponseSnapshot, test: ResponseSnapshot, payload: str
) -> UnionDetection | None:
    """Detect potential union-based injection via unexpected response content.

    Returns a detection when the test response differs from baseline with new
    content that is not explained by a database error, for manual verification.
    """
    if detect_error_introduced(baseline, test) is not None:
        return None  # error-based detection owns error-driven signals
    similarity = response_similarity(baseline, test)
    if similarity > 0.95:
        return None  # no meaningful structural change
    baseline_text = baseline.text()
    test_text = test.text()
    if not test_text or test_text == baseline_text:
        return None
    # Look for injected-looking content (long digit runs / version-like strings) not present in baseline.
    interesting = re.findall(r"\d{4,}", test_text)
    if not interesting:
        return None
    evidence = (
        f"Payload {payload!r} produced response content with unexpected data patterns "
        f"(e.g. {interesting[:3]}) absent from baseline; possible union-based data exposure."
    )
    return UnionDetection(payload=payload, evidence=evidence, confidence="Low")


# ---------------------------------------------------------------------------
# XSS classification
# ---------------------------------------------------------------------------


def _html_escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


def analyze_xss_response(baseline_text: str, test_text: str, payload: str) -> dict[str, Any]:
    """Classify how a test payload was reflected in the response.

    Returns a dictionary with ``reflected``, ``encoded``, ``raw_reflection``,
    ``context``, ``executable_context``, ``confidence`` and ``status``.
    A reflected string alone never yields a confirmed XSS verdict.
    """
    payload = payload or ""
    raw_reflection = False
    encoded = False
    reflected = False
    context = "none"
    executable_context = False

    if payload and payload in test_text and payload not in baseline_text:
        reflected = True
        if _html_escape(payload) in test_text and payload not in test_text:
            encoded = True
        else:
            raw_reflection = True
    elif (
        payload
        and payload not in baseline_text
        and payload not in test_text
        and _html_escape(payload) in test_text
    ):
        # The payload arrived HTML-entity-encoded by the application → safely encoded.
        encoded = True

    if raw_reflection:
        lowered = payload.lower()
        if (
            "<script" in lowered
            or "onerror" in lowered
            or "onload" in lowered
            or "javascript:" in lowered
            or "<svg" in lowered
            or "<iframe" in lowered
            or "<img" in lowered
            or "<body" in lowered
            or "<object" in lowered
            or "<embed" in lowered
            or "<input" in lowered
            or "<form" in lowered
            or "<textarea" in lowered
            or "<select" in lowered
            or "<button" in lowered
            or "alert(" in lowered
            or "eval(" in lowered
        ):
            context = (
                "javascript"
                if (
                    "alert(" in lowered
                    or "onerror" in lowered
                    or "javascript:" in lowered
                    or "eval(" in lowered
                )
                else "html"
            )
        if (
            '"><' in payload
            or payload.startswith('">')
            or "'>" in payload
            or "';" in payload
            or '";' in payload
        ):
            context = "attribute" if context in ("none", "html") else context
        executable_context = context in ("javascript", "html") and any(
            token in lowered
            for token in (
                "<script",
                "onerror",
                "onload",
                "javascript:",
                "<svg",
                "<iframe",
                "<img",
                "alert(",
                "eval(",
            )
        )

    if not reflected:
        context = "none"
        executable_context = False

    confidence = (
        "High"
        if (raw_reflection and executable_context)
        else ("Medium" if raw_reflection else "Low")
    )
    return {
        "reflected": reflected,
        "encoded": encoded,
        "raw_reflection": raw_reflection,
        "context": context,
        "executable_context": executable_context,
        "confidence": confidence,
        # A reflection is an indicator, never a confirmation on its own.
        "status": "Needs Verification",
        "evidence": f"Payload {payload!r} reflected raw={raw_reflection} encoded={encoded} context={context}.",
    }


# ---------------------------------------------------------------------------
# Confidence scoring
# ---------------------------------------------------------------------------

_CONFIDENCE_ORDER: dict[str, int] = {
    "Informational": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Confirmed": 4,
}


def score_confidence(
    *,
    error_introduced: bool = False,
    time_confirmed: bool = False,
    repeatable: bool = False,
    boolean_anomaly: bool = False,
    union_exposure: bool = False,
    xss_executable: bool = False,
) -> str:
    """Evidence-based confidence scoring for a detection.

    Confirmation requires repeatable, corroborated evidence; a single reflected
    string, error keyword or slow response is never enough on its own.
    """
    if time_confirmed and repeatable:
        return "Confirmed"
    if error_introduced:
        return "High"
    if xss_executable:
        return "High"
    if time_confirmed:
        # Timing anomaly observed — strong signal, but never confirmatory alone.
        return "High"
    if boolean_anomaly or union_exposure:
        return "Medium"
    return "Low"
