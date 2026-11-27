"""Runtime payload-usage accounting for local, interactive assessments.

The dashboard and reports show how many library payloads were actually sent
against how many are available.  Counters are process-wide (the app is a
local single-operator tool) and additionally keyed by scan ID so each report
reflects only the payloads used in that assessment.
"""

from __future__ import annotations

import threading

from .payload_manager import get_payload_statistics

_UNSENT_STATUSES = {"skipped", "not-selected"}
_VULNERABILITIES = ("sqli", "xss")

_LOCK = threading.Lock()
_SESSION: dict[str, int] = {key: 0 for key in _VULNERABILITIES}
_BY_SCAN: dict[str, dict[str, int]] = {}


def _blank() -> dict[str, int]:
    return {key: 0 for key in _VULNERABILITIES}


def _normalise(vulnerability: str) -> str | None:
    key = (vulnerability or "").strip().lower()
    if key in {"sqli", "sql", "sql injection"}:
        return "sqli"
    if key in {"xss", "cross-site scripting", "cross_site_scripting"}:
        return "xss"
    return None


def count_sent_payloads(results: list[dict] | None) -> int:
    """Count payloads that were actually sent, ignoring skipped/not-selected rows."""
    if not results:
        return 0
    return sum(
        1
        for result in results
        if result.get("payload") and str(result.get("status", "")).lower() not in _UNSENT_STATUSES
    )


def record_payload_usage(
    vulnerability: str,
    used: int,
    scan_id: str | None = None,
    replace_scan: bool = False,
) -> None:
    """Record payloads sent for a vulnerability type, optionally per scan."""
    key = _normalise(vulnerability)
    count = max(0, int(used or 0))
    if key is None or count == 0:
        return
    with _LOCK:
        _SESSION[key] += count
        if scan_id:
            if replace_scan:
                _BY_SCAN[scan_id] = _blank()
            _BY_SCAN.setdefault(scan_id, _blank())[key] += count


def reset_scan_usage(scan_id: str) -> None:
    """Clear per-scan counters when a scan is created or replaced."""
    if scan_id:
        with _LOCK:
            _BY_SCAN[scan_id] = _blank()


def get_payload_usage(scan_id: str | None = None) -> dict:
    """Return used/total payload counts for the session and optionally one scan."""
    stats = get_payload_statistics()
    totals = {
        "sqli": int(stats.get("by_vulnerability", {}).get("sqli", 0)),
        "xss": int(stats.get("by_vulnerability", {}).get("xss", 0)),
    }
    with _LOCK:
        session = dict(_SESSION)
        scan = dict(_BY_SCAN.get(scan_id, _blank())) if scan_id else None

    def _section(used: dict[str, int]) -> dict:
        return {key: {"used": used.get(key, 0), "total": totals[key]} for key in _VULNERABILITIES}

    result: dict = {
        "session": _section(session),
        "totals": {
            "used": sum(session.values()),
            "total": sum(totals.values()),
        },
    }
    if scan_id:
        result["scan"] = _section(scan or _blank())
    return result
