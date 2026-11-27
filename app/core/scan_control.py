"""Cooperative stop control for long-running scan and probe loops.

The dashboard runs scans as synchronous HTTP requests.  A local operator can
call ``POST /api/scans/stop`` to set a process-wide stop flag; active probe
loops check it between requests and finish early instead of sending more
traffic.  The flag is reset at the beginning of each new scan/probe run.
"""

from __future__ import annotations

import threading

_STOP_LOCK = threading.Lock()
_STOP_REQUESTED = False


def reset_stop() -> None:
    """Clear the stop flag before a new scan or probe run."""
    global _STOP_REQUESTED
    with _STOP_LOCK:
        _STOP_REQUESTED = False


def request_stop() -> None:
    """Ask active scan/probe loops to stop after the current request."""
    global _STOP_REQUESTED
    with _STOP_LOCK:
        _STOP_REQUESTED = True


def is_stop_requested() -> bool:
    """Return True when the operator has requested a stop."""
    with _STOP_LOCK:
        return _STOP_REQUESTED
