#!/usr/bin/env python3
"""local_test_server.py — Minimal HTTP server for VulnSight acceptance testing.

Serves the intentionally vulnerable test page at:
    http://127.0.0.1:8080/?id=1&search=foo&redirect=/home

Usage
-----
    python local_test_server.py          # listen on 127.0.0.1:8080
    python local_test_server.py 9000     # listen on port 9000

Then scan with VulnSight:
    URL: http://127.0.0.1:8080/?id=1&search=foo&redirect=/home
    ☑ Local lab mode

The server returns the same test_target.html for every request path so that
VulnSight can discover all injection-point indicators in a single scan.
Stop with Ctrl-C.
"""

from __future__ import annotations

import http.server
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
_HOST = "127.0.0.1"
_PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080

_THIS_DIR  = Path(__file__).parent
_PAGE_PATH = _THIS_DIR / "XSS Injection" / "test_target.html"


# ---------------------------------------------------------------------------
# Request handler
# ---------------------------------------------------------------------------
class _Handler(http.server.BaseHTTPRequestHandler):
    """Serve test_target.html for every GET request."""

    _html_bytes: bytes | None = None  # cached at class level

    @classmethod
    def _get_html(cls) -> bytes:
        if cls._html_bytes is None:
            cls._html_bytes = _PAGE_PATH.read_bytes()
        return cls._html_bytes

    def do_GET(self) -> None:  # noqa: N802  (stdlib naming convention)
        body = self._get_html()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        # Intentionally weak / missing security headers so VulnSight can
        # exercise its header checks:
        #   - No Content-Security-Policy
        #   - No X-Frame-Options
        #   - No Strict-Transport-Security (HTTP, not HTTPS)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        """Accept POST bodies silently (simulates form submission endpoints)."""
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)  # consume body
        body = b"<html><body><p>OK - form submitted (test server echo)</p></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:  # noqa: ANN201
        """Suppress the default noisy log format, use a compact one instead."""
        print(f"  {self.address_string()} {fmt % args}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    if not _PAGE_PATH.exists():
        print(f"ERROR: test page not found at {_PAGE_PATH}", file=sys.stderr)
        sys.exit(1)

    print("=" * 60)
    print("  VulnSight Acceptance-Test HTTP Server")
    print("=" * 60)
    print(f"  Serving : {_PAGE_PATH}")
    print(f"  Listen  : http://{_HOST}:{_PORT}/")
    print()
    print("  Suggested scan URL:")
    print(f"  http://{_HOST}:{_PORT}/?id=1&search=foo&redirect=/home")
    print()
    print("  ☑ Enable 'Local lab mode' in VulnSight before scanning.")
    print()
    print("  Stop with Ctrl-C")
    print("=" * 60)

    with http.server.HTTPServer((_HOST, _PORT), _Handler) as srv:
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\n  Server stopped.")


if __name__ == "__main__":
    main()
