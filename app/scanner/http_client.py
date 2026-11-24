"""Bounded HTTP client that pins each connection to an approved DNS answer."""

import http.client
import socket
import ssl
from urllib.parse import urlsplit

from .target_validation import resolve_addresses, validate_target


class HeaderCollection(dict):
    """Case-preserving headers with access to duplicate fields such as Set-Cookie."""

    def __init__(self, pairs):
        super().__init__(pairs)
        self._pairs = pairs

    def getlist(self, name: str) -> list[str]:
        return [value for key, value in self._pairs if key.lower() == name.lower()]


class ScanResponse:
    """Small, bounded response object used by scanner checks."""

    def __init__(self, status_code: int, pairs: list[tuple[str, str]], content: bytes):
        self.status_code = status_code
        self.headers = HeaderCollection(pairs)
        self.raw = type("RawHeaders", (), {"headers": self.headers})()
        self.content = content
        self.is_redirect = 300 <= status_code < 400


class SafeClient:
    """Direct, pinned transport with redirects disabled and bounded reads."""

    def __init__(self, *, local_lab: bool = False, timeout: float = 5, max_bytes: int = 65536):
        self.local_lab, self.timeout, self.max_bytes = local_lab, timeout, max_bytes

    def get(self, url: str) -> ScanResponse:
        """Make one bounded GET, validating and pinning the selected network address."""
        return self._request("GET", url)

    def post(self, url: str, *, data: dict[str, str] | None = None) -> ScanResponse:
        """Make one bounded POST with optional URL-encoded form body."""
        return self._request("POST", url, form_data=data)

    def _request(
        self,
        method: str,
        url: str,
        *,
        form_data: dict[str, str] | None = None,
    ) -> ScanResponse:
        """Internal helper: make one bounded HTTP request with pinned DNS."""
        from urllib.parse import urlencode as _urlencode

        target = validate_target(url, local_lab=self.local_lab)
        parts = urlsplit(target)
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 80)
        records = resolve_addresses(host, port, local_lab=self.local_lab)
        family, socktype, proto, _canonname, sockaddr = records[0]

        class PinnedHTTPConnection(http.client.HTTPConnection):
            def connect(self):
                sock = socket.socket(family, socktype, proto)
                sock.settimeout(self.timeout)
                sock.connect(sockaddr)
                self.sock = sock

        class PinnedHTTPSConnection(http.client.HTTPSConnection):
            def connect(self):
                sock = socket.socket(family, socktype, proto)
                sock.settimeout(self.timeout)
                sock.connect(sockaddr)
                self.sock = self._context.wrap_socket(sock, server_hostname=host)

        connection_type = PinnedHTTPSConnection if parts.scheme == "https" else PinnedHTTPConnection
        kwargs: dict = {"timeout": self.timeout}
        if parts.scheme == "https":
            kwargs["context"] = ssl.create_default_context()
        connection = connection_type(host, port, **kwargs)
        host_header = f"[{host}]" if ":" in host else host
        if parts.port:
            host_header += f":{parts.port}"
        request_target = parts.path or "/"
        if parts.query:
            request_target += "?" + parts.query

        # Build request body and headers
        body_bytes: bytes | None = None
        extra_headers: dict[str, str] = {}
        if form_data is not None:
            body_str = _urlencode(form_data)
            body_bytes = body_str.encode("utf-8")
            extra_headers["Content-Type"] = "application/x-www-form-urlencoded"
            extra_headers["Content-Length"] = str(len(body_bytes))

        try:
            connection.request(
                method,
                request_target,
                body=body_bytes,
                headers={
                    "Host": host_header,
                    "User-Agent": "VulnSight/0.1 (authorized assessment)",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                    **extra_headers,
                },
            )
            response = connection.getresponse()
            body = response.read(self.max_bytes + 1)
            if len(body) > self.max_bytes:
                raise ValueError("Response exceeded configured size limit.")
            return ScanResponse(response.status, response.getheaders(), body)
        finally:
            connection.close()
