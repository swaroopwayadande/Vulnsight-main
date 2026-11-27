"""Tests for payload API endpoints and scanner integration with the payload manager."""

from __future__ import annotations

from app import main
from app.core.payload_manager import get_payload_statistics
from app.core.scan_control import is_stop_requested, reset_stop
from app.scanner.script_injection import probe_xss_points
from app.scanner.sql_injection import probe_injection_points


class _MockResp:
    def __init__(self, body: bytes, status: int = 200):
        self.content = body
        self.status_code = status


class _MockClient:
    def __init__(self, body: bytes = b"<html><body>hi</body></html>"):
        self._body = body
        self.requests: list[str] = []

    def get(self, url: str):
        self.requests.append(url)
        return _MockResp(self._body)


class _SqlMockClient(_MockClient):
    """First request = clean baseline; subsequent requests = error responses (probes)."""

    def __init__(self, body: bytes = b"<html><body>hi</body></html>"):
        super().__init__(body)
        self._baseline_done = False

    def get(self, url: str):
        self.requests.append(url)
        if self._baseline_done:
            # Simulate a backend that returns a database error only once a
            # malicious payload reaches the query string.
            return _MockResp(b"<html><body>You have an error in your SQL syntax</body></html>")
        self._baseline_done = True
        return _MockResp(self._body)


class _XssMockClient(_MockClient):
    """First request = clean baseline (no canary); subsequent = reflected canary response."""

    def __init__(self, body: bytes = b"<html><body>hi</body></html>"):
        super().__init__(body)
        self._baseline_done = False

    def get(self, url: str):
        self.requests.append(url)
        if self._baseline_done:
            return _MockResp(b"<html><body><script>alert(document.domain)</script></body></html>")
        self._baseline_done = True
        return _MockResp(self._body)


class TestPayloadEndpoints:
    def test_payload_status_returns_statistics(self):
        data = main.payload_status()
        assert data["payload_count"] > 0
        assert data["sqli_total"] > 0
        assert data["xss_total"] > 0
        assert data["last_reload_utc"] is not None
        assert isinstance(data["errors"], list)

    def test_payload_status_includes_categories_by_vulnerability(self):
        data = main.payload_status()
        ctr = data["categories_by_vulnerability"]
        assert "error_based" in ctr["sqli"]
        assert "reflected_xss" in ctr["xss"]

    def test_payload_reload_returns_ok_and_statistics(self):
        data = main.payload_reload()
        assert data["ok"] is True
        assert data["reloaded"] is True
        assert data["statistics"]["total"] > 0

    def test_scan_request_accepts_sqli_categories(self):
        payload = main.ScanRequest(
            url="https://example.test",
            authorized=True,
            sqli_categories=["error_based"],
        )
        assert payload.sqli_categories == ["error_based"]


class TestScannerUsesPayloadManager:
    def test_error_based_category_probe_uses_manager_payloads(self):
        client = _MockClient(b"<html><body>hi</body></html>")
        results = probe_injection_points(
            injection_points=[
                {
                    "source": "URL parameter",
                    "name": "id",
                    "location": "http://example.test/",
                    "method": "GET",
                    "risk": "High",
                    "note": "test",
                }
            ],
            client=client,
            base_url="http://example.test/?id=1",
            categories=["error_based"],
        )
        # Clean responses → no findings, but probes ran through resolved payloads.
        assert all(r["finding"] is None for r in results)

    def test_error_based_category_probe_triggers_on_new_error(self):
        client = _SqlMockClient()
        results = probe_injection_points(
            injection_points=[
                {
                    "source": "URL parameter",
                    "name": "id",
                    "location": "http://example.test/",
                    "method": "GET",
                    "risk": "High",
                    "note": "test",
                }
            ],
            client=client,
            base_url="http://example.test/?id=1",
            categories=["error_based"],
        )
        triggered = [r for r in results if r["status"] == "triggered"]
        assert triggered, "Expected an error-based trigger from manager-resolved payloads"

    def test_xss_category_probe_reflects(self):
        client = _XssMockClient()
        results = probe_xss_points(
            xss_points=[
                {
                    "source": "URL parameter",
                    "name": "q",
                    "location": "http://example.test/",
                    "method": "GET",
                    "risk": "Medium",
                    "note": "test",
                }
            ],
            client=client,
            base_url="http://example.test/?q=hello",
            categories=["reflected_xss"],
        )
        reflected = [r for r in results if r["status"] == "reflected"]
        assert reflected, "Expected a reflected XSS result from manager-resolved payloads"
        assert reflected[0]["finding"] is not None
        assert reflected[0]["finding"].status == "Needs Verification"


class TestBooleanAndUnionDetection:
    def test_boolean_based_category_reports_needs_verification(self):
        class _BooleanClient(_MockClient):
            def get(self, url: str):
                self.requests.append(url)
                if "1%3D2" in url or "1=2" in url:
                    return _MockResp(b"<html><body>different result set</body></html>")
                return _MockResp(b"<html><body>normal result set</body></html>")

        client = _BooleanClient()
        results = probe_injection_points(
            injection_points=[
                {
                    "source": "URL parameter",
                    "name": "id",
                    "location": "http://example.test/",
                    "method": "GET",
                    "risk": "High",
                    "note": "test",
                }
            ],
            client=client,
            base_url="http://example.test/?id=1",
            categories=["boolean_based"],
        )
        signals = [r for r in results if r["status"] == "requires-verification"]
        assert signals, "Expected a boolean divergence signal"
        assert signals[0]["finding"].status == "Needs Verification"
        assert signals[0]["finding"].technique == "Boolean-based blind SQL injection"

    def test_union_based_category_reports_low_confidence(self):
        class _UnionClient(_MockClient):
            def get(self, url: str):
                self.requests.append(url)
                if len(self.requests) > 1:
                    return _MockResp(b"<html><body>user id 12345678</body></html>")
                return _MockResp(b"<html><body>Welcome</body></html>")

        client = _UnionClient()
        results = probe_injection_points(
            injection_points=[
                {
                    "source": "URL parameter",
                    "name": "id",
                    "location": "http://example.test/",
                    "method": "GET",
                    "risk": "High",
                    "note": "test",
                }
            ],
            client=client,
            base_url="http://example.test/?id=1",
            categories=["union_based"],
        )
        signals = [r for r in results if r["status"] == "requires-verification"]
        assert signals, "Expected a union-based signal"
        assert signals[0]["finding"].confidence == "Low"
        assert signals[0]["finding"].technique == "Union-based SQL injection"


def test_get_payload_statistics_helper():
    assert get_payload_statistics()["total"] > 0


def test_stop_endpoint_sets_flag_and_reset_clears_it():
    try:
        data = main.scan_stop()
        assert data == {"ok": True, "stop_requested": True}
        assert is_stop_requested() is True
    finally:
        reset_stop()
    assert is_stop_requested() is False
