"""Tests for active SQL injection probe and engine URL redaction."""

from __future__ import annotations

import socket
from types import SimpleNamespace

from app.scanner import engine
from app.scanner.sql_injection import (
    _contains_new_sql_error,
    probe_injection_points,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _MockResp:
    """Minimal mock HTTP response."""

    def __init__(self, body: bytes, status: int = 200):
        self.content = body
        self.status_code = status


class _MockClient:
    """Simple mock client that returns preset responses keyed by URL."""

    def __init__(self, responses: dict[str, _MockResp], default_body: bytes = b"<html></html>"):
        self._responses = responses
        self._default_body = default_body
        self.requests: list[str] = []
        self.post_requests: list[tuple[str, dict]] = []

    def get(self, url: str) -> _MockResp:
        self.requests.append(url)
        return self._responses.get(url, _MockResp(self._default_body))

    def post(self, url: str, data: dict | None = None) -> _MockResp:
        self.post_requests.append((url, data or {}))
        self.requests.append(url)
        return self._responses.get(url, _MockResp(self._default_body))


# ---------------------------------------------------------------------------
# _contains_new_sql_error
# ---------------------------------------------------------------------------


class TestContainsNewSqlError:
    def test_new_error_in_probe(self):
        baseline = "<html><body>Welcome</body></html>"
        probe = "<html><body>You have an error in your SQL syntax</body></html>"
        triggered, snippet = _contains_new_sql_error(baseline, probe)
        assert triggered is True
        assert snippet  # non-empty evidence

    def test_same_error_in_both_not_triggered(self):
        text = "<html>You have an error in your SQL syntax</html>"
        triggered, _ = _contains_new_sql_error(text, text)
        assert triggered is False

    def test_no_errors_anywhere(self):
        triggered, _ = _contains_new_sql_error("clean page", "also clean")
        assert triggered is False

    def test_oracle_error_new(self):
        triggered, snippet = _contains_new_sql_error(
            "normal", "ORA-00942: table or view does not exist"
        )
        assert triggered is True
        assert "Oracle" in snippet


# ---------------------------------------------------------------------------
# probe_injection_points
# ---------------------------------------------------------------------------


class TestProbeInjectionPoints:
    BASE_URL = "http://example.test/?id=1"

    def _url_param_point(self, name: str = "id") -> dict:
        return {
            "source": "URL parameter",
            "name": name,
            "location": "http://example.test/",
            "method": "GET",
            "risk": "High",
            "note": "test",
        }

    def _form_point(self) -> dict:
        return {
            "source": "Form field",
            "name": "search",
            "location": "/search",
            "method": "POST",
            "risk": "Medium",
            "note": "test",
        }

    def test_form_points_are_probed(self):
        """POST form fields are now actively probed (not skipped) using POST submission."""
        client = _MockClient({})
        results = probe_injection_points(
            injection_points=[self._form_point()],
            client=client,
            base_url=self.BASE_URL,
        )
        # POST form points are now probed — expect 'no-change' results (clean response)
        statuses = {r["status"] for r in results}
        assert "skipped" not in statuses, "POST form points should be probed, not skipped"
        assert "no-change" in statuses or "triggered" in statuses
        # Baseline GET + at least 1 POST probe request
        assert len(client.requests) >= 2

    def test_get_form_point_is_probed_as_get_query(self):
        """A GET form field must use the query string, not a POST body."""
        client = _MockClient({}, default_body=b"clean")
        point = self._form_point()
        point["field_id"] = "F001"
        point["method"] = "GET"
        point["location"] = "https://example.test/search"
        results = probe_injection_points(
            injection_points=[point],
            client=client,
            base_url=self.BASE_URL,
            payloads=[("'", "quote")],
        )

        assert "skipped" not in {r["status"] for r in results}
        assert client.post_requests == []
        assert "search=%27" in client.requests[-1]

    def test_no_sql_error_returns_no_change(self):
        client = _MockClient({}, default_body=b"<html>Clean page</html>")
        results = probe_injection_points(
            injection_points=[self._url_param_point()],
            client=client,
            base_url=self.BASE_URL,
        )
        statuses = {r["status"] for r in results}
        assert "triggered" not in statuses
        assert "no-change" in statuses

    def test_sql_error_in_probe_response_triggers(self):
        baseline_url = self.BASE_URL
        # Any probe URL that contains the param gets a SQL error body
        sql_error_body = b"You have an error in your SQL syntax near ''' at line 1"
        normal_body = b"<html>Normal page</html>"

        class _ProbingClient:
            requests: list[str] = []

            def get(self, url: str) -> _MockResp:
                self.requests.append(url)
                if url == baseline_url:
                    return _MockResp(normal_body)
                return _MockResp(sql_error_body)

        client = _ProbingClient()
        results = probe_injection_points(
            injection_points=[self._url_param_point("id")],
            client=client,
            base_url=baseline_url,
        )
        triggered = [r for r in results if r["status"] == "triggered"]
        assert triggered, "Expected at least one triggered probe result"
        assert triggered[0]["finding"] is not None
        assert triggered[0]["finding"].id == "vuln.sql-injection-active-probe"
        assert triggered[0]["finding"].severity == "High"

    def test_all_payloads_are_sent_for_every_point(self):
        """Every supplied payload is sent to every selected point, with no cap."""
        points = [self._url_param_point(f"param{i}") for i in range(3)]
        payloads = [("'", "quote"), ("1 AND 1=2--", "boolean false")]
        client = _MockClient({}, default_body=b"clean")
        results = probe_injection_points(
            injection_points=points,
            client=client,
            base_url=self.BASE_URL,
            payloads=payloads,
        )

        assert len(results) == len(points) * len(payloads)
        # baseline GET + one request per payload per point
        assert len(client.requests) == 1 + len(points) * len(payloads)

    def test_baseline_error_stops_at_empty_points(self):
        results = probe_injection_points(
            injection_points=[],
            client=_MockClient({}),
            base_url=self.BASE_URL,
        )
        assert results == []

    def test_finding_none_for_no_change(self):
        client = _MockClient({}, default_body=b"nothing suspicious")
        results = probe_injection_points(
            injection_points=[self._url_param_point()],
            client=client,
            base_url=self.BASE_URL,
        )
        for r in results:
            if r["status"] == "no-change":
                assert r["finding"] is None


# ---------------------------------------------------------------------------
# Engine URL redaction
# ---------------------------------------------------------------------------


class TestEngineUrlRedaction:
    """Verify that query strings are stripped from scanned_url in the result."""

    def test_query_string_redacted_from_result(self, monkeypatch):
        public_answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: public_answer)

        class FakeResp:
            status_code = 200
            headers = {"Content-Type": "text/html"}
            content = b"<html></html>"
            is_redirect = False
            raw = SimpleNamespace(headers=SimpleNamespace(getlist=lambda _: []))

        class FakeClient:
            requests: list[str] = []

            def __init__(self, **_):
                pass

            def get(self, url):
                self.requests.append(url)
                return FakeResp()

        monkeypatch.setattr(engine, "SafeClient", FakeClient)
        monkeypatch.setattr(engine, "inspect_tls", lambda *_a, **_k: {"used": True, "ok": True})
        monkeypatch.setattr(engine, "check_ssrf_indicators", lambda **_k: [])

        result = engine.run_scan(
            "https://example.test/path?token=secret&user=alice",
            path_checks=False,
        )

        assert "secret" not in result["scanned_url"]
        assert "alice" not in result["scanned_url"]
        assert result["scanned_url"] == "https://example.test/path"

    def test_path_preserved_after_redaction(self, monkeypatch):
        public_answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]
        monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: public_answer)

        class FR:
            status_code = 200
            headers = {"Content-Type": "text/html"}
            content = b""
            is_redirect = False
            raw = SimpleNamespace(headers=SimpleNamespace(getlist=lambda _: []))

        class FC:
            def __init__(self, **_):
                pass

            def get(self, url):
                return FR()

        monkeypatch.setattr(engine, "SafeClient", FC)
        monkeypatch.setattr(
            engine, "inspect_tls", lambda *_a, **_k: {"used": False, "ok": False, "detail": ""}
        )
        monkeypatch.setattr(engine, "check_ssrf_indicators", lambda **_k: [])

        result = engine.run_scan("http://example.test/api/v1/items?sort=asc", path_checks=False)
        assert result["scanned_url"] == "http://example.test/api/v1/items"


# ---------------------------------------------------------------------------
# probe_time_based
# ---------------------------------------------------------------------------


class TestProbeTimeBased:
    """Unit tests for the time-based blind SQLi prober.

    We monkeypatch _timed_get to control timing without real network calls,
    and _measure_baseline to control the baseline measurement.
    """

    def _point(self, name: str = "id", source: str = "URL parameter", method: str = "GET") -> dict:
        return {
            "name": name,
            "location": "http://example.test/page?id=1",
            "source": source,
            "method": method,
            "risk": "High",
            "note": "",
        }

    def test_fast_response_is_no_change(self, monkeypatch):
        """When probe time ≈ baseline, status should be no-change."""
        from app.scanner import sql_injection

        monkeypatch.setattr(sql_injection, "_measure_baseline", lambda client, url: 100.0)
        monkeypatch.setattr(sql_injection, "_timed_get", lambda client, url: (110.0, ""))

        results = sql_injection.probe_time_based(
            [self._point()],
            client=object(),
            base_url="http://example.test/page?id=1",
        )
        # Only no-change results expected (delta ~10ms, well below threshold)
        statuses = {r["status"] for r in results}
        assert "triggered" not in statuses
        assert "no-change" in statuses

    def test_slow_response_is_triggered(self, monkeypatch):
        """When probe time is 2s above baseline, status should be triggered."""
        from app.scanner import sql_injection

        monkeypatch.setattr(sql_injection, "_measure_baseline", lambda client, url: 100.0)
        # Delta = 2200ms — well above the 1800ms threshold
        monkeypatch.setattr(sql_injection, "_timed_get", lambda client, url: (2300.0, ""))

        results = sql_injection.probe_time_based(
            [self._point()],
            client=object(),
            base_url="http://example.test/page?id=1",
        )
        triggered = [r for r in results if r["status"] == "triggered"]
        assert len(triggered) >= 1
        assert triggered[0]["finding"] is not None
        assert triggered[0]["finding"].severity == "High"

    def test_suspicious_mid_range_timing(self, monkeypatch):
        """Delta between 800ms and 1800ms should produce suspicious status."""
        from app.scanner import sql_injection

        monkeypatch.setattr(sql_injection, "_measure_baseline", lambda client, url: 100.0)
        # Delta = 1000ms — above 800ms threshold but below 1800ms
        monkeypatch.setattr(sql_injection, "_timed_get", lambda client, url: (1100.0, ""))

        results = sql_injection.probe_time_based(
            [self._point()],
            client=object(),
            base_url="http://example.test/page?id=1",
        )
        suspicious = [r for r in results if r["status"] == "suspicious"]
        no_triggered = all(r["status"] != "triggered" for r in results)
        assert len(suspicious) >= 1
        assert no_triggered

    def test_post_field_is_skipped(self, monkeypatch):
        """Form field (POST) injection points should be skipped."""
        from app.scanner import sql_injection

        monkeypatch.setattr(sql_injection, "_measure_baseline", lambda client, url: 100.0)

        results = sql_injection.probe_time_based(
            [self._point(source="Form field", method="POST")],
            client=object(),
            base_url="http://example.test/page",
        )
        assert results[0]["status"] == "skipped"
        assert results[0]["finding"] is None

    def test_not_selected_param_skipped(self, monkeypatch):
        """Parameters not in selected_names should get not-selected status."""
        from app.scanner import sql_injection

        monkeypatch.setattr(sql_injection, "_measure_baseline", lambda client, url: 100.0)

        results = sql_injection.probe_time_based(
            [self._point(name="id")],
            client=object(),
            base_url="http://example.test/page?id=1",
            selected_names=["search"],  # 'id' not in this list
        )
        assert results[0]["status"] == "not-selected"

    def test_baseline_failure_returns_error(self, monkeypatch):
        """If baseline measurement fails entirely, return a single error entry."""
        from app.scanner import sql_injection

        monkeypatch.setattr(sql_injection, "_measure_baseline", lambda client, url: None)

        results = sql_injection.probe_time_based(
            [self._point()],
            client=object(),
            base_url="http://example.test/page?id=1",
        )
        assert len(results) == 1
        assert results[0]["status"] == "error"

    def test_timing_info_included_in_result(self, monkeypatch):
        """Each probed result should include baseline_ms, probe_ms, delta_ms."""
        from app.scanner import sql_injection

        monkeypatch.setattr(sql_injection, "_measure_baseline", lambda client, url: 80.0)
        monkeypatch.setattr(sql_injection, "_timed_get", lambda client, url: (100.0, ""))

        results = sql_injection.probe_time_based(
            [self._point()],
            client=object(),
            base_url="http://example.test/page?id=1",
        )
        probed = [r for r in results if r.get("timing") is not None]
        assert probed, "Expected at least one result with timing data"
        t = probed[0]["timing"]
        assert "baseline_ms" in t
        assert "probe_ms" in t
        assert "delta_ms" in t

    def test_triggered_finding_has_correct_id(self, monkeypatch):
        """Triggered finding should use the time-based finding ID."""
        from app.scanner import sql_injection

        monkeypatch.setattr(sql_injection, "_measure_baseline", lambda client, url: 50.0)
        monkeypatch.setattr(sql_injection, "_timed_get", lambda client, url: (2500.0, ""))

        results = sql_injection.probe_time_based(
            [self._point()],
            client=object(),
            base_url="http://example.test/page?id=1",
        )
        triggered = [r for r in results if r["status"] == "triggered"]
        assert triggered, "Expected a triggered result"
        assert triggered[0]["finding"].id == "vuln.sql-injection-time-based"
