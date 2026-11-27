"""Tests for dynamic payload-usage accounting, POST probing and report output."""

from __future__ import annotations

import uuid
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app import main
from app.core.payload_usage import (
    count_sent_payloads,
    get_payload_usage,
    record_payload_usage,
    reset_scan_usage,
)
from app.scanner.script_injection import probe_xss_points


def _result(payload: str, status: str, *, sent: bool = True) -> dict:
    return {
        "payload": payload,
        "status": status,
        "response_status": 200 if sent else None,
    }


class TestPayloadUsage:
    def test_count_sent_payloads_ignores_skipped_rows(self):
        results = [
            _result("' OR 1=1", "triggered"),
            _result("<script>alert(1)</script>", "reflected"),
            _result("", "skipped", sent=False),
            _result("", "not-selected", sent=False),
        ]
        assert count_sent_payloads(results) == 2
        assert count_sent_payloads(None) == 0

    def test_scan_counters_are_isolated_and_resettable(self):
        scan_id = f"usage-{uuid.uuid4().hex}"
        before = get_payload_usage()["totals"]["used"]
        reset_scan_usage(scan_id)

        record_payload_usage("sqli", 3, scan_id)
        record_payload_usage("xss", 5, scan_id)
        usage = get_payload_usage(scan_id)

        assert usage["scan"]["sqli"]["used"] == 3
        assert usage["scan"]["xss"]["used"] == 5
        assert usage["scan"]["sqli"]["total"] > 1000
        assert usage["scan"]["xss"]["total"] > 1000
        assert get_payload_usage()["totals"]["used"] == before + 8

        reset_scan_usage(scan_id)
        assert get_payload_usage(scan_id)["scan"]["sqli"]["used"] == 0

    def test_payload_status_exposes_dynamic_usage(self):
        data = main.payload_status()
        assert data["usage"]["totals"]["total"] > 2000
        assert "session" in data["usage"]


class TestReportContext:
    def test_stored_probe_results_drive_report_usage(self):
        scan_id = f"report-{uuid.uuid4().hex}"
        stored = {
            "scan_id": scan_id,
            "findings": [
                {
                    "id": "vuln.xss-active-probe-reflection",
                    "title": "Reflected XSS",
                    "category": "Script Injection",
                    "severity": "High",
                    "vulnerability": "XSS",
                }
            ],
            "sqli_probe_results": [_result("' OR 1=1", "no-change")],
            "xss_probe_results": [_result("<script>alert(1)</script>", "reflected")],
        }
        enriched = main._with_payload_context(stored)

        assert enriched["payloads_used"] == 2
        assert enriched["payload_usage"]["scan"]["sqli"]["used"] == 1
        assert enriched["payload_usage"]["scan"]["xss"]["used"] == 1
        assert enriched["vulnerabilities"]["XSS"] == 1


class _Response:
    def __init__(self, body: bytes, status: int = 200):
        self.content = body
        self.status_code = status


class _PostClient:
    """Records POST bodies and reflects the canary after a clean baseline."""

    def __init__(self):
        self.calls: list[tuple[str, str, dict | None]] = []

    def get(self, url: str):
        self.calls.append(("GET", url, None))
        return _Response(b"<html><body>clean</body></html>")

    def post(self, url: str, *, data: dict[str, str] | None = None):
        self.calls.append(("POST", url, data))
        if len([c for c in self.calls if c[0] == "POST"]) == 1:
            return _Response(b"<html><body><form>clean</form></body></html>")
        value = (data or {}).get("q", "")
        return _Response(f"<html><body><form>{value}</form></body></html>".encode())


class TestXssAllPayloads:
    def test_first_batch_of_five_is_recorded_and_follow_up_is_skipped_after_reflection(self):
        point = {
            "field_id": "F001",
            "source": "Form field",
            "name": "q",
            "location": "https://example.test/search",
            "method": "POST",
            "form_id": "form-0",
            "default_value": "",
        }
        client = _PostClient()
        payloads = [(f"<b>vulnsight-probe-{i}</b>", "canary") for i in range(6)]
        results = probe_xss_points([point], client, "https://example.test/", payloads=payloads)

        # The full first batch is always tried and written to the report, then
        # probing stops because XSS already reflected. Payload 6 is not sent.
        assert len(results) == 5
        assert [r["status"] for r in results] == ["reflected"] * 5
        assert [r["payload"] for r in results] == [p for p, _ in payloads[:5]]
        assert all(r["batch"] == 1 and r["batch_size"] == 5 for r in results)
        assert len([call for call in client.calls if call[0] == "POST"]) == 6

    def test_second_batch_runs_only_when_first_batch_does_not_reflect(self):
        class _NoThenYesClient:
            def __init__(self):
                self.gets = 0

            def get(self, url: str):
                from urllib.parse import parse_qs, urlsplit

                self.gets += 1
                if self.gets == 1:
                    return _Response(b"<html><body>clean</body></html>")
                value = parse_qs(urlsplit(url).query).get("q", [""])[0]
                if "vulnsight-probe-5" in value:
                    body = f"<html><body>{value}</body></html>"
                else:
                    body = "<html><body>clean</body></html>"
                return _Response(body.encode())

        point = {
            "field_id": "F001",
            "source": "Query parameter",
            "name": "q",
            "location": "https://example.test/?q=",
            "method": "GET",
            "default_value": "",
        }
        payloads = [(f"<b>vulnsight-probe-{i}</b>", "canary") for i in range(6)]
        results = probe_xss_points([point], _NoThenYesClient(), "https://example.test/", payloads=payloads)

        assert [r["batch"] for r in results] == [1, 1, 1, 1, 1, 2]
        assert [r["status"] for r in results] == ["no-reflection"] * 5 + ["reflected"]
        assert results[-1]["payload"] == payloads[5][0]


class TestGetFormXssProbe:
    def test_get_form_field_is_probed_as_get_query(self):
        class _GetFormClient:
            def __init__(self):
                self.urls: list[str] = []

            def get(self, url: str):
                self.urls.append(url)
                if len(self.urls) == 1:
                    return _Response(b"<html><form>clean</form></html>")
                return _Response(b"<html><form><script>alert(1)</script></form></html>")

        point = {
            "field_id": "F001",
            "source": "Form field",
            "name": "search",
            "location": "https://example.test/?search=",
            "method": "GET",
            "form_id": "form-1",
            "default_value": "",
        }
        client = _GetFormClient()
        results = probe_xss_points(
            [point],
            client,
            "https://example.test/",
            payloads=[("<script>alert(1)</script>", "canary")],
        )

        assert results[0]["status"] == "reflected"
        assert results[0]["request_summary"].startswith("GET ")
        assert "search=" in client.urls[-1]


class TestPostXssProbe:
    def test_post_form_field_is_probed_with_form_body(self):
        point = {
            "field_id": "F001",
            "source": "Form field",
            "name": "q",
            "location": "https://example.test/login",
            "method": "POST",
            "form_id": "form-0",
            "default_value": "",
        }
        client = _PostClient()
        canary = "<script>alert(document.domain)</script>"
        results = probe_xss_points(
            [point], client, "https://example.test/", payloads=[(canary, "canary")]
        )

        assert results[0]["status"] == "reflected"
        assert results[0]["request_summary"].startswith("POST ")
        assert results[0]["finding"].method == "POST"
        posts = [call for call in client.calls if call[0] == "POST"]
        assert len(posts) == 2  # one baseline + one canary
        assert posts[0][2] == {"q": ""}
        assert posts[1][2] == {"q": canary}

    def test_post_form_keeps_sibling_constants(self):
        points = [
            {
                "field_id": "F001",
                "source": "Form field",
                "name": "username",
                "location": "https://example.test/login",
                "method": "POST",
                "form_id": "form-0",
                "default_value": "",
            },
            {
                "field_id": "F002",
                "source": "Form field",
                "name": "password",
                "location": "https://example.test/login",
                "method": "POST",
                "form_id": "form-0",
                "default_value": "secret",
            },
        ]
        client = _PostClient()
        probe_xss_points(
            points,
            client,
            "https://example.test/",
            manual_values={"F002": "held-constant"},
            payloads=[("<b>vulnsight-probe</b>", "canary")],
        )
        posts = [call for call in client.calls if call[0] == "POST"]
        assert posts[0][2] == {"username": "", "password": "held-constant"}
        assert posts[1][2]["password"] == "held-constant"


class TestReportTemplateUsageSection:
    def _render(self, report: dict) -> str:
        directory = Path(__file__).parents[1] / "app" / "templates"
        env = Environment(
            loader=FileSystemLoader(directory), autoescape=select_autoescape(["html"])
        )
        return env.get_template("report.html").render(report=report)

    def test_report_renders_usage_and_xss_worked_payload(self):
        html = self._render(
            {
                "target": "https://example.test",
                "hostname": "example.test",
                "timestamp_utc": "now",
                "scan_id": "test-id",
                "tool_version": "0.1.0",
                "permitted_scope": "example.test",
                "disclaimer": "authorized test only",
                "summary": {},
                "checks_performed": [],
                "checks_skipped": [],
                "findings": [],
                "errors": [],
                "tls": {"ok": False, "detail": "not checked"},
                "payloads_used": 2,
                "vulnerabilities": {"SQL Injection": 1, "XSS": 1},
                "payload_usage": {
                    "totals": {"used": 8, "total": 10000},
                    "session": {
                        "sqli": {"used": 3, "total": 5000},
                        "xss": {"used": 5, "total": 5000},
                    },
                    "scan": {"sqli": {"used": 1, "total": 5000}, "xss": {"used": 1, "total": 5000}},
                },
                "xss_probe_results": [
                    {
                        "status": "reflected",
                        "point": {"name": "q", "method": "POST"},
                        "payload": "<script>alert(1)</script>",
                        "detail": "Canary reflected unescaped",
                        "request_summary": "POST https://example.test/login",
                    }
                ],
            }
        )
        assert "Payload usage &amp; detected vulnerabilities" in html
        assert "Reflected — worked" in html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
        assert "XSS findings:</strong> 1" in html
