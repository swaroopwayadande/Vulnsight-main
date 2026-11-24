"""Tests for SQL injection, SSRF, and script injection passive detectors."""

from __future__ import annotations

from app.scanner.script_injection import check_script_injection
from app.scanner.sql_injection import check_sql_injection
from app.scanner.ssrf_indicators import check_ssrf_indicators

# ---------------------------------------------------------------------------
# SQL Injection tests
# ---------------------------------------------------------------------------


class TestSqlInjection:
    def test_clean_response_no_findings(self):
        body = b"<html><body>Welcome to our shop</body></html>"
        findings = check_sql_injection(body)
        assert findings == []

    def test_mysql_error_detected(self):
        body = b"You have an error in your SQL syntax; check the manual"
        findings = check_sql_injection(body)
        assert len(findings) == 1
        f = findings[0]
        assert f.id == "vuln.sql-injection-exposure"
        assert f.severity == "High"
        assert "MySQL" in f.evidence

    def test_postgresql_error_detected(self):
        body = b"pg_query() expects parameter 1 to be resource, boolean given"
        findings = check_sql_injection(body)
        assert len(findings) == 1
        assert findings[0].severity == "High"

    def test_mssql_error_detected(self):
        body = b"Microsoft SQL Server error: Incorrect syntax near 'WHERE'"
        findings = check_sql_injection(body)
        assert len(findings) == 1
        assert "MSSQL" in findings[0].evidence

    def test_sqlite_error_detected(self):
        body = b"sqlite3.OperationalError: no such table: users"
        findings = check_sql_injection(body)
        assert len(findings) == 1
        assert "SQLite" in findings[0].evidence

    def test_oracle_ora_error_detected(self):
        body = b"ORA-00942: table or view does not exist"
        findings = check_sql_injection(body)
        assert len(findings) == 1
        assert "Oracle" in findings[0].evidence

    def test_django_db_error_detected(self):
        body = b"django.db.utils.OperationalError at /admin/"
        findings = check_sql_injection(body)
        assert len(findings) == 1
        assert any(f.severity in ("High", "Medium") for f in findings)

    def test_sqlalchemy_error_detected(self):
        body = b"sqlalchemy.exc.ProgrammingError: (psycopg2.errors.UndefinedTable)"
        findings = check_sql_injection(body)
        assert len(findings) == 1

    def test_generic_database_error_low_severity(self):
        body = b"A database error occurred. Please try again."
        findings = check_sql_injection(body)
        assert len(findings) == 1
        assert findings[0].severity in ("Low", "Medium")

    def test_empty_body_no_findings(self):
        assert check_sql_injection(b"") == []

    def test_binary_body_no_crash(self):
        """Should not raise on non-text content."""
        body = bytes(range(256)) * 100
        result = check_sql_injection(body)
        assert isinstance(result, list)

    def test_only_one_finding_returned_regardless_of_matches(self):
        """Multiple pattern hits should produce exactly one consolidated finding."""
        body = (
            b"You have an error in your SQL syntax "
            b"ORA-00942: table or view does not exist "
            b"pg_query() error"
        )
        findings = check_sql_injection(body)
        assert len(findings) == 1

    def test_category_is_correct(self):
        body = b"You have an error in your SQL syntax"
        findings = check_sql_injection(body)
        assert findings[0].category == "SQL Injection"

    def test_content_type_ignored_still_scans(self):
        """SQL check should scan body regardless of Content-Type."""
        body = b"ORA-00942: table or view does not exist"
        findings = check_sql_injection(body, content_type="application/json")
        assert len(findings) == 1


# ---------------------------------------------------------------------------
# Script Injection tests
# ---------------------------------------------------------------------------


class TestScriptInjection:
    def test_clean_page_no_findings(self):
        body = b"<html><body><p>Hello world</p></body></html>"
        findings = check_script_injection(body)
        assert findings == []

    def test_eval_in_script_detected(self):
        body = b"<html><script>eval(userInput);</script></html>"
        findings = check_script_injection(body)
        ids = [f.id for f in findings]
        assert "vuln.script-injection-sinks" in ids

    def test_inner_html_detected(self):
        body = b"<html><script>div.innerHTML = data;</script></html>"
        findings = check_script_injection(body)
        ids = [f.id for f in findings]
        assert "vuln.script-injection-sinks" in ids

    def test_document_write_detected(self):
        body = b"<html><script>document.write(content);</script></html>"
        findings = check_script_injection(body)
        ids = [f.id for f in findings]
        assert "vuln.script-injection-sinks" in ids

    def test_js_protocol_href_detected(self):
        body = b'<html><a href="javascript:alert(1)">click</a></html>'
        findings = check_script_injection(body)
        ids = [f.id for f in findings]
        assert "vuln.script-injection-js-protocol" in ids

    def test_inline_event_handler_without_csp(self):
        body = b'<html><button onclick="doSomething()">Click</button></html>'
        findings = check_script_injection(body, has_csp=False)
        ids = [f.id for f in findings]
        assert "vuln.script-injection-inline-handlers" in ids

    def test_inline_event_handler_with_csp_not_reported(self):
        """When CSP is present, inline handlers should NOT trigger a finding."""
        body = b'<html><button onclick="doSomething()">Click</button></html>'
        findings = check_script_injection(body, has_csp=True)
        ids = [f.id for f in findings]
        assert "vuln.script-injection-inline-handlers" not in ids

    def test_template_in_script_detected(self):
        body = b"<html><script>var x = '{{ user_data }}';</script></html>"
        findings = check_script_injection(body)
        ids = [f.id for f in findings]
        assert "vuln.script-injection-template-in-script" in ids

    def test_php_in_script_detected(self):
        body = b"<html><script>var name = '<?php echo $name; ?>';</script></html>"
        findings = check_script_injection(body)
        ids = [f.id for f in findings]
        assert "vuln.script-injection-template-in-script" in ids

    def test_non_html_content_type_skipped(self):
        """Binary content types should produce no findings."""
        body = b"eval(bad) innerHTML = x"
        findings = check_script_injection(body, content_type="image/png")
        assert findings == []

    def test_empty_body_no_findings(self):
        assert check_script_injection(b"") == []

    def test_with_csp_eval_severity_downgraded(self):
        """eval() finding should be Low when CSP is present."""
        body = b"<html><script>eval(x);</script></html>"
        findings = check_script_injection(body, has_csp=True)
        sink_findings = [f for f in findings if f.id == "vuln.script-injection-sinks"]
        assert sink_findings
        assert sink_findings[0].severity == "Low"

    def test_categories_correct(self):
        body = b"<html><script>eval(x);</script></html>"
        findings = check_script_injection(body)
        for f in findings:
            assert f.category == "Script Injection"


# ---------------------------------------------------------------------------
# SSRF indicator tests (URL parameter detection only — no real HTTP requests)
# ---------------------------------------------------------------------------


class _MockResponse:
    """Minimal mock for ScanResponse."""

    def __init__(self, status_code: int, content: bytes):
        self.status_code = status_code
        self.content = content


class _MockClient:
    """Mock SafeClient that returns configured responses."""

    def __init__(self, responses: dict[str, _MockResponse]):
        self._responses = responses
        self.local_lab = True

    def get(self, url: str) -> _MockResponse:
        if url in self._responses:
            return self._responses[url]
        # Default: 404
        return _MockResponse(404, b"Not Found")


class TestSsrfIndicators:
    def test_no_suspicious_params_no_findings(self):
        body = b"<html><body><form><input name='q' type='text'></form></body></html>"
        findings = check_ssrf_indicators(
            base_body=body,
            base_url="http://example.com/",
            client=_MockClient({}),
            remaining_budget=0,
        )
        assert findings == []

    def test_redirect_param_detected(self):
        body = b'<html><form action="/login"><input name="redirect" type="hidden"></form></html>'
        findings = check_ssrf_indicators(
            base_body=body,
            base_url="http://example.com/",
            client=_MockClient({}),
            remaining_budget=0,
        )
        ids = [f.id for f in findings]
        assert "vuln.ssrf-url-params" in ids

    def test_url_param_in_form_detected(self):
        body = b'<html><input name="url" type="text"></html>'
        findings = check_ssrf_indicators(
            base_body=body,
            base_url="http://example.com/",
            client=_MockClient({}),
            remaining_budget=0,
        )
        ids = [f.id for f in findings]
        assert "vuln.ssrf-url-params" in ids

    def test_next_param_detected(self):
        body = b'<html><input name="next" type="hidden" value="/home"></html>'
        findings = check_ssrf_indicators(
            base_body=body,
            base_url="http://example.com/",
            client=_MockClient({}),
            remaining_budget=0,
        )
        ids = [f.id for f in findings]
        assert "vuln.ssrf-url-params" in ids

    def test_metadata_path_200_with_content_triggers_high(self):
        meta_body = b"ami-id\ninstance-id\nhostname\n"
        mock = _MockClient({"http://example.com/latest/meta-data/": _MockResponse(200, meta_body)})
        findings = check_ssrf_indicators(
            base_body=b"",
            base_url="http://example.com/",
            client=mock,
            remaining_budget=2,
        )
        high_findings = [f for f in findings if f.severity == "High"]
        assert high_findings, "Expected a High finding for AWS metadata exposure"
        assert "AWS" in high_findings[0].title or "metadata" in high_findings[0].title.lower()

    def test_metadata_path_404_no_finding(self):
        mock = _MockClient({})  # Everything 404
        findings = check_ssrf_indicators(
            base_body=b"",
            base_url="http://example.com/",
            client=mock,
            remaining_budget=2,
        )
        high_findings = [f for f in findings if f.severity == "High"]
        assert not high_findings

    def test_zero_budget_skips_probes(self):
        """With budget=0, no probe requests should be made."""
        meta_body = b"ami-id\ninstance-id"
        mock = _MockClient({"http://example.com/latest/meta-data/": _MockResponse(200, meta_body)})
        findings = check_ssrf_indicators(
            base_body=b"",
            base_url="http://example.com/",
            client=mock,
            remaining_budget=0,
        )
        # No probes done, so no high findings
        high_findings = [f for f in findings if f.severity == "High"]
        assert not high_findings

    def test_empty_body_no_param_findings(self):
        findings = check_ssrf_indicators(
            base_body=b"",
            base_url="http://example.com/",
            client=_MockClient({}),
            remaining_budget=0,
        )
        assert findings == []

    def test_ssrf_category_correct(self):
        body = b'<html><input name="redirect" type="hidden"></html>'
        findings = check_ssrf_indicators(
            base_body=body,
            base_url="http://example.com/",
            client=_MockClient({}),
            remaining_budget=0,
        )
        for f in findings:
            assert f.category == "SSRF"
