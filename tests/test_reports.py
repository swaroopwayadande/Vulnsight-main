from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape


def test_report_template_escapes_untrusted_content():
    template_directory = Path(__file__).parents[1] / "app" / "templates"
    environment = Environment(
        loader=FileSystemLoader(template_directory),
        autoescape=select_autoescape(["html"]),
    )
    template = environment.get_template("report.html")
    report = {
        "target": "https://example.test",
        "hostname": "<script>alert(1)</script>",
        "timestamp_utc": "now",
        "scan_id": "test-id",
        "tool_version": "0.1.0",
        "permitted_scope": "x",
        "disclaimer": "limited",
        "summary": {},
        "checks_performed": ["headers"],
        "checks_skipped": [],
        "findings": [],
        "errors": [],
        "tls": {"ok": False, "detail": "not checked"},
    }
    rendered = template.render(report=report)
    assert "&lt;script&gt;" in rendered
    assert "<script>alert(1)</script>" not in rendered


def test_report_template_shows_evidence_comparison_and_verification():
    template_directory = Path(__file__).parents[1] / "app" / "templates"
    environment = Environment(
        loader=FileSystemLoader(template_directory),
        autoescape=select_autoescape(["html"]),
    )
    template = environment.get_template("report.html")
    report = {
        "target": "https://example.test",
        "hostname": "example.test",
        "timestamp_utc": "now",
        "scan_id": "test-id",
        "tool_version": "0.1.0",
        "permitted_scope": "x",
        "disclaimer": "limited",
        "summary": {},
        "checks_performed": [],
        "checks_skipped": [],
        "findings": [
            {
                "id": "vuln.sql-injection-active-probe",
                "title": "SQL error triggered",
                "category": "SQL Injection",
                "severity": "High",
                "confidence": "High",
                "status": "Needs Verification",
                "vulnerability": "SQL Injection",
                "technique": "Error-based SQL injection",
                "parameter": "id",
                "method": "GET",
                "url": "https://example.test/item",
                "payload": "'",
                "baseline_status": 200,
                "test_status": 500,
                "baseline_length": 100,
                "test_length": 200,
                "baseline_time": 12.5,
                "test_time": 40.1,
                "rationale": "new error",
                "evidence": "MySQL error exposed",
                "impact": "data exposure",
                "remediation": "parameterised queries",
                "manual_verification": "Reproduce in a proxy",
                "limitations": "validate manually",
            }
        ],
        "errors": [],
        "tls": {"ok": False, "detail": "not checked"},
    }
    rendered = template.render(report=report)
    assert "Error-based SQL injection" in rendered
    assert "Baseline vs test:" in rendered
    assert "Manual verification:" in rendered
    assert "Needs Verification" in rendered
