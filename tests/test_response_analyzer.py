"""Tests for the intelligent response analysis engine."""

from __future__ import annotations

import pytest

from app.core.response_analyzer import (
    ResponseSnapshot,
    analyze_xss_response,
    assess_time_delay,
    compare_responses,
    detect_boolean_based,
    detect_error_introduced,
    detect_union_based,
    find_new_error,
    score_confidence,
)


def _snapshot(
    status: int = 200, body: bytes = b"<html><body>hi</body></html>", elapsed_ms: float = 10.0
) -> ResponseSnapshot:
    return ResponseSnapshot(
        status_code=status,
        content_type="text/html",
        body=body,
        length=len(body),
        elapsed_ms=elapsed_ms,
        is_redirect=False,
        headers={"Content-Type": "text/html"},
    )


class TestErrorBasedDetection:
    def test_new_error_is_detected(self):
        baseline = _snapshot(body=b"<html><body>Welcome</body></html>")
        test = _snapshot(body=b"<html><body>You have an error in your SQL syntax</body></html>")
        detection = detect_error_introduced(baseline, test)
        assert detection is not None
        assert detection.error_type == "MySQL"
        assert detection.severity == "High"

    def test_find_new_error_contract(self):
        triggered, snippet = find_new_error("clean page", "You have an error in your SQL syntax")
        assert triggered is True
        assert "MySQL" in snippet

    def test_no_new_error_when_baseline_has_it_too(self):
        text = "You have an error in your SQL syntax"
        triggered, _ = find_new_error(text, text)
        assert triggered is False

    def test_compare_responses_captures_status_and_length_delta(self):
        baseline = _snapshot(status=200, body=b"<html></html>", elapsed_ms=5.0)
        test = _snapshot(status=500, body=b"<html></html>", elapsed_ms=9.0)
        comparison = compare_responses(baseline, test)
        assert comparison.error_introduced is False
        assert comparison.status_code_changed is True
        assert comparison.status_code == 500
        assert comparison.baseline_status == 200
        assert comparison.length_delta == 0
        assert comparison.elapsed_delta_ms == pytest.approx(4.0)

    def test_compare_responses_reports_error_introduced(self):
        baseline = _snapshot(body=b"<html></html>")
        test = _snapshot(body=b"PostgreSQL error: pg_query() failed")
        comparison = compare_responses(baseline, test)
        assert comparison.error_introduced is True
        assert comparison.error.error_type == "PostgreSQL"


class TestBooleanBasedDetection:
    def test_divergent_true_false_responses_detected(self):
        baseline = _snapshot(body=b"<html><body>Welcome</body></html>")
        true_resp = _snapshot(body=b"<html><body>Welcome user 42</body></html>")
        false_resp = _snapshot(body=b"<html><body>Welcome user 7</body></html>")
        detection = detect_boolean_based(baseline, true_resp, false_resp)
        assert detection is not None
        assert detection.confidence == "Medium"
        assert detection.status == "Needs Verification"

    def test_consistent_true_false_not_flagged(self):
        baseline = _snapshot(body=b"<html><body>Welcome</body></html>")
        true_resp = _snapshot(body=b"<html><body>Welcome user 42</body></html>")
        false_resp = _snapshot(body=b"<html><body>Welcome user 42</body></html>")
        assert detect_boolean_based(baseline, true_resp, false_resp) is None


class TestTimeBasedDetection:
    def test_fast_response_not_flagged(self):
        detection = assess_time_delay(100.0, 110.0)
        assert detection.status == "no-anomaly"
        assert detection.confidence == "Low"

    def test_moderate_delay_flagged_suspicious(self):
        detection = assess_time_delay(100.0, 1100.0)
        assert detection.status == "suspicious"
        assert detection.confidence == "Medium"

    def test_large_delay_flagged_confirmed(self):
        detection = assess_time_delay(100.0, 2300.0)
        assert detection.status == "confirmed"
        assert detection.confidence == "High"


class TestUnionBasedDetection:
    def test_union_like_content_detected(self):
        baseline = _snapshot(body=b"<html><body>Welcome</body></html>")
        test = _snapshot(body=b"<html><body>Welcome 12345678</body></html>")
        detection = detect_union_based(baseline, test, payload="' UNION SELECT NULL--")
        assert detection is not None
        assert detection.confidence == "Low"

    def test_clean_response_not_flagged(self):
        baseline = _snapshot(body=b"<html><body>Welcome</body></html>")
        test = _snapshot(body=b"<html><body>Welcome</body></html>")
        assert detect_union_based(baseline, test, payload="' UNION SELECT NULL--") is None


class TestXssClassification:
    def test_raw_script_reflection_is_executable(self):
        baseline_text = "<html><body>hi</body></html>"
        test_text = "<html><body><script>alert(1)</script></body></html>"
        result = analyze_xss_response(baseline_text, test_text, "<script>alert(1)</script>")
        assert result["reflected"] is True
        assert result["raw_reflection"] is True
        assert result["executable_context"] is True
        assert result["confidence"] == "High"
        assert result["status"] == "Needs Verification"

    def test_encoded_reflection_is_not_executable(self):
        baseline_text = "<html><body>hi</body></html>"
        test_text = "<html><body>&lt;script&gt;alert(1)&lt;/script&gt;</body></html>"
        result = analyze_xss_response(baseline_text, test_text, "<script>alert(1)</script>")
        assert result["encoded"] is True
        assert result["raw_reflection"] is False
        assert result["executable_context"] is False

    def test_reflected_plain_text_not_executable(self):
        result = analyze_xss_response("hello", "hello world", "alert(1)")
        assert result["reflected"] is False


class TestConfidenceScoring:
    def test_reflection_never_confirmed(self):
        assert score_confidence(xss_executable=True) == "High"
        assert score_confidence(error_introduced=True) == "High"

    def test_repeatable_time_confirmation_confirmed(self):
        assert score_confidence(time_confirmed=True, repeatable=True) == "Confirmed"
        assert score_confidence(time_confirmed=True, repeatable=False) == "High"


class TestResponseComparison:
    def test_identical_responses_no_error(self):
        baseline = _snapshot()
        test = _snapshot()
        comparison = compare_responses(baseline, test)
        assert comparison.error_introduced is False
        assert comparison.body_identical is True
        assert comparison.evidence
