"""Normalized finding and summary helpers."""

from dataclasses import asdict, dataclass
from typing import Any, Literal

Severity = Literal["Informational", "Low", "Medium", "High", "Critical"]


@dataclass
class Finding:
    """A consistent, evidence-backed observation from one scanner check."""

    id: str
    title: str
    category: str
    severity: Severity
    rationale: str
    evidence: str
    impact: str
    remediation: str
    confidence: str = "Medium"
    limitations: str = "Automated observation; validate in application context."
    # Evidence comparison + confirmation state (see app/core/response_analyzer.py).
    status: str = "Needs Verification"
    vulnerability: str = ""
    parameter: str = ""
    method: str = ""
    url: str = ""
    payload: str = ""
    baseline_status: int | None = None
    test_status: int | None = None
    baseline_length: int | None = None
    test_length: int | None = None
    baseline_time: float | None = None
    test_time: float | None = None
    # Detection technique (e.g. "Error-based", "Time-based blind") and a clear
    # manual-verification instruction for operators reviewing the finding.
    technique: str = ""
    manual_verification: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding for API responses and reports."""
        return asdict(self)


def severity_summary(findings: list[Finding]) -> dict[str, int]:
    """Count findings for every supported severity, including zero counts."""
    levels = ("Critical", "High", "Medium", "Low", "Informational")
    counts = {level: 0 for level in levels}
    for finding in findings:
        counts[finding.severity] += 1
    return counts
