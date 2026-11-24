"""Passive SSRF exposure indicators.

This module does NOT attempt to exploit SSRF or pivot to internal networks.
It checks two passive signals:

1. Cloud/container metadata path probes — requesting well-known metadata
   endpoints from the *scanned target* to see if they accidentally expose them.
   This is a legitimate passive check: if AWS metadata is served on port 80/443
   of the target host, that is a real misconfiguration, not an internal pivot.

2. Suspicious URL-accepting parameters — scanning the base response body for
   input fields or query parameters that accept URLs (url=, redirect=, next=,
   etc.), which may indicate SSRF-prone parameters that warrant manual review.
"""

from __future__ import annotations

import http.client
import re
from urllib.parse import urlsplit, urlunsplit

from .findings import Finding
from .http_client import SafeClient

# ---------------------------------------------------------------------------
# Cloud / container metadata paths to probe on the target host itself
# ---------------------------------------------------------------------------
# These are accessible on loopback/link-local internally.  If they return
# content on the *public* URL being scanned, the app is mis-routing requests.
_METADATA_PROBES: list[tuple[str, str, str]] = [
    # (path, label, expected_content_pattern)
    ("/latest/meta-data/", "AWS EC2 metadata", "ami-id|instance-id|hostname"),
    ("/.aws/credentials", "AWS credentials file", r"\[default\]|aws_access_key"),
    ("/metadata/v1/", "DigitalOcean metadata", "droplet_id|hostname|region"),
    ("/metadata", "Azure IMDS", "compute|network|osProfile"),
    ("/computeMetadata/v1/", "GCP metadata", "project|instance|zone"),
    ("/v1/auth/token/lookup-self", "Vault token self-lookup", "lease_id|accessor"),
]

# Suspicious URL-accepting parameter names in forms / query strings
_URL_PARAM_PATTERN = re.compile(
    r"""(?:name|id)\s*=\s*['"]?"""
    r"""(url|redirect|next|return|dest(?:ination)?|target|"""
    r"""forward|callback|goto|link|src|source|location|path|proxy|"""
    r"""image_url|file_url|fetch|load|open|navigate|redir|returnUrl|"""
    r"""redirectUrl|return_url|redirect_url|nextUrl)['"]?""",
    re.IGNORECASE,
)

# Also detect query params in href/action attributes
_HREF_URL_PARAM = re.compile(
    r"""(?:href|action|src)\s*=\s*['"][^'"]*\?[^'"]*"""
    r"""(?:url|redirect|next|return|dest(?:ination)?|target|"""
    r"""forward|callback|goto|proxy|returnUrl|redirectUrl)=[^'"]*['"]""",
    re.IGNORECASE,
)


def _body_text(body: bytes) -> str:
    try:
        return body[:65536].decode("utf-8", errors="replace")
    except Exception:
        return ""


def check_ssrf_indicators(
    base_body: bytes,
    base_url: str,
    client: SafeClient,
    remaining_budget: int,
) -> list[Finding]:
    """Return SSRF-related findings from passive probes and body analysis.

    Args:
        base_body: The already-fetched response body from the main URL.
        base_url: The normalized target URL (used to build probe URLs).
        client: Bounded SafeClient instance for any additional requests.
        remaining_budget: How many more HTTP requests are allowed.
    """
    findings: list[Finding] = []
    parts = urlsplit(base_url)
    origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))

    # ------------------------------------------------------------------
    # 1. Metadata path probes (only if budget allows)
    # ------------------------------------------------------------------
    probes_done = 0
    for path, label, content_regex in _METADATA_PROBES:
        if probes_done >= remaining_budget:
            break
        probe_url = origin + path
        try:
            resp = client.get(probe_url)
            probes_done += 1
            if resp.status_code == 200:
                body_text = _body_text(resp.content)
                if body_text and re.search(content_regex, body_text, re.IGNORECASE):
                    findings.append(
                        Finding(
                            id=f"vuln.ssrf-metadata-{label.lower().replace(' ', '-')}",
                            title=f"Cloud metadata path accessible: {label}",
                            category="SSRF",
                            severity="High",
                            rationale=(
                                f"The path {path} returned HTTP 200 with content matching "
                                f"patterns associated with {label}. This suggests the "
                                "application or its infrastructure is exposing internal "
                                "metadata endpoints on its public interface."
                            ),
                            evidence=(
                                f"GET {probe_url} → 200 OK. Content matched: {content_regex[:60]}."
                            ),
                            impact=(
                                "Cloud metadata endpoints can expose instance credentials, "
                                "IAM roles, private keys, and infrastructure details to "
                                "any HTTP client that can reach the host."
                            ),
                            remediation=(
                                "Block external access to metadata paths via firewall rules "
                                "or reverse-proxy configuration. "
                                "Use IMDSv2 on AWS (token-required mode). "
                                "Audit whether application code forwards arbitrary URLs "
                                "to internal endpoints."
                            ),
                            confidence="High",
                            limitations=(
                                "A 200 response with matching content was observed from the "
                                "scanned host. Verify this is not a false positive from "
                                "application routes that coincidentally match these paths."
                            ),
                        )
                    )
                elif resp.status_code == 200:
                    # 200 without expected content — note but lower confidence
                    findings.append(
                        Finding(
                            id=f"vuln.ssrf-metadata-soft-{label.lower().replace(' ', '-')}",
                            title=f"Metadata path returned 200 (unconfirmed): {path}",
                            category="SSRF",
                            severity="Medium",
                            rationale=(
                                f"The path {path} returned HTTP 200 but the response body "
                                "did not match expected metadata content patterns."
                            ),
                            evidence=(
                                f"GET {probe_url} → 200 OK; content did not match "
                                f"expected {label} patterns."
                            ),
                            impact=(
                                "A 200 response on a metadata path may indicate a route "
                                "collision or misconfiguration worth investigating manually."
                            ),
                            remediation=(
                                "Investigate whether this path is intentionally served by "
                                "the application or leaked from infrastructure."
                            ),
                            confidence="Low",
                            limitations=(
                                "The response body did not match known metadata patterns; "
                                "this may be a legitimate application route."
                            ),
                        )
                    )
        except (http.client.HTTPException, ValueError, OSError):
            # Probe failed — not unexpected; do not report
            probes_done += 1  # Still count toward budget

    # ------------------------------------------------------------------
    # 2. Suspicious URL-accepting parameters in base response body
    # ------------------------------------------------------------------
    base_text = _body_text(base_body)
    if base_text:
        param_matches = _URL_PARAM_PATTERN.findall(base_text)
        href_matches = _HREF_URL_PARAM.findall(base_text)
        all_params = sorted({p.lower() for p in param_matches})
        if all_params or href_matches:
            evidence_parts: list[str] = []
            if all_params:
                evidence_parts.append(f"URL-like input parameters: {', '.join(all_params[:10])}")
            if href_matches:
                evidence_parts.append("URL-accepting form/link parameters found in HTML")
            findings.append(
                Finding(
                    id="vuln.ssrf-url-params",
                    title="URL-accepting parameters detected in page",
                    category="SSRF",
                    severity="Low",
                    rationale=(
                        "The response body contains input fields or parameters with names "
                        "commonly associated with URL redirection or proxying "
                        "(e.g. url=, redirect=, next=). These require manual testing "
                        "to determine whether they are vulnerable to SSRF."
                    ),
                    evidence="; ".join(evidence_parts),
                    impact=(
                        "URL-accepting parameters that are not validated against an "
                        "allowlist can allow attackers to make the server issue requests "
                        "to arbitrary internal or external destinations."
                    ),
                    remediation=(
                        "Validate all URL parameters against a strict allowlist of "
                        "permitted destinations. Avoid relying on client-supplied URLs "
                        "for server-side fetches. Use indirect references instead."
                    ),
                    confidence="Low",
                    limitations=(
                        "Presence of a URL-like parameter name does not confirm SSRF. "
                        "No request was made using these parameters. Manual testing is "
                        "required to determine exploitability."
                    ),
                )
            )

    return findings
