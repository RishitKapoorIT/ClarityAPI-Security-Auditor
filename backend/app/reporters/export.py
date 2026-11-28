"""Markdown and JSON report exporters for ClarityAPI scan results."""

from app.models import ScanResponse


def scan_to_markdown(scan: ScanResponse) -> str:
    """Render a ScanResponse into a clean, shareable Markdown security report."""
    lines = [
        f"# ClarityAPI Security Audit Report",
        "",
        f"- **Target:** `{scan.base_url}`",
        f"- **Scan ID:** `{scan.scan_id}`",
        f"- **Completed:** {scan.completed_at}",
        f"- **Security Score:** **{scan.summary.score}/100**",
        f"- **Summary:** {scan.summary.high} High | {scan.summary.medium} Medium | {scan.summary.low} Low | {scan.summary.info} Info | {scan.summary.passed} Passed",
        "",
        "---",
        "",
        "## Findings",
        "",
    ]

    for finding in scan.findings:
        lines.extend(
            [
                f"### [{finding.severity.value.upper()}] {finding.title}",
                f"- **Category:** {finding.category}",
                f"- **Endpoint:** `{finding.endpoint}`",
                f"- **Description:** {finding.description}",
            ]
        )
        if finding.evidence:
            lines.append(f"- **Evidence:** `{finding.evidence}`")
        lines.append(f"- **Remediation:** {finding.remediation}")
        if finding.curl_poc:
            lines.extend(["- **Reproduce:**", "```bash", finding.curl_poc, "```"])
        lines.append("")

    return "\n".join(lines)
