"""Markdown and JSON report exporters for ClarityAPI scan results."""

from app.models import ScanResponse


def scan_to_markdown(scan: ScanResponse) -> str:
    """Render a ScanResponse into a clean, shareable Markdown security report."""
    lines = [
        "# ClarityAPI Security Audit Report",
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
            ]
        )
        if finding.owasp_category:
            lines.append(f"- **OWASP:** {finding.owasp_category}")
        if finding.mitre_id:
            lines.append(f"- **MITRE ATT&CK:** `{finding.mitre_id}` — {finding.mitre_name}")
        lines.append(f"- **Description:** {finding.description}")
        if finding.evidence:
            lines.append(f"- **Evidence:** `{finding.evidence}`")
        lines.append(f"- **Remediation:** {finding.remediation}")
        if finding.ir_playbook:
            lines.extend(
                [
                    "- **IR Playbook:**",
                    f"  - *Containment:* {finding.ir_playbook.containment}",
                    f"  - *Eradication:* {finding.ir_playbook.eradication}",
                    f"  - *Verification:* {finding.ir_playbook.verification}",
                ]
            )
        if finding.curl_poc:
            lines.extend(["- **Reproduce:**", "```bash", finding.curl_poc, "```"])
        lines.append("")

    return "\n".join(lines)
