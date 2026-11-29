"""API configuration hygiene checks: security headers, CORS, rate limiting, and error leaks."""

from typing import Any, Optional
import httpx

from app.models import EndpointSpec, Finding, IrPlaybook, Severity

STACK_TRACE_MARKERS = (
    "traceback (most recent call last)",
    "file \"",
    "syntaxerror:",
    "sqlite3.",
    "sqlalchemy.",
    "psycopg2.",
    "at java.",
    "at node:",
)


async def audit_hygiene(
    base_url: str,
    endpoints: list[EndpointSpec],
    auth_token: Optional[str] = None,
    custom_headers: Optional[dict[str, str]] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> list[Finding]:
    """Check security headers, permissive CORS, rate-limit headers, and verbose error leaks."""
    findings: list[Finding] = []
    target = base_url.rstrip("/")
    headers: dict[str, str] = {**(custom_headers or {}), "Origin": "https://untrusted-origin.example"}
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token.strip()}"

    probe_url = target
    if endpoints:
        first_path = endpoints[0].path.replace("{id}", "1").lstrip("/")
        probe_url = f"{target}/{first_path}"

    client_kwargs: dict[str, Any] = {"timeout": 8.0, "follow_redirects": False}
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        try:
            resp = await client.get(probe_url, headers=headers)
        except httpx.RequestError as exc:
            return [
                Finding(
                    id="hygiene-unreachable",
                    title="Target Unreachable for Hygiene Checks",
                    category="Hygiene",
                    severity=Severity.INFO,
                    endpoint=probe_url,
                    description="Could not connect to the target endpoint.",
                    evidence=str(exc),
                    remediation="Ensure the target server is running and accessible.",
                )
            ]

        resp_headers = {k.lower(): v for k, v in resp.headers.items()}

        # 1. Security Headers
        missing_headers: list[str] = []
        if probe_url.startswith("https://") and "strict-transport-security" not in resp_headers:
            missing_headers.append("Strict-Transport-Security")
        if resp_headers.get("x-content-type-options", "").lower() != "nosniff":
            missing_headers.append("X-Content-Type-Options: nosniff")
        if "cache-control" not in resp_headers:
            missing_headers.append("Cache-Control")

        if missing_headers:
            findings.append(
                Finding(
                    id="hygiene-missing-headers",
                    title="Missing Recommended API Security Headers",
                    category="Hygiene",
                    severity=Severity.LOW,
                    endpoint=probe_url,
                    description="One or more defensive HTTP response headers are missing.",
                    evidence=f"Missing: {', '.join(missing_headers)}",
                    remediation="Add 'X-Content-Type-Options: nosniff', 'Cache-Control: no-store', and HSTS (for HTTPS) via middleware.",
                    curl_poc=f"curl -I '{probe_url}'",
                    owasp_category="API8:2023 Security Misconfiguration",
                    mitre_id="T1562",
                    mitre_name="Impair Defenses",
                )
            )
        else:
            findings.append(
                Finding(
                    id="hygiene-headers-pass",
                    title="Core Security Headers Present",
                    category="Hygiene",
                    severity=Severity.PASS,
                    endpoint=probe_url,
                    description="Recommended security headers were found on the response.",
                    evidence="X-Content-Type-Options and Cache-Control present.",
                    remediation="No action needed.",
                    owasp_category="API8:2023 Security Misconfiguration",
                )
            )

        # 2. CORS Check
        acao = resp_headers.get("access-control-allow-origin", "")
        acac = resp_headers.get("access-control-allow-credentials", "").lower()
        if acao == "https://untrusted-origin.example" and acac == "true":
            findings.append(
                Finding(
                    id="cors-reflected-credentials",
                    title="Reflected CORS Origin with Credentials Enabled",
                    category="CORS",
                    severity=Severity.HIGH,
                    endpoint=probe_url,
                    description="The server reflects arbitrary Origin headers while allowing credentials.",
                    evidence=f"ACAO={acao}, ACAC={acac}",
                    remediation="Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted domains.",
                    curl_poc=f"curl -I '{probe_url}' -H 'Origin: https://untrusted-origin.example'",
                    owasp_category="API8:2023 Security Misconfiguration",
                    mitre_id="T1189",
                    mitre_name="Drive-by Compromise / Cross-Origin Abuse",
                    ir_playbook=IrPlaybook(
                        containment="Disable credentialed CORS reflection at the API gateway.",
                        eradication="Replace dynamic Origin reflection with a static allowlist.",
                        verification="Send Origin: https://untrusted-origin.example and confirm ACAO is absent.",
                    ),
                )
            )
        elif acao == "*":
            findings.append(
                Finding(
                    id="cors-wildcard",
                    title="Wildcard CORS Policy ('*')",
                    category="CORS",
                    severity=Severity.LOW,
                    endpoint=probe_url,
                    description="Access-Control-Allow-Origin is set to '*', allowing any website to read unauthenticated responses.",
                    evidence="Access-Control-Allow-Origin: *",
                    remediation="Restrict CORS origins to your known frontend domains if the API serves sensitive data.",
                    owasp_category="API8:2023 Security Misconfiguration",
                    mitre_id="T1189",
                    mitre_name="Cross-Origin Access",
                )
            )

        # 3. Rate Limit Headers
        has_ratelimit = any(
            h in resp_headers
            for h in ("x-ratelimit-limit", "ratelimit-limit", "retry-after")
        )
        if not has_ratelimit:
            findings.append(
                Finding(
                    id="ratelimit-headers-absent",
                    title="No Rate-Limiting Headers Detected",
                    category="Rate Limit",
                    severity=Severity.INFO,
                    endpoint=probe_url,
                    description="Standard rate-limit headers (X-RateLimit-Limit / RateLimit-Limit) were not observed.",
                    evidence="Rate-limit headers absent on response.",
                    remediation="Implement per-IP/per-token rate limiting (e.g., SlowAPI or API gateway throttling) to mitigate abuse.",
                    owasp_category="API4:2023 Unrestricted Resource Consumption",
                    mitre_id="T1499",
                    mitre_name="Endpoint Denial of Service",
                )
            )

        # 4. Verbose Error / Stack-Trace Leak Check
        not_found_url = f"{target}/__clarity_nonexistent_route_check__"
        try:
            err_resp = await client.get(not_found_url, headers=headers)
            body_lower = err_resp.text.lower()
            if any(marker in body_lower for marker in STACK_TRACE_MARKERS):
                findings.append(
                    Finding(
                        id="error-stack-trace-leak",
                        title="Verbose Stack Trace / Debug Details in Error Response",
                        category="Error Handling",
                        severity=Severity.MEDIUM,
                        endpoint=not_found_url,
                        description="Error responses appear to expose internal stack traces or framework/database details.",
                        evidence=err_resp.text[:220],
                        remediation="Disable debug mode in production and return generic JSON error messages.",
                        curl_poc=f"curl -i '{not_found_url}'",
                        owasp_category="API8:2023 Security Misconfiguration",
                        mitre_id="T1082",
                        mitre_name="System Information Discovery",
                        ir_playbook=IrPlaybook(
                            containment="Disable debug/traceback flags in production environment settings.",
                            eradication="Register a global exception handler returning sanitized error codes.",
                            verification="Request an invalid route and confirm no file paths or tracebacks appear.",
                        ),
                    )
                )
        except httpx.RequestError:
            pass

    return findings
