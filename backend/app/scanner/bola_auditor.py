"""BOLA / IDOR, HTTP Method Tampering, and Sensitive Data Exposure auditor."""

import re
from typing import Any, Optional
import httpx

from app.models import EndpointSpec, Finding, IrPlaybook, Severity

SENSITIVE_RESPONSE_KEYS = {
    "password",
    "password_hash",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "ssn",
    "credit_card",
}


def _materialize_path(path: str, sample_id: str = "1") -> str:
    return re.sub(r"\{[^}]+\}", sample_id, path)


def _join_url(base_url: str, path: str) -> str:
    return f"{base_url.rstrip('/')}/{path.lstrip('/')}"


def _find_sensitive_keys(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_RESPONSE_KEYS:
                found.append(str(k))
            found.extend(_find_sensitive_keys(v))
    elif isinstance(obj, list):
        for item in obj[:5]:
            found.extend(_find_sensitive_keys(item))
    return sorted(set(found))


async def audit_bola(
    base_url: str,
    endpoints: list[EndpointSpec],
    user_a_token: Optional[str] = None,
    user_b_token: Optional[str] = None,
    custom_headers: Optional[dict[str, str]] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> list[Finding]:
    """Compare Unauthenticated, User A, and User B responses, plus method tampering and data leaks."""
    findings: list[Finding] = []
    if not endpoints:
        return findings

    extra = dict(custom_headers or {})
    headers_a = {**extra, **({"Authorization": f"Bearer {user_a_token.strip()}"} if user_a_token else {})}
    headers_b = {**extra, **({"Authorization": f"Bearer {user_b_token.strip()}"} if user_b_token else {})}

    client_kwargs: dict[str, Any] = {"timeout": 8.0, "follow_redirects": False}
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        for ep in endpoints[:15]:
            if ep.method.upper() != "GET":
                continue

            concrete_path = _materialize_path(ep.path, "1")
            url = _join_url(base_url, concrete_path)

            # 1. Unauthenticated access & HTTP Method Tampering on protected endpoints
            if ep.requires_auth or "{" in ep.path:
                try:
                    unauth_resp = await client.get(url, headers=extra)
                    if 200 <= unauth_resp.status_code < 300:
                        findings.append(
                            Finding(
                                id=f"auth-unauth-{concrete_path}",
                                title="Unauthenticated Access Allowed on Protected Endpoint",
                                category="BOLA/IDOR",
                                severity=Severity.HIGH,
                                endpoint=f"{ep.method} {concrete_path}",
                                description="Endpoint returned a 2xx response without an Authorization header.",
                                evidence=f"HTTP {unauth_resp.status_code} ({len(unauth_resp.text)} bytes)",
                                remediation="Enforce authentication middleware on all non-public routes.",
                                curl_poc=f"curl -i '{url}'",
                                owasp_category="API2:2023 Broken Authentication",
                                mitre_id="T1190",
                                mitre_name="Exploit Public-Facing Application",
                                ir_playbook=IrPlaybook(
                                    containment="Block public access at the reverse proxy/gateway until auth middleware is restored.",
                                    eradication="Require valid session/JWT verification on the route handler.",
                                    verification="Confirm unauthenticated GET returns 401 Unauthorized.",
                                ),
                            )
                        )
                    elif unauth_resp.status_code in (401, 403):
                        # Safe HTTP Method Tampering check
                        for alt_method in ("POST", "PUT", "DELETE"):
                            try:
                                alt_resp = await client.request(alt_method, url, headers=extra)
                                if 200 <= alt_resp.status_code < 300:
                                    findings.append(
                                        Finding(
                                            id=f"method-tamper-{alt_method}-{concrete_path}",
                                            title=f"HTTP Method Tampering Bypass ({alt_method})",
                                            category="Auth Bypass",
                                            severity=Severity.HIGH,
                                            endpoint=f"{alt_method} {concrete_path}",
                                            description=f"GET returned HTTP {unauth_resp.status_code}, but {alt_method} without auth returned HTTP {alt_resp.status_code}.",
                                            evidence=f"GET={unauth_resp.status_code} vs {alt_method}={alt_resp.status_code}",
                                            remediation="Apply authentication middleware globally across all HTTP methods.",
                                            curl_poc=f"curl -i -X {alt_method} '{url}'",
                                            owasp_category="API5:2023 Broken Function Level Authorization",
                                            mitre_id="T1190",
                                            mitre_name="Exploit Public-Facing Application",
                                        )
                                    )
                                    break
                            except httpx.RequestError:
                                continue
                except httpx.RequestError:
                    continue

            # 2. Compare User A vs User B on parameterized resource endpoints
            if "{" in ep.path and user_a_token and user_b_token:
                try:
                    resp_a = await client.get(url, headers=headers_a)
                    resp_b = await client.get(url, headers=headers_b)

                    # Check for sensitive keys exposed in User A's 200 response
                    if 200 <= resp_a.status_code < 300:
                        try:
                            leaked = _find_sensitive_keys(resp_a.json())
                            if leaked:
                                findings.append(
                                    Finding(
                                        id=f"data-exposure-{concrete_path}",
                                        title="Sensitive Fields Exposed in API Response",
                                        category="Data Exposure",
                                        severity=Severity.MEDIUM,
                                        endpoint=f"{ep.method} {concrete_path}",
                                        description="The JSON response contains sensitive property names that should not be returned to clients.",
                                        evidence=f"Exposed keys: {', '.join(leaked)}",
                                        remediation="Use explicit response DTOs/serializers to exclude secrets and internal fields.",
                                        owasp_category="API3:2023 Broken Object Property Level Authorization",
                                        mitre_id="T1552",
                                        mitre_name="Unsecured Credentials",
                                        ir_playbook=IrPlaybook(
                                            containment="Rotate any exposed API keys/secrets returned by this endpoint.",
                                            eradication="Filter response fields using a strict Pydantic response_model.",
                                            verification="Inspect response JSON to confirm sensitive keys are absent.",
                                        ),
                                    )
                                )
                        except ValueError:
                            pass

                    if 200 <= resp_a.status_code < 300 and 200 <= resp_b.status_code < 300:
                        findings.append(
                            Finding(
                                id=f"bola-{concrete_path}",
                                title="Potential BOLA / IDOR Across User Tokens",
                                category="BOLA/IDOR",
                                severity=Severity.HIGH,
                                endpoint=f"{ep.method} {concrete_path}",
                                description=(
                                    "Both User A and User B received HTTP 2xx for the same resource identifier. "
                                    "If this resource belongs to User A, User B may be able to read it without ownership checks."
                                ),
                                evidence=(
                                    f"User A: HTTP {resp_a.status_code} | "
                                    f"User B: HTTP {resp_b.status_code}"
                                ),
                                remediation=(
                                    "Enforce object-level ownership checks on every resource query "
                                    "(e.g., verify resource.owner_id == current_user.id)."
                                ),
                                curl_poc=f"curl -i '{url}' -H 'Authorization: Bearer <USER_B_TOKEN>'",
                                owasp_category="API1:2023 Broken Object Level Authorization",
                                mitre_id="T1078",
                                mitre_name="Valid Accounts",
                                ir_playbook=IrPlaybook(
                                    containment="Audit access logs for sequential ID enumeration on this route and rate-limit suspicious IPs.",
                                    eradication="Add explicit ownership verification (resource.owner_id == current_user.sub) in the handler.",
                                    verification="Re-run ClarityAPI BOLA check and confirm User B receives HTTP 403 Forbidden.",
                                ),
                            )
                        )
                    elif 200 <= resp_a.status_code < 300 and resp_b.status_code in (401, 403, 404):
                        findings.append(
                            Finding(
                                id=f"bola-pass-{concrete_path}",
                                title="Object-Level Access Control Enforced",
                                category="BOLA/IDOR",
                                severity=Severity.PASS,
                                endpoint=f"{ep.method} {concrete_path}",
                                description="User B was denied access to User A's resource identifier.",
                                evidence=f"User A: HTTP {resp_a.status_code} | User B: HTTP {resp_b.status_code}",
                                remediation="No action needed.",
                                owasp_category="API1:2023 Broken Object Level Authorization",
                                mitre_id="T1078",
                                mitre_name="Valid Accounts",
                            )
                        )
                except httpx.RequestError:
                    continue

    return findings
