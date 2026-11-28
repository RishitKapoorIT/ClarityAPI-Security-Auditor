"""BOLA / IDOR and Broken Authentication auditor using User A vs User B token comparison."""

import re
from typing import Optional
import httpx

from app.models import EndpointSpec, Finding, Severity


def _materialize_path(path: str, sample_id: str = "1") -> str:
    return re.sub(r"\{[^}]+\}", sample_id, path)


def _join_url(base_url: str, path: str) -> str:
    return f"{base_url.rstrip('/')}/{path.lstrip('/')}"


async def audit_bola(
    base_url: str,
    endpoints: list[EndpointSpec],
    user_a_token: Optional[str] = None,
    user_b_token: Optional[str] = None,
) -> list[Finding]:
    """Compare Unauthenticated, User A, and User B responses on API endpoints."""
    findings: list[Finding] = []
    if not endpoints:
        return findings

    headers_a = {"Authorization": f"Bearer {user_a_token.strip()}"} if user_a_token else {}
    headers_b = {"Authorization": f"Bearer {user_b_token.strip()}"} if user_b_token else {}

    async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
        for ep in endpoints[:15]:
            if ep.method.upper() != "GET":
                continue

            concrete_path = _materialize_path(ep.path, "1")
            url = _join_url(base_url, concrete_path)

            # 1. Check unauthenticated access on auth-marked or parameterized endpoints
            if ep.requires_auth or "{" in ep.path:
                try:
                    unauth_resp = await client.get(url)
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
                            )
                        )
                except httpx.RequestError:
                    continue

            # 2. Compare User A vs User B on parameterized resource endpoints
            if "{" in ep.path and user_a_token and user_b_token:
                try:
                    resp_a = await client.get(url, headers=headers_a)
                    resp_b = await client.get(url, headers=headers_b)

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
                            )
                        )
                except httpx.RequestError:
                    continue

    return findings
