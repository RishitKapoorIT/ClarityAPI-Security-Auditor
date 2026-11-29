"""JWT security analyzer for static claim/header inspection and safe active probes."""

import base64
import json
from datetime import datetime, timezone
from typing import Any, Optional
import httpx
import jwt

from app.models import Finding, IrPlaybook, JwtAuditResponse, Severity

SENSITIVE_PAYLOAD_KEYS = {
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "ssn",
    "credit_card",
    "card_number",
    "pin",
}

COMMON_DEV_SECRETS = [
    "secret",
    "changeme",
    "password",
    "123456",
    "dev-secret",
    "jwt_secret",
    "your-256-bit-secret",
    "supersecret",
    "test",
]

KID_INJECTION_MARKERS = ("../", "..\\", ";", "|", "'", '"', "`", "$(", "${")


def _strip_bearer(token: str) -> str:
    cleaned = token.strip()
    if cleaned.lower().startswith("bearer "):
        return cleaned[7:].strip()
    return cleaned


def _b64url_encode(data: dict[str, Any]) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_alg_none_token(payload: dict[str, Any]) -> str:
    header = {"alg": "none", "typ": "JWT"}
    return f"{_b64url_encode(header)}.{_b64url_encode(payload)}."


def _tamper_signature(token: str) -> str:
    parts = token.split(".")
    if len(parts) != 3 or not parts[2]:
        return token + "tampered"
    sig = parts[2]
    flipped = "A" if sig[-1] != "A" else "B"
    return f"{parts[0]}.{parts[1]}.{sig[:-1]}{flipped}"


def audit_jwt_static(token: str, check_weak_secrets: bool = True) -> JwtAuditResponse:
    """Decode a JWT and run static security configuration checks."""
    raw_token = _strip_bearer(token)
    findings: list[Finding] = []

    try:
        header = jwt.get_unverified_header(raw_token)
        payload = jwt.decode(raw_token, options={"verify_signature": False})
    except Exception as exc:
        return JwtAuditResponse(
            valid_format=False,
            findings=[
                Finding(
                    id="jwt-invalid-format",
                    title="Malformed JWT Format",
                    category="JWT",
                    severity=Severity.HIGH,
                    endpoint="JWT Token",
                    description="The provided string could not be parsed as a valid JSON Web Token.",
                    evidence=str(exc),
                    remediation="Ensure the token follows the standard header.payload.signature JWS structure.",
                    owasp_category="API2:2023 Broken Authentication",
                    mitre_id="T1550.001",
                    mitre_name="Application Access Token",
                )
            ],
            summary="Invalid JWT format.",
        )

    alg = str(header.get("alg", "")).strip()
    if alg.lower() == "none" or alg == "":
        findings.append(
            Finding(
                id="jwt-alg-none",
                title="Insecure 'alg: none' Header",
                category="JWT",
                severity=Severity.HIGH,
                endpoint="JWT Header",
                description="The token specifies 'alg: none' (or omits an algorithm), disabling cryptographic signature verification.",
                evidence=f"Header alg={alg!r}",
                remediation="Enforce an explicit algorithm allowlist (e.g., HS256 or RS256) on the server and reject 'none'.",
                owasp_category="API2:2023 Broken Authentication",
                mitre_id="T1550.001",
                mitre_name="Application Access Token",
                ir_playbook=IrPlaybook(
                    containment="Revoke active sessions issued under unverified tokens and block 'alg: none' at the API gateway.",
                    eradication="Pin an explicit algorithm list in JWT verification middleware.",
                    verification="Send a forged 'alg: none' token and confirm HTTP 401 Unauthorized.",
                ),
            )
        )

    kid = header.get("kid")
    if isinstance(kid, str) and any(marker in kid for marker in KID_INJECTION_MARKERS):
        findings.append(
            Finding(
                id="jwt-kid-suspicious",
                title="Suspicious 'kid' Header Value",
                category="JWT",
                severity=Severity.HIGH,
                endpoint="JWT Header",
                description="The 'kid' (Key ID) header contains path-traversal or injection-like characters.",
                evidence=f"kid={kid!r}",
                remediation="Validate 'kid' against a strict allowlist of known key identifiers before key lookup.",
                owasp_category="API2:2023 Broken Authentication",
                mitre_id="T1190",
                mitre_name="Exploit Public-Facing Application",
                ir_playbook=IrPlaybook(
                    containment="Reject tokens with non-alphanumeric 'kid' headers and audit key-store access logs.",
                    eradication="Map 'kid' via an in-memory dictionary allowlist rather than file paths or SQL queries.",
                    verification="Test traversal characters in 'kid' and confirm HTTP 401 rejection.",
                ),
            )
        )

    now_ts = datetime.now(timezone.utc).timestamp()
    exp = payload.get("exp")
    iat = payload.get("iat")
    is_expired: Optional[bool] = None
    expires_at: Optional[str] = None

    if exp is None:
        findings.append(
            Finding(
                id="jwt-missing-exp",
                title="Missing Expiration ('exp') Claim",
                category="JWT",
                severity=Severity.MEDIUM,
                endpoint="JWT Payload",
                description="The token has no 'exp' claim, meaning it may remain valid indefinitely if leaked.",
                evidence="Claim 'exp' is absent.",
                remediation="Always set a short-lived 'exp' claim (e.g., 15–60 minutes for access tokens).",
                owasp_category="API2:2023 Broken Authentication",
                mitre_id="T1550.001",
                mitre_name="Application Access Token",
                ir_playbook=IrPlaybook(
                    containment="Rotate signing keys or revoke long-lived sessions if token exposure is suspected.",
                    eradication="Require 'exp' in token issuance and enforce verify_exp=True on validation.",
                    verification="Decode a newly issued token and verify 'exp' is within policy.",
                ),
            )
        )
    elif isinstance(exp, (int, float)):
        expires_at = datetime.fromtimestamp(exp, tz=timezone.utc).isoformat()
        is_expired = exp < now_ts
        if is_expired:
            findings.append(
                Finding(
                    id="jwt-expired",
                    title="Token Is Currently Expired",
                    category="JWT",
                    severity=Severity.INFO,
                    endpoint="JWT Payload",
                    description="The token's 'exp' timestamp is in the past.",
                    evidence=f"Expired at {expires_at}",
                    remediation="Refresh the token before running active endpoint checks.",
                    owasp_category="API2:2023 Broken Authentication",
                    mitre_id="T1550.001",
                    mitre_name="Application Access Token",
                )
            )
        if isinstance(iat, (int, float)) and (exp - iat) > 7 * 86400:
            days = round((exp - iat) / 86400, 1)
            findings.append(
                Finding(
                    id="jwt-long-lifetime",
                    title="Overly Long Token Lifetime",
                    category="JWT",
                    severity=Severity.LOW,
                    endpoint="JWT Payload",
                    description=f"Token validity spans {days} days, increasing risk if a token is compromised.",
                    evidence=f"exp - iat = {days} days",
                    remediation="Use short-lived access tokens paired with rotating refresh tokens.",
                    owasp_category="API2:2023 Broken Authentication",
                    mitre_id="T1550.001",
                    mitre_name="Application Access Token",
                )
            )

    if "aud" not in payload or "iss" not in payload:
        missing = [c for c in ("iss", "aud") if c not in payload]
        findings.append(
            Finding(
                id="jwt-missing-iss-aud",
                title=f"Missing {', '.join(missing)} Claim(s)",
                category="JWT",
                severity=Severity.LOW,
                endpoint="JWT Payload",
                description="Missing issuer ('iss') or audience ('aud') claims makes cross-service token replay easier.",
                evidence=f"Absent claims: {', '.join(missing)}",
                remediation="Include and strictly validate both 'iss' and 'aud' claims.",
                owasp_category="API2:2023 Broken Authentication",
                mitre_id="T1550.001",
                mitre_name="Application Access Token",
            )
        )

    leaked_keys = [k for k in payload.keys() if str(k).lower() in SENSITIVE_PAYLOAD_KEYS]
    if leaked_keys:
        findings.append(
            Finding(
                id="jwt-sensitive-payload",
                title="Sensitive Field Names in JWT Payload",
                category="JWT",
                severity=Severity.HIGH,
                endpoint="JWT Payload",
                description="JWT payloads are Base64URL-encoded (not encrypted) and readable by anyone holding the token.",
                evidence=f"Sensitive keys found: {', '.join(leaked_keys)}",
                remediation="Never store passwords, secrets, or sensitive PII inside standard JWS payloads; use JWE or opaque references.",
                owasp_category="API3:2023 Broken Object Property Level Authorization",
                mitre_id="T1552",
                mitre_name="Unsecured Credentials",
                ir_playbook=IrPlaybook(
                    containment="Invalidate existing tokens containing sensitive claims and rotate exposed credentials.",
                    eradication="Strip sensitive fields from JWT claim generation; keep only subject ID and scopes.",
                    verification="Inspect newly issued JWT payloads to confirm no PII or secrets appear.",
                ),
            )
        )

    if check_weak_secrets and alg.upper().startswith("HS"):
        for candidate in COMMON_DEV_SECRETS:
            try:
                jwt.decode(
                    raw_token,
                    candidate,
                    algorithms=[alg.upper()],
                    options={"verify_exp": False, "verify_aud": False, "verify_iss": False},
                )
                findings.append(
                    Finding(
                        id="jwt-weak-secret",
                        title="Weak / Default HMAC Signing Secret",
                        category="JWT",
                        severity=Severity.HIGH,
                        endpoint="JWT Signature",
                        description="The token signature verified against a well-known default development secret.",
                        evidence=f"Matched common dev secret pattern (length {len(candidate)}).",
                        remediation="Rotate immediately to a cryptographically random secret of at least 256 bits (32+ bytes).",
                        owasp_category="API2:2023 Broken Authentication",
                        mitre_id="T1552.001",
                        mitre_name="Credentials In Files / Config",
                        ir_playbook=IrPlaybook(
                            containment="Rotate the JWT signing secret immediately in production secrets manager (invalidating forged tokens).",
                            eradication="Generate a 256-bit random key and load it exclusively from environment variables.",
                            verification="Re-run ClarityAPI JWT Inspector on a fresh token to confirm weak secret check passes.",
                        ),
                    )
                )
                break
            except jwt.InvalidTokenError:
                continue

    if not findings:
        findings.append(
            Finding(
                id="jwt-static-pass",
                title="JWT Static Hygiene Passed",
                category="JWT",
                severity=Severity.PASS,
                endpoint="JWT Token",
                description="No common static JWT configuration issues were detected.",
                evidence=f"Algorithm: {alg or 'unknown'}",
                remediation="Continue enforcing signature, expiry, issuer, and audience validation on the server.",
                owasp_category="API2:2023 Broken Authentication",
                mitre_id="T1550.001",
                mitre_name="Application Access Token",
            )
        )

    high_count = sum(1 for f in findings if f.severity == Severity.HIGH)
    summary = (
        f"Decoded {alg or 'unknown'} JWT with {len(findings)} check(s) "
        f"({high_count} high severity)."
    )

    return JwtAuditResponse(
        valid_format=True,
        header=header,
        payload=payload,
        is_expired=is_expired,
        expires_at=expires_at,
        findings=findings,
        summary=summary,
    )


async def audit_jwt_active(
    token: str,
    target_url: str,
    method: str = "GET",
    check_weak_secrets: bool = True,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> JwtAuditResponse:
    """Run static JWT checks plus safe active verification probes against a target URL."""
    result = audit_jwt_static(token, check_weak_secrets=check_weak_secrets)
    if not result.valid_format:
        return result

    raw_token = _strip_bearer(token)
    alg_none_token = _make_alg_none_token(result.payload)
    tampered_token = _tamper_signature(raw_token)

    client_kwargs: dict[str, Any] = {"timeout": 8.0, "follow_redirects": False}
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        for check_id, title, probe_token, desc, rem in [
            (
                "jwt-active-alg-none",
                "Server Accepts 'alg: none' Unsigned JWT",
                alg_none_token,
                "The target endpoint returned a 2xx response when presented with an unsigned 'alg: none' token.",
                "Configure your JWT middleware to explicitly reject 'alg: none' and require a trusted algorithm.",
            ),
            (
                "jwt-active-tampered-sig",
                "Server Accepts Tampered JWT Signature",
                tampered_token,
                "The target endpoint returned a 2xx response even after the JWT signature was modified.",
                "Ensure signature verification is enabled and not bypassed by decode-only middleware.",
            ),
        ]:
            try:
                resp = await client.request(
                    method.upper(),
                    target_url,
                    headers={"Authorization": f"Bearer {probe_token}"},
                )
                if 200 <= resp.status_code < 300:
                    result.findings.insert(
                        0,
                        Finding(
                            id=check_id,
                            title=title,
                            category="JWT",
                            severity=Severity.HIGH,
                            endpoint=target_url,
                            description=desc,
                            evidence=f"HTTP {resp.status_code} returned for tampered token.",
                            remediation=rem,
                            curl_poc=f"curl -i -X {method.upper()} '{target_url}' -H 'Authorization: Bearer {probe_token}'",
                            owasp_category="API2:2023 Broken Authentication",
                            mitre_id="T1550.001",
                            mitre_name="Application Access Token",
                            ir_playbook=IrPlaybook(
                                containment="Block unverified/unsigned JWTs at the API gateway and inspect access logs for forged 'sub' claims.",
                                eradication="Replace custom Base64 decoding with strict jwt.decode(..., algorithms=['HS256']) verification.",
                                verification="Re-run ClarityAPI active JWT probe and confirm HTTP 401.",
                            ),
                        ),
                    )
                else:
                    result.findings.append(
                        Finding(
                            id=f"{check_id}-pass",
                            title=f"Properly Rejected: {title.replace('Server Accepts ', '')}",
                            category="JWT",
                            severity=Severity.PASS,
                            endpoint=target_url,
                            description="The server rejected the invalid/tampered JWT as expected.",
                            evidence=f"HTTP {resp.status_code}",
                            remediation="No action needed.",
                            owasp_category="API2:2023 Broken Authentication",
                            mitre_id="T1550.001",
                            mitre_name="Application Access Token",
                        )
                    )
            except httpx.RequestError as exc:
                result.findings.append(
                    Finding(
                        id=f"{check_id}-error",
                        title="Active JWT Probe Connection Error",
                        category="JWT",
                        severity=Severity.INFO,
                        endpoint=target_url,
                        description="Could not reach target URL for active JWT verification.",
                        evidence=str(exc),
                        remediation="Verify the target URL is reachable and running.",
                    )
                )

    return result
