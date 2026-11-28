"""FastAPI entrypoint for ClarityAPI Security Auditor."""

from datetime import datetime, timezone
import uuid
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

from app.models import (
    Finding,
    JwtAuditRequest,
    JwtAuditResponse,
    OpenApiParseRequest,
    OpenApiParseResponse,
    ScanRequest,
    ScanResponse,
    ScanSummary,
    Severity,
)
from app.reporters.export import scan_to_markdown
from app.scanner.bola_auditor import audit_bola
from app.scanner.hygiene_checks import audit_hygiene
from app.scanner.jwt_auditor import audit_jwt_active, audit_jwt_static
from app.scanner.openapi_parser import parse_openapi_spec

app = FastAPI(
    title="ClarityAPI Security Auditor",
    version="1.0.0",
    description="Automated API & JWT security auditing engine.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _compute_summary(endpoint_count: int, findings: list[Finding]) -> ScanSummary:
    high = sum(1 for f in findings if f.severity == Severity.HIGH)
    medium = sum(1 for f in findings if f.severity == Severity.MEDIUM)
    low = sum(1 for f in findings if f.severity == Severity.LOW)
    info = sum(1 for f in findings if f.severity == Severity.INFO)
    passed = sum(1 for f in findings if f.severity == Severity.PASS)

    penalty = high * 20 + medium * 10 + low * 4
    score = max(0, min(100, 100 - penalty))

    return ScanSummary(
        total_endpoints=endpoint_count,
        total_findings=len(findings),
        high=high,
        medium=medium,
        low=low,
        info=info,
        passed=passed,
        score=score,
    )


@app.get("/api/health")
async def health_check() -> dict[str, str]:
    return {"status": "ok", "service": "ClarityAPI"}


@app.post("/api/openapi/parse", response_model=OpenApiParseResponse)
async def parse_spec(req: OpenApiParseRequest) -> OpenApiParseResponse:
    try:
        return parse_openapi_spec(req.spec_content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/jwt/audit", response_model=JwtAuditResponse)
async def jwt_audit(req: JwtAuditRequest) -> JwtAuditResponse:
    if req.target_url:
        return await audit_jwt_active(
            token=req.token,
            target_url=req.target_url,
            method=req.method,
            check_weak_secrets=req.check_weak_secrets,
        )
    return audit_jwt_static(token=req.token, check_weak_secrets=req.check_weak_secrets)


@app.post("/api/scan", response_model=ScanResponse)
async def run_scan(req: ScanRequest) -> ScanResponse:
    started_at = datetime.now(timezone.utc).isoformat()
    endpoints = list(req.endpoints)

    if req.openapi_spec:
        try:
            parsed = parse_openapi_spec(req.openapi_spec)
            if not endpoints:
                endpoints = parsed.endpoints
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"OpenAPI parse error: {exc}") from exc

    findings: list[Finding] = []

    if req.run_jwt_checks and req.user_a_token:
        target_for_jwt = None
        if endpoints:
            first_path = endpoints[0].path.replace("{id}", "1").lstrip("/")
            target_for_jwt = f"{req.base_url.rstrip('/')}/{first_path}"
        jwt_res = (
            await audit_jwt_active(req.user_a_token, target_for_jwt)
            if target_for_jwt
            else audit_jwt_static(req.user_a_token)
        )
        findings.extend(jwt_res.findings)

    if req.run_bola_checks:
        findings.extend(
            await audit_bola(
                base_url=req.base_url,
                endpoints=endpoints,
                user_a_token=req.user_a_token,
                user_b_token=req.user_b_token,
            )
        )

    if req.run_hygiene_checks:
        findings.extend(
            await audit_hygiene(
                base_url=req.base_url,
                endpoints=endpoints,
                auth_token=req.user_a_token,
            )
        )

    completed_at = datetime.now(timezone.utc).isoformat()
    summary = _compute_summary(len(endpoints), findings)

    return ScanResponse(
        scan_id=str(uuid.uuid4())[:8],
        base_url=req.base_url,
        started_at=started_at,
        completed_at=completed_at,
        discovered_endpoints=endpoints,
        findings=findings,
        summary=summary,
    )


@app.post("/api/scan/export/markdown", response_class=PlainTextResponse)
async def export_markdown(scan: ScanResponse) -> str:
    return scan_to_markdown(scan)
