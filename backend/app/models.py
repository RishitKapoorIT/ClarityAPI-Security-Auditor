"""Pydantic schemas for ClarityAPI requests, findings, and scan reports."""

from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    PASS = "pass"


class EndpointSpec(BaseModel):
    method: str = "GET"
    path: str
    summary: str = ""
    requires_auth: bool = False
    parameters: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    title: str
    category: str
    severity: Severity
    endpoint: str
    description: str
    evidence: str = ""
    remediation: str
    curl_poc: str = ""


class JwtAuditRequest(BaseModel):
    token: str
    target_url: Optional[str] = None
    method: str = "GET"
    check_weak_secrets: bool = True


class JwtAuditResponse(BaseModel):
    valid_format: bool
    header: dict[str, Any] = Field(default_factory=dict)
    payload: dict[str, Any] = Field(default_factory=dict)
    is_expired: Optional[bool] = None
    expires_at: Optional[str] = None
    findings: list[Finding] = Field(default_factory=list)
    summary: str = ""


class OpenApiParseRequest(BaseModel):
    spec_content: str


class OpenApiParseResponse(BaseModel):
    title: str = "Untitled API"
    version: str = "1.0.0"
    server_url: str = ""
    endpoints: list[EndpointSpec] = Field(default_factory=list)


class ScanRequest(BaseModel):
    base_url: str
    openapi_spec: Optional[str] = None
    endpoints: list[EndpointSpec] = Field(default_factory=list)
    user_a_token: Optional[str] = None
    user_b_token: Optional[str] = None
    run_jwt_checks: bool = True
    run_bola_checks: bool = True
    run_hygiene_checks: bool = True


class ScanSummary(BaseModel):
    total_endpoints: int = 0
    total_findings: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0
    passed: int = 0
    score: int = 100


class ScanResponse(BaseModel):
    scan_id: str
    base_url: str
    started_at: str
    completed_at: str
    discovered_endpoints: list[EndpointSpec] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    summary: ScanSummary
