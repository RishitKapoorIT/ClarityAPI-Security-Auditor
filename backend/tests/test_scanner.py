"""Unit and API tests for ClarityAPI backend v2."""

from datetime import datetime, timedelta, timezone
import json
import jwt
from fastapi.testclient import TestClient

from app.main import app
from app.models import Severity
from app.scanner.jwt_auditor import audit_jwt_static
from app.scanner.openapi_parser import parse_openapi_spec

client = TestClient(app)


def test_health_endpoint() -> None:
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_parse_openapi_json_and_yaml() -> None:
    json_spec = json.dumps(
        {
            "openapi": "3.0.0",
            "info": {"title": "Orders API", "version": "2.0"},
            "servers": [{"url": "https://api.example.com/v1"}],
            "paths": {
                "/orders/{id}": {
                    "get": {
                        "summary": "Get order",
                        "security": [{"bearerAuth": []}],
                    }
                }
            },
        }
    )
    parsed = parse_openapi_spec(json_spec)
    assert parsed.title == "Orders API"
    assert parsed.server_url == "https://api.example.com/v1"
    assert len(parsed.endpoints) == 1
    assert parsed.endpoints[0].requires_auth is True
    assert "id" in parsed.endpoints[0].parameters

    yaml_spec = """
openapi: 3.0.0
info:
  title: YAML API
  version: "1.0"
paths:
  /health:
    get:
      summary: Health check
"""
    parsed_yaml = parse_openapi_spec(yaml_spec)
    assert parsed_yaml.title == "YAML API"
    assert parsed_yaml.endpoints[0].path == "/health"


def test_jwt_auditor_flags_weak_secret_missing_exp_and_pii_with_mitre() -> None:
    token = jwt.encode({"sub": "user1", "password": "plain"}, "secret", algorithm="HS256")
    res = audit_jwt_static(token)
    assert res.valid_format is True
    ids = {f.id for f in res.findings}
    assert "jwt-missing-exp" in ids
    assert "jwt-sensitive-payload" in ids
    assert "jwt-weak-secret" in ids
    weak = next(f for f in res.findings if f.id == "jwt-weak-secret")
    assert weak.mitre_id == "T1552.001"
    assert weak.ir_playbook is not None


def test_jwt_auditor_passes_strong_token() -> None:
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {
            "sub": "user-123",
            "iss": "clarity-auth",
            "aud": "clarity-api",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=30)).timestamp()),
        },
        "a-very-strong-random-32-byte-secret-key-999!",
        algorithm="HS256",
    )
    res = audit_jwt_static(token)
    assert res.valid_format is True
    assert all(f.severity == Severity.PASS for f in res.findings)


def test_jwt_audit_route() -> None:
    token = jwt.encode({"sub": "123"}, "changeme", algorithm="HS256")
    resp = client.post("/api/jwt/audit", json={"token": token})
    assert resp.status_code == 200
    data = resp.json()
    assert data["valid_format"] is True
    assert any(f["id"] == "jwt-weak-secret" for f in data["findings"])


def test_log_triage_detects_all_attack_patterns() -> None:
    sample_resp = client.get("/api/logs/sample")
    assert sample_resp.status_code == 200
    log_text = sample_resp.json()["log_content"]

    triage_resp = client.post("/api/logs/triage", json={"log_content": log_text})
    assert triage_resp.status_code == 200
    data = triage_resp.json()
    mitre_ids = {inc["mitre_id"] for inc in data["incidents"]}
    assert {"T1087", "T1110", "T1190", "T1595"}.issubset(mitre_ids)


def test_builtin_demo_scan_and_markdown_export() -> None:
    toks = client.get("/api/demo/demo-tokens").json()
    scan_resp = client.post(
        "/api/scan",
        json={
            "base_url": "/api/demo",
            "endpoints": [
                {"method": "GET", "path": "/users/{id}", "requires_auth": True, "parameters": ["id"]},
                {"method": "GET", "path": "/orders/{id}", "requires_auth": True, "parameters": ["id"]},
            ],
            "user_a_token": toks["user_a_token"],
            "user_b_token": toks["user_b_token"],
            "run_jwt_checks": True,
            "run_bola_checks": True,
            "run_hygiene_checks": True,
        },
    )
    assert scan_resp.status_code == 200
    scan_data = scan_resp.json()
    finding_ids = {f["id"] for f in scan_data["findings"]}
    assert "bola-/users/1" in finding_ids
    assert "data-exposure-/users/1" in finding_ids
    assert "bola-pass-/orders/1" in finding_ids

    md_resp = client.post("/api/scan/export/markdown", json=scan_data)
    assert md_resp.status_code == 200
    assert "MITRE ATT&CK" in md_resp.text
    assert "IR Playbook" in md_resp.text
