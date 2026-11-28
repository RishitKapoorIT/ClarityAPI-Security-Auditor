"""Unit and API tests for ClarityAPI backend."""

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


def test_jwt_auditor_flags_weak_secret_missing_exp_and_pii() -> None:
    token = jwt.encode({"sub": "user1", "password": "plain"}, "secret", algorithm="HS256")
    res = audit_jwt_static(token)
    assert res.valid_format is True
    ids = {f.id for f in res.findings}
    assert "jwt-missing-exp" in ids
    assert "jwt-sensitive-payload" in ids
    assert "jwt-weak-secret" in ids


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
