"""Built-in safe demo routes mounted at /api/demo/* so Vercel users can test in one click."""

import base64
import json
from typing import Any, Optional
from fastapi import APIRouter, Header, HTTPException
import jwt

DEMO_SECRET = "secret"

demo_router = APIRouter(prefix="/api/demo", tags=["demo"])

DEMO_USERS = {
    "1": {
        "id": "1",
        "username": "alice",
        "email": "alice@example.local",
        "api_key": "demo_key_alice_12345",  # Intentional sensitive field exposure for scanner demo
    },
    "2": {
        "id": "2",
        "username": "bob",
        "email": "bob@example.local",
        "api_key": "demo_key_bob_67890",
    },
}

DEMO_ORDERS = {
    "1": {"order_id": "1", "owner_id": "1", "item": "Hardware Security Key", "total": 55},
    "2": {"order_id": "2", "owner_id": "2", "item": "USB-C Dock", "total": 85},
}


def _decode_flawed_jwt(authorization: Optional[str]) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization[7:].strip()
    parts = token.split(".")
    if len(parts) < 2:
        raise HTTPException(status_code=401, detail="Invalid token")
    padded = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid payload") from exc


def _decode_strict_jwt(authorization: Optional[str]) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization[7:].strip()
    try:
        return jwt.decode(token, DEMO_SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail="Invalid token") from exc


@demo_router.get("/health")
async def demo_health() -> dict[str, str]:
    return {"status": "ok", "target": "ClarityAPI Built-in Demo"}


@demo_router.get("/demo-tokens")
async def get_demo_tokens() -> dict[str, str]:
    token_a = jwt.encode({"sub": "1", "username": "alice", "role": "user"}, DEMO_SECRET, algorithm="HS256")
    token_b = jwt.encode({"sub": "2", "username": "bob", "role": "user"}, DEMO_SECRET, algorithm="HS256")
    return {"user_a_token": token_a, "user_b_token": token_b}


@demo_router.get("/users/{user_id}")
async def demo_get_user(user_id: str, authorization: Optional[str] = Header(default=None)) -> dict[str, Any]:
    _decode_flawed_jwt(authorization)
    user = DEMO_USERS.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@demo_router.get("/orders/{order_id}")
async def demo_get_order(order_id: str, authorization: Optional[str] = Header(default=None)) -> dict[str, Any]:
    claims = _decode_strict_jwt(authorization)
    order = DEMO_ORDERS.get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    if str(claims.get("sub")) != order["owner_id"]:
        raise HTTPException(status_code=403, detail="Forbidden")
    return order
