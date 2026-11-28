"""Intentionally flawed local practice API for safely demonstrating ClarityAPI."""

import base64
import json
from typing import Any, Optional
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import jwt

DEMO_SECRET = "secret"

app = FastAPI(
    title="DemoShop Practice API",
    version="1.0.0",
    description="Safe, intentionally flawed local API for testing ClarityAPI.",
)

# Intentional permissive CORS for hygiene check demonstration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

MOCK_USERS = {
    "1": {"id": "1", "username": "alice", "email": "alice@example.local", "role": "user"},
    "2": {"id": "2", "username": "bob", "email": "bob@example.local", "role": "user"},
}

MOCK_ORDERS = {
    "1": {"order_id": "1", "owner_id": "1", "item": "Mechanical Keyboard", "total": 120},
    "2": {"order_id": "2", "owner_id": "2", "item": "USB-C Dock", "total": 85},
}


def _decode_flawed_jwt(authorization: Optional[str]) -> dict[str, Any]:
    """Deliberately flawed decoder that accepts 'alg: none' and skips signature check."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization[7:].strip()
    parts = token.split(".")
    if len(parts) < 2:
        raise HTTPException(status_code=401, detail="Invalid token structure")
    padded = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid token payload") from exc


def _decode_strict_jwt(authorization: Optional[str]) -> dict[str, Any]:
    """Properly verifies HS256 signature."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization[7:].strip()
    try:
        return jwt.decode(token, DEMO_SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired token") from exc


@app.exception_handler(404)
async def verbose_404_handler(request: Request, exc: Exception) -> JSONResponse:
    """Deliberately verbose 404 response for error-leak detection demo."""
    return JSONResponse(
        status_code=404,
        content={
            "error": "Not Found",
            "debug_trace": f'Traceback (most recent call last): File "demo_target/app.py", route {request.url.path}',
        },
    )


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "target": "DemoShop Practice API"}


@app.get("/demo-tokens")
async def get_demo_tokens() -> dict[str, str]:
    """Issue sample User A and User B tokens (signed with weak secret for demo)."""
    token_a = jwt.encode({"sub": "1", "username": "alice", "role": "user"}, DEMO_SECRET, algorithm="HS256")
    token_b = jwt.encode({"sub": "2", "username": "bob", "role": "user"}, DEMO_SECRET, algorithm="HS256")
    return {"user_a_token": token_a, "user_b_token": token_b}


@app.get("/users/{user_id}")
async def get_user_profile(user_id: str, authorization: Optional[str] = Header(default=None)) -> dict[str, Any]:
    """Vulnerable to BOLA/IDOR and accepts flawed JWTs."""
    _decode_flawed_jwt(authorization)
    user = MOCK_USERS.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@app.get("/orders/{order_id}")
async def get_order(order_id: str, authorization: Optional[str] = Header(default=None)) -> dict[str, Any]:
    """Properly enforces JWT signature and ownership check."""
    claims = _decode_strict_jwt(authorization)
    order = MOCK_ORDERS.get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    if str(claims.get("sub")) != order["owner_id"]:
        raise HTTPException(status_code=403, detail="Forbidden: you do not own this order")
    return order
