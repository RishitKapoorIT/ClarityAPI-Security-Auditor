# ClarityAPI — Automated API & JWT Security Auditor

ClarityAPI is a full-stack **AppSec & API Security Auditing** platform built with **Python (FastAPI)** and **React + TypeScript + Tailwind CSS**. It helps developers and security engineers inspect JWTs, detect BOLA/IDOR authorization gaps, audit API security hygiene, and export reproducible reports—paired with a calm, high-readability UI and **Pip**, a friendly bouncing helper guide.

> **Authorized Testing Only:** ClarityAPI is intended for auditing your own APIs, local practice targets, and authorized staging environments.

---

## Features

- **OpenAPI / Swagger Discovery:** Paste JSON or YAML specs to automatically extract routes, HTTP methods, parameters, and auth requirements.
- **JWT Security Inspector:**
  - Decodes headers and claims cleanly.
  - Checks for `alg: none`, missing `exp` / `iss` / `aud`, overly long lifetimes, sensitive payload keys, `kid` injection markers, and common default dev secrets.
  - Optional active probe verifies whether a target endpoint properly rejects unsigned (`alg: none`) or tampered-signature tokens.
- **BOLA / IDOR & Auth Bypass Auditor:** Compares Unauthenticated, User A, and User B responses on parameterized endpoints to surface broken object-level authorization.
- **API Hygiene & CORS Checks:** Audits security headers (`HSTS`, `X-Content-Type-Options`, `Cache-Control`), permissive CORS policies, rate-limit header presence, and verbose stack-trace leaks.
- **Actionable Reports:** Hygiene score (`0–100`), severity filters, copyable `curl` commands, and one-click **Markdown** and **JSON** export.
- **Safe Practice Target (`demo_target/`):** Included local FastAPI app with intentional misconfigurations for safe testing.
- **Interactive Helper ("Pip"):** A cute bouncing SVG mascot that explains each page and security check in plain English.

---

## Project Structure

```text
API-Security-Auditor/
├── api/index.py             # Vercel Python serverless entrypoint
├── backend/                 # FastAPI scanning engine & pytest suite
│   ├── app/
│   │   ├── main.py
│   │   ├── models.py
│   │   ├── reporters/export.py
│   │   └── scanner/
│   └── tests/
├── demo_target/             # Safe, intentionally flawed local practice API
├── frontend/                # React + TypeScript + Vite + Tailwind CSS
├── vercel.json              # Vercel build & /api/* rewrite config
└── requirements.txt         # Root Python dependencies for Vercel
```

---

## Local Quick Start

### 1. Backend (Port 8000)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 2. Safe Practice Target (Port 8001, Optional)
```powershell
# From the repository root, using the backend venv
.\backend\.venv\Scripts\uvicorn.exe demo_target.app:app --reload --port 8001
```

### 3. Frontend (Port 5173)
```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`, sign in, and click **Load Demo Target** to run your first audit.

---

## Running Tests & Build Checks

```powershell
# Backend unit & API tests
cd backend
.\.venv\Scripts\python.exe -m pytest -v

# Frontend TypeScript & production bundle
cd ..\frontend
npm run build
```

---

## Deploying to Vercel

1. Push this repository to GitHub.
2. Import the repository in **Vercel** (root directory: `.`).
3. Vercel automatically uses `vercel.json` to build `frontend/dist` and route `/api/*` requests to `api/index.py`.

---

## License

[MIT](LICENSE)
