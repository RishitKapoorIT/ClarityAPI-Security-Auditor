# ClarityAPI — API Security Auditor, MITRE ATT&CK & IR Workbench

**Live App:** [clarity-api-auditor-a7ny24plt-rishitkapoorits-projects.vercel.app](https://clarity-api-auditor-a7ny24plt-rishitkapoorits-projects.vercel.app)

ClarityAPI is a full-stack **AppSec, Incident Response & API Security Auditing** platform built with **Python (FastAPI)** and **React + TypeScript + Tailwind CSS**. It helps developers and security analysts audit REST APIs, inspect JWTs, triage API access logs against **MITRE ATT&CK**, follow structured **IR Playbooks**, and track audit history—paired with a calm, high-readability UI and **L.U.M.I.** (*Log, URL & Mitigation Inspector*), an interactive animated guide.

> **Authorized Testing Only:** ClarityAPI is intended for auditing your own APIs, built-in demo targets, and authorized staging environments.

---

## Key Features

- **API Security Scanner (`New Scan`):**
  - **OpenAPI / Swagger Discovery:** Upload `.json`/`.yaml` files or paste specs to auto-discover routes, methods, parameters, and auth requirements.
  - **BOLA / IDOR, Method Tampering & Data Exposure:** Compares Unauthenticated, User A, and User B responses; tests HTTP verb tampering (`POST`/`PUT`/`DELETE`); and flags leaked sensitive fields (`api_key`, `password_hash`, `ssn`).
  - **API Hygiene & CORS:** Audits security headers (`HSTS`, `X-Content-Type-Options`, `Cache-Control`), permissive CORS policies, rate-limit headers, and verbose stack-trace leaks.
  - **Built-in Live Demo Mode (`/api/demo`):** Click **Load Demo Target** to run a full end-to-end audit directly on Vercel or locally—no second server required.
- **JWT Security Inspector:**
  - Decodes headers and claims cleanly.
  - Flags `alg: none`, missing `exp`/`iss`/`aud`, excessive lifetimes, sensitive payload keys, `kid` injection markers, and weak default dev secrets.
  - Optional active probe verifies whether a live endpoint rejects unsigned or tampered-signature tokens.
- **API Log Triage & Incident Response (`Log Triage`):**
  - Upload `.log`/`.txt` or paste Nginx/Apache/API Gateway access logs (or click **Load Sample Attack Log**).
  - Detects sequential **BOLA/IDOR enumeration** (`T1087`), **auth brute-force spikes** (`T1110`), **path traversal & injection probes** (`T1190`), and **sensitive file recon** (`T1595`).
- **MITRE ATT&CK, OWASP & IR Playbooks (`Results`):**
  - Every finding is tagged with **OWASP API Security Top 10** and **MITRE ATT&CK** technique IDs plus an expandable **IR Playbook** (*Containment → Eradication → Verification*), copyable `curl` PoCs, and **Markdown / JSON** export.
- **Authentication, User Profile & Admin Telemetry:**
  - Sign In / Create Account flow with clickable **Quick Demo Accounts** (`alice_sec`, `bob_dev`, `admin`).
  - **User Profile:** Saves scan history and scores per user so reports can be reopened anytime.
  - **Admin Dashboard:** Tracks registered users, total sites/APIs audited per user, and discovered vulnerability breakdowns.
- **L.U.M.I. (*Log, URL & Mitigation Inspector*):**
  - Cute animated helper companion with page-aware guidance, pause/dock mode, and a future-ready **"Ask L.U.M.I."** mini-chat box.

---

## Project Structure

```text
API-Security-Auditor/
├── api/index.py                  # Vercel Python serverless entrypoint
├── backend/                      # FastAPI scanning engine & pytest suite
│   ├── app/
│   │   ├── demo_routes.py        # Built-in /api/demo/* safe practice endpoints
│   │   ├── main.py               # FastAPI routes & ASGI internal demo transport
│   │   ├── models.py             # Pydantic schemas (MITRE, IR Playbooks, Log Triage)
│   │   ├── reporters/export.py   # Markdown & JSON report exporter
│   │   └── scanner/              # OpenAPI, JWT, BOLA, Hygiene & Log Triage modules
│   └── tests/test_scanner.py     # Pytest unit & integration suite
├── demo_target/                  # Standalone local practice API (optional port 8001)
├── frontend/                     # React + TypeScript + Vite + Tailwind CSS
├── vercel.json                   # Vercel build & /api/* rewrite configuration
└── requirements.txt              # Root Python dependencies for Vercel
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

### 2. Frontend (Port 5173)
```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`, sign in (or click a Demo Account), and click **Load Demo Target** or **Load Sample Attack Log**.

---

## Running Tests & Build Checks

```powershell
# Backend tests (7 tests)
cd backend
.\.venv\Scripts\python.exe -m pytest -v

# Frontend TypeScript & Vite production build
cd ..\frontend
npm run build
```

---

## License

[MIT](LICENSE)
