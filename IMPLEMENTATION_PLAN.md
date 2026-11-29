# ClarityAPI — Implementation Plan

> **Status:** Draft — Awaiting user approval before implementation  
> **Target Directory:** `r:\Cybersec projects\API-Security-Auditor`  
> **Stack:** Python 3.14 (FastAPI) + React + TypeScript + Vite + Tailwind CSS

---

## 1. Vision & Scope

**ClarityAPI** is an automated **API & JWT Security Auditor** designed for authorized AppSec testing, developer QA, and learning. It pairs a Python async scanning engine with a bright, calm, easy-to-read web interface and an interactive, bouncing helper mascot that guides users through every feature.

---

## 2. Project Structure

```text
API-Security-Auditor/
├── IMPLEMENTATION_PLAN.md      # This reference plan
├── vercel.json                 # Vercel routing & build configuration
├── api/                        # Vercel Python serverless entrypoint (wraps backend)
│   └── index.py
├── backend/                    # Python FastAPI scanning engine
│   ├── app/
│   │   ├── main.py             # FastAPI app, CORS, health & scan routes
│   │   ├── models.py           # Pydantic request/response & finding schemas
│   │   ├── scanner/
│   │   │   ├── openapi_parser.py   # OpenAPI 3.0 / Swagger JSON & YAML parser
│   │   │   ├── jwt_auditor.py      # JWT decoder, claim & secret checks, active probe
│   │   │   ├── bola_auditor.py     # User A vs User B vs Unauth access control checks
│   │   │   └── hygiene_checks.py   # Security headers, CORS, rate-limit, error leaks
│   │   └── reporters/
│   │       └── export.py       # Markdown & JSON report generator
│   ├── tests/                  # Pytest unit & integration tests
│   └── requirements.txt
├── frontend/                   # React + TypeScript + Vite + Tailwind CSS
│   ├── src/
│   │   ├── components/
│   │   │   ├── LoginScreen.tsx     # Forest-black & emerald green login/welcome gate
│   │   │   ├── Layout.tsx          # Clean bright topbar/sidebar navigation
│   │   │   ├── ScanSetup.tsx       # Target URL, OpenAPI upload, User A/B tokens
│   │   │   ├── JwtInspector.tsx    # Interactive JWT decoder & security analyzer
│   │   │   ├── ResultsView.tsx     # Findings table, severity filters, curl PoCs, export
│   │   │   └── HelperMascot.tsx    # Cute bouncing creature helper with speech bubble
│   │   ├── api/client.ts       # Typed API client (env-configured for local & Vercel)
│   │   └── App.tsx
│   ├── package.json
│   └── tailwind.config.js
└── demo_target/                # Safe, intentionally-flawed local practice API
    ├── app.py                  # Mock endpoints (IDOR, weak JWT, missing headers, verbose error)
    └── openapi.json            # Sample OpenAPI spec for one-click testing
```

---

## 3. UI / UX & Visual Design

Designed to be **soothing, bright, and effortless to read**—avoiding dark "cyber-world" neon aesthetics:

- **Login / Welcome Page:**
  - Deep forest-black (`#0B1410`) background/split-panel paired with vibrant yet calming emerald green (`#10B981` / `#34D399`) accents and crisp white text.
- **Main Application Workspace:**
  - **Canvas:** Soft warm-slate (`#F8FAFC`)
  - **Cards & Panels:** Crisp white (`#FFFFFF`) with subtle `#E2E8F0` borders and soft shadows
  - **Primary Accent:** Calm Emerald/Sage Green (`#059669` / `#10B981`) with soft mint highlights (`#ECFDF5`)
  - **Typography:** High-contrast charcoal (`#0F172A`) for headings/body and slate (`#475569`) for secondary labels; monospace (`JetBrains Mono` / system mono) for JWTs, JSON, and `curl` snippets
  - **Severity Pills:** Soft pastel badges (muted coral for High, warm amber for Medium, sky blue for Low, emerald for Passed)

---

## 4. Cute Bouncing Helper Creature ("Pip")

An interactive, cheerful SVG companion that helps users understand the site without feeling overwhelmed:

- **Appearance & Motion:**
  - A cute, friendly mint-emerald sprite/creature with expressive blinking eyes and a tiny shield badge.
  - Gently **bounces and glides smoothly** across the screen (using `requestAnimationFrame` / CSS transforms with soft edge-bouncing, respectful of `prefers-reduced-motion`).
- **Interactive Guidance:**
  - Displays a readable, high-contrast **speech bubble** that stays anchored near the creature.
  - **Context-aware tips:** Automatically adapts its explanation based on the current tab (Login, New Scan, JWT Inspector, Results).
  - **Interactive controls:** Users can click Pip to cycle tips, ask "What does this check do?", trigger a quick guided tour of the page, or click **"Rest in corner / Hide"** to dock or mute Pip anytime.

---

## 5. Core Python Security Modules

1. **OpenAPI / Swagger Parser (`openapi_parser.py`)**
   - Parses OpenAPI 3.0 / Swagger JSON or YAML specs to extract paths, HTTP methods, path/query parameters, and security schemes.
2. **JWT Security Analyzer (`jwt_auditor.py`)**
   - Decodes header and payload cleanly.
   - Checks for: `alg: none`, missing `exp` / `iat` / `aud` / `iss` claims, overly long expiration windows, sensitive keys in payload (e.g., `password`, `secret`, `ssn`), and common weak dev secrets (e.g., `secret`, `changeme`, `123456`).
   - Optional active probe: tests if a user-authorized endpoint improperly accepts `alg: none` or tampered-signature tokens.
3. **BOLA / IDOR & Access Control Auditor (`bola_auditor.py`)**
   - Tests parameterized endpoints using **User A token**, **User B token**, and **Unauthenticated** requests to detect broken object-level authorization.
4. **API Hygiene & Header Checks (`hygiene_checks.py`)**
   - Audits `Strict-Transport-Security`, `X-Content-Type-Options`, `Content-Security-Policy`, and `Cache-Control`.
   - Detects overly permissive CORS (`Access-Control-Allow-Origin: *` with `Allow-Credentials: true`).
   - Checks for rate-limiting headers (`X-RateLimit-*` / `429`) and verbose stack-trace leaks in error responses.
5. **Reporting & Export (`export.py`)**
   - Generates structured findings with severity, plain-English explanation, remediation steps, and reproducible `curl` commands.
   - Exports to **Markdown** and **JSON**.

---

## 6. Phased Execution Roadmap

We will build the project in **5 orderly phases**. Each phase will be completed and verified before moving to the next on your command.

### Phase 1 — Python Backend & Security Scanning Engine
- [x] Initialize `backend/` with `requirements.txt` (`fastapi`, `uvicorn`, `httpx`, `PyJWT`, `pyyaml`, `pydantic`, `pytest`)
- [x] Implement `models.py` (scan requests, JWT audit results, findings, severity levels)
- [x] Implement `openapi_parser.py` (OpenAPI 3.0 / Swagger JSON & YAML parsing)
- [x] Implement `jwt_auditor.py` (header/claim decoding, `alg: none`, missing `exp`/`aud`/`iss`, PII keys, weak dev secrets, optional active probe)
- [x] Implement `bola_auditor.py` (User A vs. User B vs. Unauthenticated comparison)
- [x] Implement `hygiene_checks.py` (security headers, CORS, rate-limit headers, stack-trace/error leaks)
- [x] Implement `export.py` (Markdown & JSON report generation) and `main.py` FastAPI routes
- [x] Write & run `pytest` unit tests in `backend/tests/`

### Phase 2 — Safe Practice Target (`demo_target/`)
- [x] Create `demo_target/app.py` (standalone local FastAPI app with intentional, safe-to-test flaws: weak JWT, IDOR endpoint, missing headers, verbose error)
- [x] Create `demo_target/openapi.json` for one-click import in the UI
- [x] Verify `demo_target` routes and responses

### Phase 3 — Frontend UI, Login & Bouncing Helper ("Pip")
- [x] Scaffold `frontend/` with React, TypeScript, Vite, and Tailwind CSS
- [x] Build `LoginScreen.tsx` (forest-black `#0B1410` + emerald `#10B981` theme)
- [x] Build `Layout.tsx` (bright `#F8FAFC` canvas, white cards, charcoal text, emerald accents)
- [x] Build `ScanSetup.tsx`, `JwtInspector.tsx`, and `ResultsView.tsx` (severity pills, `curl` snippets, Markdown/JSON export)
- [x] Build `HelperMascot.tsx` ("Pip" — cute SVG sprite that smoothly bounces across the screen, talks via a readable speech bubble, adapts tips per page, and can rest/hide in the corner)
- [x] Connect frontend to backend via `api/client.ts` and run `npm run build`

### Phase 4 — Vercel Readiness & Local Verification
- [x] Add `api/index.py` (Vercel Python serverless wrapper for FastAPI)
- [x] Add `vercel.json` (build & `/api/*` routing configuration)
- [x] Verify `VITE_API_URL` environment handling for both local dev and Vercel production
- [x] Provide startup commands so you can test the full app and Pip helper in your browser

### Phase 5 — GitHub Readiness *(After You Check & Approve the App)*
- [x] Create `.gitignore` (Python `venv`/`__pycache__`, `node_modules`, `dist`, `.env`)
- [x] Create `.env.example` and `LICENSE` (MIT)
- [x] Write a polished `README.md` (features, architecture, local setup, Vercel deployment guide)
- [x] Add optional GitHub Actions CI workflow (`pytest` + `npm run build`)

---

## 7. v2 Upgrade Roadmap (MITRE ATT&CK, Log Triage, IR, Auth, Profile, Admin & L.U.M.I.)

### Phase 6 — Backend Depth, MITRE ATT&CK, Log Triage & Vercel Demo Mode
- [x] **MITRE ATT&CK & OWASP API Top 10 Tagging:** Add `owasp_category`, `mitre_id`, `mitre_name`, and structured `ir_playbook` (`containment`, `eradication`, `verification`) to `Finding` in `backend/app/models.py` and populate across `jwt_auditor.py`, `bola_auditor.py`, and `hygiene_checks.py`.
- [x] **Scanner Depth:** Add HTTP Method Tampering checks (`POST`/`PUT`/`DELETE` on auth routes) and Sensitive Data Exposure checks (`password_hash`, `api_key`, `ssn`, etc. in JSON responses).
- [x] **API Log Triage & IR Engine (`backend/app/scanner/log_triage.py`):** Parse Nginx/FastAPI/API access logs to detect BOLA/IDOR enumeration, auth brute-force spikes, and path traversal/injection probes, returning IR incident cards + MITRE tags. Add `POST /api/logs/triage` and `GET /api/logs/sample`.
- [x] **Built-in Live Demo Mode on Vercel:** Mount safe `demo_target` routes directly under `/api/demo/*` in `backend/app/main.py` so **Load Demo Target** works out-of-the-box on both Vercel and localhost.
- [x] **Update `export.py` & `pytest`:** Include MITRE ATT&CK tags and IR playbooks in Markdown exports and add unit tests for log triage, method tampering, and `/api/demo/*`.

### Phase 7 — Proper Login, User Profile & Admin Dashboard
- [ ] **Proper Login & Registration (`LoginScreen.tsx`):** Remove pre-filled default credentials; provide clean Sign In / Create Account tabs with validation, plus clickable **Demo User** badges below (`alice_sec`, `bob_dev`, and `admin`) for quick testing.
- [ ] **User Profile (`ProfileView.tsx`):** Persist user session and per-user scan/log-triage history in `localStorage` so users can view past scores, inspect saved reports anytime, or delete old entries.
- [ ] **Admin Dashboard (`AdminView.tsx`):** Dedicated Admin-only tab showing all users who logged in, total sites/APIs checked per user, and a breakdown of finding severities & vulnerability categories discovered.

### Phase 8 — L.U.M.I. Companion Upgrade & Viewport Fix
- [ ] **Rename Pip → L.U.M.I.** (*Log, URL & Mitigation Inspector*) with a refreshed, super-cute animated SVG design (blinking eyes, ear/antenna wiggle, gentle float, and hover pop).
- [ ] **Page-Aware Guidance:** Context-specific notes and tips for every page (`login`, `scan`, `jwt`, `logs`, `results`, `profile`, `admin`).
- [ ] **Future-Ready AI Chat Drawer:** Add an interactive "Ask L.U.M.I." mini-chat input inside the speech bubble (currently answered by smart built-in AppSec/IR knowledge, structured cleanly for a future LLM API hookup).
- [ ] **Fix Paused Speech Bubble Clipping:** Ensure that when L.U.M.I. is paused/docked in the bottom-right corner (or roaming near screen edges), the speech bubble and Pause/Play/Close controls always clamp cleanly inside the viewport.

### Phase 9 — Frontend Integration (`Log Triage`, `Results`, `ScanSetup`) & Deploy
- [ ] **New `LogTriageView.tsx` Tab:** Paste or upload `.log`/`.txt` access logs, click **Load Sample Attack Log**, inspect detected incidents with MITRE tags and IR playbooks.
- [ ] **Upgrade `ScanSetup.tsx` & `ResultsView.tsx`:** Add drag-and-drop `.json`/`.yaml` OpenAPI file upload, custom auth headers, Vercel-compatible **Load Demo Target** (`/api/demo`), MITRE ATT&CK coverage strip, and expandable IR Playbook checklists.
- [ ] **Verify & Deploy:** Run `pytest`, `npm run build`, push to GitHub, and redeploy to Vercel.
