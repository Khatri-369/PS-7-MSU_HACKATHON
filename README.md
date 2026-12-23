# MailSentinel – AI Email Threat Forensics
MSU
**Hackathon:** MSU Hack-A-Throne | **Problem Statement:** PS-7 (AI-Powered Email Threat Detection, GeoLocation & Forensic Intelligence Platform) | **Team:** TEC TITANS

MailSentinel is an evidence-driven email threat detection and digital forensics platform designed for end-users, cyber analysts, and investigation authorities. It combines deterministic RFC 5322 header forensics, cryptographic chain of custody, URLhaus threat intelligence, live DNS/MX/SPF/DMARC resolution, approximate IP/ASN geolocation, Google Gemini AI analysis, campaign correlation, offline detection evaluation, and backend-enforced privacy and retention controls in one full-stack workspace.

---

## Key Features

### Multi-Mode Email Scanning
- **`.eml` File Upload** — Parses raw RFC 5322 emails (up to 5 MB) with immediate temporary file cleanup after analysis.
- **Paste Text & Headers** — Inspect raw headers or copied email content without needing a file export.
- **Screenshot Analysis (AI Vision)** — Extract indicators and phishing signals from uploaded email screenshots via Google Gemini.

### Deterministic Forensics & Threat Intelligence
- **Header Trust Analysis** — Evaluates SPF, DKIM, DMARC, `From`/`Reply-To`/`Return-Path` mismatches, and `Received` hops. Missing headers are explicitly marked `UNKNOWN`/`NONE` (never falsely flagged as `FAIL`). Supports optional `TRUSTED_MTA_DOMAINS` boundaries.
- **URL Threat Intelligence** — Checks extracted URLs against the abuse.ch URLhaus API with configurable timeouts and SSRF protections.
- **IP/ASN Geolocation** — Enriches **public** sender IPs only; private, loopback, reserved, and invalid IPs are blocked from external lookups. Results are cached and labeled as approximate.
- **Live Domain DNS Intelligence** — Read-only `MX`, `A`, `TXT` SPF, and `TXT` DMARC lookups using Node.js `dns/promises` (no API key required).
- **AI Threat Analysis** — Contextual phishing, BEC, and social-engineering analysis powered by Google Gemini.

### Digital Chain of Custody & Cross-Portal Verification
- **Pre-Parse SHA-256 Hashing** — Computes the SHA-256 digest on the original raw `.eml` bytes **before** parsing (`chainOfCustodyService.js`).
- **Integrity Verification** — Users can re-upload an `.eml` file to verify it matches the stored forensic hash, strictly isolated by ownership.
- **Cross-Portal Hash Verification** — Cyber Officers and Authority reviewers can independently verify case SHA-256 hashes directly from the Officer Queue and Authority Panel (`/api/officer/cases/:investigationId/verify-hash` and `/api/authority/escalations/:investigationId/verify-hash`).

### Role-Based 3-Panel Investigation Workflow
- **Reporter / User** (`/scanner`, `/threat-analysis`, `/history`) — Scans emails, reviews simplified findings, exports reports, and reports suspicious cases to the Officer Queue.
- **Cyber Officer (`analyst`)** (`/officer`) — Reviews reported cases with masked reporter PII/sensitive previews, adds investigation notes, verifies hashes, and escalates cases.
- **Authority Department (`authority`)** (`/authority`) — Reviews escalated cases, verifies chain-of-custody hashes, and records final department decisions.
- **Immutable Audit Trail** — Every workflow action is recorded in `investigation_audit_logs` and retrievable via `/api/emails/:investigationId/audit-log`.

### Campaign Correlation, Evaluation & Reporting
- **Campaign Intelligence** (`/campaigns`) — Explainable correlation engine that weights exact malicious IOCs far above subject similarity, excludes non-public IPs and free webmail domains, displays an SVG relationship graph, and includes an explicit non-attribution disclaimer.
- **Offline Detection Evaluation** (`/evaluation`) — Deterministic benchmarking on the zero-PII `SYNTHETIC_INTERNAL_CORPUS_V1` corpus (no external API calls) reporting Confusion Matrix, Precision, Recall, F1, FPR, and latency.
- **Evidence Timeline & PDF Reports** (`/reports`) — Chronological timeline distinguishing `email-reported`, `platform-processing`, and `workflow-audit` timestamps, plus a 12-section forensic PDF export (`forensicPdfExport.js`) with 4-tier evidence labels.

### Security & Privacy Controls
- **Hardened API** — Strict Supabase JWT authentication, backend-only `service_role` key, custom security headers, CORS restrictions, `x-powered-by` disabled, per-endpoint rate limiting, and upload validation.
- **Configurable Retention & Masking** (`/settings`) — Per-user retention windows (`30`, `90`, `180`, or `365` days), email preview masking preferences, body preview storage toggle, expired-record preview, and safe cascade deletion strictly scoped to the authenticated user.

---

## Architecture

```text
React 19 + Vite + Tailwind CSS  ──►  Node.js + Express (ESM)  ──►  Supabase PostgreSQL (Auth + RLS)
                                              │
                                              ├── Google Gemini API (AI analysis & screenshot vision)
                                              ├── abuse.ch URLhaus API (URL threat intelligence)
                                              ├── Optional IP Geolocation API (public IPs only)
                                              └── Node dns/promises (live MX/A/SPF/DMARC)
```

### Tech Stack
- **Frontend:** React 19, Vite, React Router 7, Tailwind CSS 3, Lucide Icons, jsPDF
- **Backend:** Node.js (ESM), Express 4, Multer 2, Mailparser 3, Supabase JS 2
- **Database & Auth:** Supabase PostgreSQL with Row-Level Security (RLS) and atomic RPC persistence
- **Testing:** Built-in Node.js test runner (`node --test`)

---

## Project Structure

```text
PS-7-MSU_HACKATHON/
├── backend/
│   ├── src/
│   │   ├── config/          # Environment loader & Supabase client
│   │   ├── controllers/     # Auth, email, workflow, phase 3/4, health controllers
│   │   ├── data/            # Zero-PII synthetic evaluation corpus
│   │   ├── middleware/      # Auth/RBAC, rate limiter, uploads, validation, security headers
│   │   ├── routes/          # Express route definitions
│   │   └── services/        # Forensics, custody, intel, AI, correlation, retention, workflow
│   ├── supabase/
│   │   └── migrations/      # Migrations 000–003 (schema, custody, RPC, RBAC/audit)
│   ├── tests/               # Unit & integration test suites
│   └── .env.example
├── supabase/
│   └── migrations/          # Migration 004 (privacy & retention settings)
├── frontend/
│   ├── src/
│   │   ├── components/      # Layout, dashboard, forensics, and shared UI components
│   │   ├── data/            # Client-side demo email fixtures
│   │   ├── pages/           # Login, Scanner, Officer Queue, Authority, Campaigns, etc.
│   │   ├── services/        # API client & typed endpoint wrappers
│   │   └── utils/           # PDF export, session helpers, status formatting
│   └── .env.example
└── demo-emails/             # Sample .eml files for testing and portal handoff demos
```

---

## Prerequisites

- **Node.js** `>= 20` (tested on Node `v24.20.0`) and **npm**
- A **Supabase** project (PostgreSQL + Auth) for authentication, persistence, RBAC workflows, and retention settings
- Optional API keys for external intelligence:
  - **Google Gemini API key** (`AI_API_KEY`) for AI analysis and screenshot vision
  - **abuse.ch URLhaus Auth Key** (`URLHAUS_AUTH_KEY`) for live URL reputation lookups

> **Tip:** You can also run quick unauthenticated scans on `.eml` files, pasted text, and screenshots, or view the offline evaluation summary without configuring every external integration.

---

## Setup Instructions

### 1. Clone the Repository

```bash
git clone https://github.com/Khatri-369/PS-7-MSU_HACKATHON.git
cd PS-7-MSU_HACKATHON
```

### 2. Apply Supabase Database Migrations

Open the **Supabase SQL Editor** for your project and run the following additive, non-destructive migrations **in order**:

1. `backend/supabase/migrations/000_full_initial_schema.sql` — 7 core tables, chain-of-custody columns, indexes, triggers, and RLS.
2. `backend/supabase/migrations/002_atomic_save_scan_rpc.sql` — Atomic `persist_email_scan` PostgreSQL RPC (executed only by `service_role`).
3. `backend/supabase/migrations/003_roles_escalations_audit.sql` — RBAC role constraint (`user`, `analyst`, `authority`), workflow columns, and immutable `investigation_audit_logs`.
4. `supabase/migrations/004_privacy_retention_policies.sql` — `user_privacy_settings` table, RLS, and update triggers.

*(Note: `backend/supabase/migrations/001_chain_of_custody.sql` is an incremental upgrade already included inside `000_full_initial_schema.sql`.)*

New public signups default to the least-privileged `user` role. To test the **Cyber Officer** (`analyst`) or **Authority Department** (`authority`) panels, promote an account in `public.users`:

```sql
UPDATE public.users SET role = 'analyst' WHERE email = 'officer@example.com';
UPDATE public.users SET role = 'authority' WHERE email = 'authority@example.com';
```

### 3. Configure Environment Variables

#### Backend (`backend/.env`)

Copy `backend/.env.example` to `backend/.env` (never commit `.env`):

```bash
cp backend/.env.example backend/.env
```

```powershell
# Windows PowerShell
Copy-Item backend\.env.example backend\.env
```

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `5000` | Backend server port |
| `NODE_ENV` | `development` | Environment (`development` or `production`) |
| `CORS_ORIGIN` | `http://localhost:5173` | Allowed frontend origin |
| `SUPABASE_URL` | *(empty)* | Your Supabase project URL |
| `SUPABASE_SERVICE_ROLE_KEY` | *(empty)* | Supabase `service_role` key (backend only, never expose to frontend) |
| `AUTO_CONFIRM_SIGNUP` | `false` | Local dev convenience only (ignored automatically when `NODE_ENV=production`) |
| `AI_API_KEY` | *(empty)* | Google Gemini API key |
| `AI_MODEL` | `gemini-3.5-flash-lite` | AI model identifier |
| `AI_API_URL` | *(empty)* | Optional custom AI endpoint URL |
| `URLHAUS_AUTH_KEY` | *(empty)* | abuse.ch URLhaus API auth key |
| `URL_INTEL_ENABLED` | `true` | Toggle URL threat intelligence lookups |
| `URL_INTEL_TIMEOUT_MS` | `4000` | URLhaus request timeout (ms) |
| `IP_INTEL_ENABLED` | `true` | Toggle IP/ASN geolocation (public IPs only) |
| `IP_INTEL_PROVIDER_URL` | *(empty)* | Optional custom IP intel provider URL |
| `IP_INTEL_TIMEOUT_MS` | `4000` | IP intel request timeout (ms) |
| `DOMAIN_INTEL_ENABLED` | `true` | Toggle live DNS `MX`/`A`/`SPF`/`DMARC` lookups |
| `DOMAIN_INTEL_TIMEOUT_MS` | `3500` | DNS lookup timeout (ms) |
| `TRUSTED_MTA_DOMAINS` | *(empty)* | Optional comma-separated trusted receiving MTA domains |
| `SCAN_TIMEOUT_MS` | `25000` | Overall scan processing timeout (ms) |
| `RATE_LIMIT_WINDOW_MS` | `60000` | Rate limiter sliding window (ms) |
| `RATE_LIMIT_SCAN_MAX` | `20` | Max scan requests per window |
| `RATE_LIMIT_AI_MAX` | `10` | Max AI analysis requests per window |
| `RATE_LIMIT_PREVIEW_MAX` | `30` | Max parse-preview requests per window |
| `RATE_LIMIT_VERIFY_MAX` | `20` | Max hash verification requests per window |

#### Frontend (`frontend/.env`)

Copy `frontend/.env.example` to `frontend/.env`:

```bash
cp frontend/.env.example frontend/.env
```

```powershell
# Windows PowerShell
Copy-Item frontend\.env.example frontend\.env
```

```env
VITE_API_BASE_URL=http://localhost:5000/api
```

### 4. Install Dependencies & Run

Open two terminals:

**Terminal 1 — Backend API (`http://localhost:5000`)**

```bash
cd backend
npm install
npm run dev
```

**Terminal 2 — Frontend App (`http://localhost:5173`)**

```bash
cd frontend
npm install
npm run dev
```

Verify the backend is healthy by opening `http://localhost:5000/api/health`.

> **Note:** To run without hot-reloading, use `npm start` in `backend/`. After running `npm run build` in `frontend/`, you can preview the production bundle with `npm run preview`.

### 5. Run Tests & Production Build

```bash
# Run backend unit & integration tests
cd backend
npm test

# Build frontend for production
cd frontend
npm run build
```

---

## Demo Emails

Ready-to-use RFC 5322 sample files are available in `demo-emails/` for trying out scanning, risk scoring, and cross-portal SHA-256 verification:

- `demo-emails/1-phishing-microsoft.eml` — Credential phishing example
- `demo-emails/2-bec-wire-fraud.eml` — Business Email Compromise (BEC) wire fraud sample
- `demo-emails/3-legitimate-update.eml` — Benign legitimate email baseline
- `demo-emails/4-demo-portal-handoff-phishing.eml` — Sample for testing end-to-end User → Officer → Authority handoff and SHA-256 hash verification

---

## Frontend Routes

| Route | Page | Description |
| :--- | :--- | :--- |
| `/login` | Login | Sign-in / registration page (redirected here on sign-out) |
| `/` | Dashboard | Threat metrics and distribution overview |
| `/scanner` | Email Scanner | Multi-mode scanner (`.eml`, text/headers, screenshot) |
| `/threat-analysis` | Threat Analysis | Forensic findings, headers, DNS/IP intel, timeline, custody |
| `/history` | Investigation History | User-scoped scan archive |
| `/officer` | Officer Queue | Cyber Officer review, notes, SHA-256 check, escalation |
| `/authority` | Authority Panel | Final review, SHA-256 verification, department decision |
| `/intelligence` | Threat Intelligence | Extracted IOC overview |
| `/campaigns` | Campaign Intelligence | Explainable correlation clusters & SVG graph |
| `/evaluation` | Evaluation Dashboard | Offline synthetic corpus metrics & confusion matrix |
| `/reports` | Reports | Forensic PDF report export & verification |
| `/settings` | Settings | Privacy preferences, retention window, and expired scan purge |

---

## Key API Endpoints

| Method | Endpoint | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | Backend health & configuration status |
| `POST` | `/api/auth/register` | Public | Register a new account |
| `POST` | `/api/auth/login` | Public | Authenticate and obtain session token |
| `GET` | `/api/auth/me` | JWT | Fetch current authenticated user profile & role |
| `POST` | `/api/emails/scan` | Optional JWT | Scan `.eml` file (persists to Supabase when authenticated) |
| `POST` | `/api/emails/scan-text` | Optional JWT | Scan pasted email text/headers |
| `POST` | `/api/emails/scan-screenshot` | Optional JWT | Scan email screenshot via Gemini Vision |
| `POST` | `/api/emails/parse-preview` | Public | Preview parsed RFC 5322 structure |
| `POST` | `/api/emails/analyze-ai` | JWT | Run AI threat analysis on email metadata/content |
| `POST` | `/api/emails/verify-integrity` | Optional JWT | Verify SHA-256 hash against uploaded `.eml` |
| `POST` | `/api/emails/:investigationId/verify-integrity` | JWT | Verify hash against a specific stored investigation |
| `GET` | `/api/emails` | JWT | User-scoped investigation history |
| `GET` | `/api/emails/dashboard/stats` | JWT | Dashboard summary statistics |
| `GET` | `/api/emails/intelligence/iocs` | JWT | Extracted threat intelligence IOCs |
| `GET` | `/api/emails/:investigationId` | JWT | Full investigation detail |
| `PUT` | `/api/emails/:investigationId/notes` | Officer / Authority | Update status & analyst notes |
| `POST` | `/api/emails/:investigationId/report-to-officer` | JWT | Submit case to Cyber Officer Queue |
| `GET` | `/api/emails/:investigationId/audit-log` | JWT | Retrieve immutable audit trail |
| `GET` | `/api/officer/cases` | Officer / Authority | List Cyber Officer queue cases |
| `GET` | `/api/officer/cases/:investigationId` | Officer / Authority | Inspect Officer queue case detail |
| `POST` | `/api/officer/cases/:investigationId/escalate` | Officer / Authority | Escalate case to Authority Department |
| `POST` | `/api/officer/cases/:investigationId/verify-hash` | Officer / Authority | Cross-portal SHA-256 verification (Officer) |
| `GET` | `/api/authority/escalations` | Authority | List escalated cases |
| `GET` | `/api/authority/escalations/:investigationId` | Authority | Inspect Authority escalation detail |
| `POST` | `/api/authority/escalations/:investigationId/decision` | Authority | Record final department decision |
| `POST` | `/api/authority/escalations/:investigationId/verify-hash` | Authority | Cross-portal SHA-256 verification (Authority) |
| `GET` | `/api/campaigns` | JWT | User-scoped (or Officer queue) correlation clusters |
| `GET` | `/api/evaluation/summary` | Optional JWT | Offline deterministic evaluation summary |
| `POST` | `/api/evaluation/run` | JWT | Re-run offline synthetic corpus evaluation |
| `GET` | `/api/privacy/policy` | Optional JWT | Data retention policy overview |
| `GET` / `PUT` | `/api/privacy/settings` | JWT | Read or update retention & masking preferences |
| `GET` | `/api/privacy/retention/preview` | JWT | Preview own expired scans eligible for deletion |
| `POST` | `/api/privacy/retention/purge` | JWT | Safely purge own expired scans |

---

## Data Retention Policy

| Data Type | Retention |
| :--- | :--- |
| Raw `.eml` files & screenshots | **Never** (deleted immediately after parsing) |
| Email attachments | Metadata filenames only (never stored or executed) |
| Scan records, headers, URL intel & custody hash | Per user window (`30`, `90`, `180`, or `365` days) |
| Sensitive email previews & reporter PII | Masked in shared Officer Queue views |
| Offline evaluation corpus | Zero-PII synthetic fixtures kept strictly separate from user investigations |
