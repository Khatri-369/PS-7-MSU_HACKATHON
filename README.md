# MailSentinel – AI Email Threat Forensics

**Hackathon:** MSU Hack-A-Throne | **Problem Statement:** PS-7 (AI-Powered Email Threat Detection, GeoLocation & Forensic Intelligence Platform) | **Team:** TEC TITANS

MailSentinel is an evidence-driven email threat detection and digital forensics platform combining deterministic header analysis, URLhaus threat intelligence, live DNS/MX/SPF/DMARC lookup, approximate IP/ASN geolocation, Google Gemini AI analysis, campaign correlation, offline detection evaluation, and backend-enforced privacy/retention controls.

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

---

## Implemented Phases (1–4)

- **Phase 1 — Chain of Custody, Header Trust & Security Hardening**
  - SHA-256 hash computed on raw original `.eml` bytes **before** parsing (`chainOfCustodyService.js`).
  - Integrity verification endpoints with strict `user_id` ownership isolation.
  - Missing SPF/DKIM/DMARC headers marked `UNKNOWN`/`NONE` (never falsely `FAIL`).
  - Strict Supabase JWT verification, `service_role` backend-only, SSRF guards, upload rate limits, temp file cleanup.
  - 3-Panel RBAC Workflow: **User/Reporter** (`/scanner`, simple `/threat-analysis`) → **Cyber Officer** (`/officer`) → **Authority Department** (`/authority`) with immutable audit trail.
  - Multi-mode Scanner: `.eml` upload, Paste Text/Headers, and Screenshot (AI Vision).
- **Phase 2 — IP/ASN Intelligence, Live DNS, Evidence Timeline & PDF Upgrade**
  - `ipIntelService.js`: blocks private/loopback/reserved/invalid IPs from external APIs, caches lookups, approximate-location disclaimer.
  - `domainIntelService.js`: live read-only MX, A, TXT SPF, and TXT DMARC lookup.
  - `timelineService.js`: chronological timeline distinguishing `email-reported`, `platform-processing`, and `workflow-audit` timestamps.
  - Upgraded 12-section forensic PDF report (`forensicPdfExport.js`) with 4-tier evidence labels.
- **Phase 3 — Campaign Correlation & Detection Evaluation**
  - `campaignCorrelationService.js`: explainable correlation engine (exact malicious IOCs weighted far above subject similarity; excludes non-public IPs and free webmail domains; explicit non-attribution disclaimer) + SVG relationship graph (`/campaigns`).
  - `evaluationService.js`: offline deterministic evaluation on zero-PII `SYNTHETIC_INTERNAL_CORPUS_V1` (10 labelled samples, 0 external calls) with Confusion Matrix, Precision, Recall, F1, FPR, and latency (`/evaluation`).
- **Phase 4 — Backend-Enforced Privacy & Retention Controls**
  - `privacyRetentionService.js`: per-user configurable retention (`30`/`90`/`180`/`365` days), PII masking preferences, expired-record preview, and safe cascade deletion strictly scoped to `req.user.id`.
  - Raw `.eml` files and uploaded screenshots are deleted immediately after processing; attachments are stored as metadata filenames only.

---

## Database Migrations Order (Supabase SQL Editor)

Apply in order on your Supabase PostgreSQL project (additive & non-destructive):
1. `supabase/migrations/000_full_initial_schema.sql` — 7 core tables + Phase 1 custody columns + RLS + grants.
2. `supabase/migrations/002_atomic_save_scan_rpc.sql` — optional atomic `persist_email_scan` RPC.
3. `supabase/migrations/003_roles_escalations_audit.sql` — RBAC roles, workflow columns, immutable `investigation_audit_logs`.
4. `supabase/migrations/004_privacy_retention_policies.sql` — `user_privacy_settings` table + RLS + triggers.

---

## Environment Variables (`backend/.env`)

Copy `backend/.env.example` to `backend/.env` (never commit `.env`):

```env
PORT=5000
NODE_ENV=development
CORS_ORIGIN=http://localhost:5173
SUPABASE_URL=your_supabase_project_url
SUPABASE_SERVICE_ROLE_KEY=your_supabase_service_role_key
AI_API_KEY=your_gemini_api_key
AI_MODEL=gemini-3.5-flash-lite
URLHAUS_AUTH_KEY=your_urlhaus_auth_key
URL_INTEL_ENABLED=true
IP_INTEL_ENABLED=true
DOMAIN_INTEL_ENABLED=true
AUTO_CONFIRM_SIGNUP=false
```

---

## Key API Endpoints

| Method | Endpoint | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | Backend health & config status |
| `POST` | `/api/auth/register`, `/api/auth/login`, `GET /api/auth/me` | Public / JWT | Supabase Auth session |
| `POST` | `/api/emails/scan` | Optional JWT | Scan `.eml` (saves to Supabase when authenticated) |
| `POST` | `/api/emails/scan-text` | Optional JWT | Scan pasted email text/headers |
| `POST` | `/api/emails/scan-screenshot` | Optional JWT | Scan email screenshot via Gemini Vision |
| `POST` | `/api/emails/verify-integrity` | JWT | Verify SHA-256 hash against original file |
| `GET` | `/api/emails`, `GET /api/emails/:id` | JWT | User-scoped investigation history & detail |
| `PUT` | `/api/emails/:id/notes` | Officer/Authority | Update status & analyst notes |
| `POST` | `/api/emails/:id/report-to-officer` | JWT | Submit case to Cyber Officer Queue |
| `GET` | `/api/officer/cases`, `POST .../escalate` | Officer/Authority | Officer Queue & escalation |
| `GET` | `/api/authority/escalations`, `POST .../decision` | Authority | Authority Panel & final decision |
| `GET` | `/api/campaigns` | JWT | User-scoped (or Officer queue) correlation clusters |
| `GET` | `/api/evaluation/summary`, `POST /api/evaluation/run` | Opt / JWT | Offline deterministic evaluation metrics |
| `GET` | `/api/privacy/policy`, `GET/PUT /api/privacy/settings` | Opt / JWT | Retention schedule & preferences |
| `GET` | `/api/privacy/retention/preview`, `POST .../purge` | JWT | Preview & safely purge own expired scans |

---

## Data Retention Policy

| Data Type | Retention |
| :--- | :--- |
| Raw `.eml` files & screenshots | **Never** (deleted immediately after parsing) |
| Email attachments | Metadata filenames only (never executed or stored) |
| Scan records, headers, URL intel, custody hash | Per user window (`30`, `90`, `180`, or `365` days) |
| Sensitive email previews / Reporter PII | Masked in shared Officer Queue views |

---

## Local Development & Testing

```bash
# Backend
cd backend
npm install
npm test
npm run dev

# Frontend
cd frontend
npm install
npm run build
npm run dev
```

Frontend runs at `http://localhost:5173` and backend API at `http://localhost:5000`.
