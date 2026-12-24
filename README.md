<div align="center">

# MailSentinel

### 🛡️ AI-Powered Email Threat Detection, GeoLocation & Digital Forensics Platform

`🏆 Built for MSU Hack-A-Throne · Problem Statement PS-7 · Team TEC TITANS`

**An evidence-driven email security & forensic intelligence workspace combining deterministic RFC 5322 header analysis, SHA-256 Chain of Custody, URLhaus threat intel, live DNS/MX/SPF/DMARC lookup, approximate IP/ASN geolocation, Google Gemini AI analysis, campaign correlation, and role-based incident escalation.**

<br/>

[![Live Demo](https://img.shields.io/badge/Live_Demo-mailsentinel--five.vercel.app-2563EB?style=for-the-badge&logo=vercel&logoColor=white)](https://mailsentinel-five.vercel.app)
[![Backend API](https://img.shields.io/badge/API-Render_Live-46E3B7?style=for-the-badge&logo=render&logoColor=black)](https://ps-7-msu-hackathon.onrender.com/api/health)
[![React 19](https://img.shields.io/badge/React_19-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white)](https://vitejs.dev/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind_v3.4-06B6D4?style=for-the-badge&logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![Node.js](https://img.shields.io/badge/Node.js-ESM-339933?style=for-the-badge&logo=node.js&logoColor=white)](https://nodejs.org/)
[![Express.js](https://img.shields.io/badge/Express.js_4.21-000000?style=for-the-badge&logo=express&logoColor=white)](https://expressjs.com/)
[![Supabase](https://img.shields.io/badge/Supabase-PostgreSQL_+_RLS-3FCF8E?style=for-the-badge&logo=supabase&logoColor=white)](https://supabase.com/)
[![Google Gemini](https://img.shields.io/badge/Gemini_AI-Vision_+_Analysis-8E75B2?style=for-the-badge&logo=googlegemini&logoColor=white)](https://ai.google.dev/)
[![URLhaus](https://img.shields.io/badge/URLhaus-Threat_Intel-EF4444?style=for-the-badge)](https://urlhaus.abuse.ch/)
[![jsPDF](https://img.shields.io/badge/jsPDF_4.2-Forensic_Export-F59E0B?style=for-the-badge)](https://github.com/parallax/jsPDF)

<br/>

[🌐 Live App](https://mailsentinel-five.vercel.app) · [🚀 Features](#-key-features--phases-14) · [📸 Screenshots](#-ui-screenshots--platform-walkthrough) · [🏗️ Architecture](#%EF%B8%8F-architecture--working-pipeline) · [📈 Evaluation](#-offline-detection-evaluation) · [⚙️ Setup](#%EF%B8%8F-installation--setup) · [🔌 API](#-api-endpoints)

<br/>

---

</div>

> [!IMPORTANT]
> ### 🔑 Evaluator Access & 3-Panel RBAC Workflow
> MailSentinel works immediately in **Local Session Mode** (including safe built-in **Guided Demonstration Samples** on `/scanner`), and unlocks full PostgreSQL persistence + multi-role escalation when signed in via the sidebar **Sign In** modal:
> - **Reporter (`user`)** — Default role for every public signup; scans `.eml` / pasted text / screenshots, views plain-language safety checks, and reports suspicious emails to the Cyber Officer Queue.
> - **Cyber Officer (`analyst`)** — Triages user-reported cases (with masked reporter PII), updates analyst notes & status, inspects Threat Intelligence & Evaluation dashboards, verifies hashes, and escalates high-risk cases to Authority.
> - **Authority Dept (`authority`)** — Reviews only escalated cases, verifies original `.eml` & portal-handoff SHA-256 seals, inspects the immutable audit trail, and records final official decisions.
>
> *For self-hosted Supabase setups, sign up normally and promote elevated roles in the Supabase SQL Editor (least-privilege by design — public signups never self-assign elevated roles):*

```sql
UPDATE public.users SET role = 'analyst' WHERE email = 'officer@example.com';
UPDATE public.users SET role = 'authority' WHERE email = 'authority@example.com';
```

<br/>

## ❓ The Problem Statement

### Email Remains the #1 Vector for Phishing, Spoofing & Business Email Compromise (BEC)

Users, campus teams, and SOC analysts regularly receive suspicious emails, forwarded text snippets, or screenshots — yet diagnosing them safely requires juggling raw RFC 5322 headers, DNS records, URL reputation checkers, IP lookup tools, and manual report documents.

<br/>

### 🔴 The Real Challenges

| Challenge | Impact |
|:----------|:-------|
| **Forged Headers & Spoofed Senders** | Attackers disguise display names, mismatch `From` / `Reply-To` / `Return-Path`, or inject fake `Authentication-Results` claims |
| **Missing Auth Treated as Failure** | Many scanners inaccurately label absent SPF/DKIM/DMARC headers as `FAIL`, causing misleading verdicts on forwarded or pasted emails |
| **Unsafe Link & Attachment Inspection** | Opening unknown links or attachments exposes victims and analysts to malware payloads and credential harvesters |
| **AI Hallucinations & Prompt Injection** | Pure LLM classifiers can fabricate technical facts or be tricked by hidden instructions embedded inside malicious email bodies |
| **Zero Evidence Integrity or Audit Trail** | Without pre-parse cryptographic hashing and immutable workflow logs, forwarded evidence lacks Chain of Custody |
| **Privacy & Raw Email Exposure** | Storing raw `.eml` files, screenshots, or unmasked reporter PII unnecessarily increases breach and compliance risk |
| **Siloed Incident Escalation** | Everyday users, cyber officers, and senior authorities lack a structured, role-scoped escalation and campaign-correlation workflow |

<br/>

### 💡 Why We Chose This Problem

> **Good email forensics should separate verified technical facts from heuristics and AI opinion — never guess, never execute untrusted payloads, and never retain raw victim emails permanently.**

**Our vision**: Build a single, evidence-first platform that can:
- 🔍 **Ingest** `.eml` files, raw pasted text/headers, and email screenshots safely without executing attachments or visiting suspicious URLs
- 🔐 **Hash** raw evidence bytes with **SHA-256 before parsing** and verify integrity with constant-time comparisons
- 🌐 **Enrich** public SMTP relay IPs (ASN/approximate geolocation) and live DNS (`MX`, `A`, `SPF`, `DMARC`) while blocking private/reserved IPs
- 🤖 **Combine** deterministic header/URL/scoring rules with prompt-injection-isolated **Gemini AI** analysis — keeping AI scores strictly bounded and clearly labeled
- 🕸️ **Correlate** related investigations into explainable IOC clusters and **escalate** cases across a 3-panel RBAC workflow with immutable audit logs

That's exactly what **MailSentinel** does.

<br/>

---

## 🎯 System Overview

> **MailSentinel** bridges the gap between raw suspicious emails and structured, court-ready forensic dossiers. It combines **deterministic parsing (`mailparser`)**, **live threat & DNS intelligence**, **bounded Gemini AI behavioral analysis**, **Supabase PostgreSQL with Row Level Security (RLS)**, and **privacy-first retention controls**.

<br/>

### 🔑 What MailSentinel Does

| Capability | Description |
|:---|:---|
| 📺 **Security Overview Dashboard** | Live threat metrics, risk distribution donut chart, recent activity feed, and quick investigation inspection (`Workspace Live` or `Local Session`) |
| 📥 **Multi-Mode Email Scanner** | Scan **`.eml` uploads** (max 5 MB), **Pasted Text / Headers** (max 2 MB), or **Email Screenshots** (PNG/JPG/WEBP via Gemini Vision) + Guided Demo Mode |
| 🔐 **Chain of Custody & Integrity** | Pre-parse **SHA-256** digest, parser/model version stamps, and byte-for-byte integrity verification endpoints |
| 🧬 **Header Forensics & Trust** | Detects `From`/`Reply-To`/`Return-Path`/`Message-ID` mismatches, punycode, risky TLDs, brand lookalikes, and relay timestamp inversions |
| 🔗 **URL Threat Intelligence** | Extracts & deduplicates HTTP/HTTPS URLs; checks **abuse.ch URLhaus** API + structural heuristics with SSRF guards and caching |
| 🌍 **IP/ASN & Live DNS Intel** | Public-IP-only approximate geolocation/ASN (blocks private/loopback/reserved IPs) + live read-only `MX`, `A`, `SPF`, and `DMARC` lookups |
| ⏱️ **Evidence Timeline** | Chronological timeline strictly distinguishing `email-reported`, `platform-processing`, and `workflow-audit` timestamps |
| 🤖 **Bounded AI Threat Analysis** | Backend-only Gemini analysis wrapped in `<untrusted_email_data>` delimiters to resist prompt injection; never fabricates header checks |
| 🕸️ **Campaign Correlation** | Explainable weighted clustering (shared malicious URLs > public IPs > domains > brand cues > subject similarity) + interactive SVG graph |
| 🧪 **Offline Detection Evaluation** | Repeatable synthetic corpus (`SYNTHETIC_INTERNAL_CORPUS_V1`, 10 zero-PII samples) reporting TP/TN/FP/FN, Precision, Recall, F1, FPR & latency |
| 🛡️ **3-Panel RBAC Escalation** | **Reporter → Cyber Officer Queue → Authority Panel** with masked cross-user PII and append-only `investigation_audit_logs` |
| 📄 **12-Section Forensic PDF Report** | One-click printable view & **jsPDF** export including Chain of Custody, intel cards, timeline, evidence breakdown & audit trail |
| 🔒 **Privacy & Retention Controls** | Configurable `30` / `90` / `180` / `365` day retention windows, expired-record preview, and strictly user-scoped cascade purge |

<br/>

---

## 🏗️ Architecture & Working Pipeline

<div align="center">

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                Frontend (React 19 + Vite + Tailwind CSS)                │
│                Hosted on Vercel · mailsentinel-five.vercel.app          │
│  ┌────────────┐  ┌────────────┐  ┌────────────┐  ┌──────────────────┐   │
│  │ Dashboard  │  │ Multi-Mode │  │  Threat    │  │  Investigation   │   │
│  │  Overview  │  │  Scanner   │  │  Analysis  │  │     History      │   │
│  └────────────┘  └────────────┘  └────────────┘  └──────────────────┘   │
│  ┌────────────┐  ┌────────────┐  ┌────────────┐  ┌──────────────────┐   │
│  │  Officer   │  │ Authority  │  │ Campaigns  │  │ Evaluation, PDF  │   │
│  │   Queue    │  │   Panel    │  │ & IOC Hub  │  │   & Settings     │   │
│  └────────────┘  └────────────┘  └────────────┘  └──────────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
                            ↕ REST API (HTTPS / JSON + JWT)
┌─────────────────────────────────────────────────────────────────────────┐
│                   Backend (Node.js ESM + Express 4.21)                  │
│            Hosted on Render · ps-7-msu-hackathon.onrender.com           │
│  ┌──────────────────────────────────────────────────────────────────┐   │
│  │ Security Layer: JWT Auth · Server RBAC · Rate Limits · Headers   │   │
│  │ Upload Validation (ext/MIME/magic bytes/5MB) · Immediate Cleanup │   │
│  └──────────────────────────────────────────────────────────────────┘   │
│                                   │                                     │
│  ┌────────────────┐  ┌─────────────────────────┐  ┌─────────────────┐   │
│  │ Pre-Parse      │  │ Parallel Forensics      │  │ Deterministic   │   │
│  │ SHA-256 Hash   │→ │ • Header Trust Engine   │→ │ Threat Scoring  │   │
│  │ & Custody      │  │ • URLhaus + Heuristics  │  │ (0–100, Bounded │   │
│  │ Record         │  │ • Public IP/ASN Lookup  │  │  AI Weight)     │   │
│  └────────────────┘  │ • Live DNS MX/SPF/DMARC │  └─────────────────┘   │
│                      │ • Gemini AI (Isolated)  │                        │
│                      └─────────────────────────┘                        │
│  ┌──────────────┐  ┌──────────────────┐  ┌──────────────────────────┐   │
│  │ Campaign     │  │ Offline Eval     │  │ Privacy & Retention      │   │
│  │ Correlation  │  │ (Zero-PII Corpus)│  │ (Preview + Safe Purge)   │   │
│  └──────────────┘  └──────────────────┘  └──────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
          ↕ Service Role (Backend-Only)             ↕ Outbound Guards
┌────────────────────────────────────┐   ┌────────────────────────────────┐
│   Supabase PostgreSQL + Auth + RLS │   │ External Intel (Read-Only)     │
│ • 7 Core Tables + Custody Columns  │   │ • Google Gemini API            │
│ • Atomic persist_email_scan RPC    │   │ • abuse.ch URLhaus API         │
│ • Immutable audit logs             │   │ • IP Geo API (public IPs only) │
│ • user_privacy_settings            │   │ • Node dns/promises (MX/TXT/A) │
└────────────────────────────────────┘   └────────────────────────────────┘
```

<br/>

*Multi-Mode Input → Pre-Parse SHA-256 Custody → Parallel Forensics → Deterministic Scoring → RLS Persistence & 3-Panel Workflow*

</div>

<br/>

---

## 📸 UI Screenshots & Platform Walkthrough

All screenshots below are captured directly from the live deployed application at [`https://mailsentinel-five.vercel.app`](https://mailsentinel-five.vercel.app).

### 👤 Panel 1 — Reporter Workspace (`user`)

#### 1. Security Overview Dashboard — KPIs & Distribution (`/`)

*Real-time workspace telemetry (`Workspace Live`, `System Online`), KPI cards, Threat Distribution donut chart, and Recent Activity feed.*

![MailSentinel - Security Overview Dashboard](./frontend/public/screenshots/01-dashboard-overview.png)

---

#### 2. Security Overview Dashboard — Recent Investigations Queue (`/`)

*Persisted investigation table showing Investigation ID, subject/sender, risk badge, workflow status, timestamp, and one-click `Inspect`.*

![MailSentinel - Dashboard Recent Email Investigations](./frontend/public/screenshots/02-dashboard-investigations.png)

---

#### 3. Multi-Mode Email Scanner (`/scanner`)

*Guided Demonstration Mode (LOW / MEDIUM / CRITICAL safe `.eml` fixtures) alongside 3 ingestion tabs: `.eml File`, `Paste Text / Headers`, and `Screenshot (AI Vision)`.*

![MailSentinel - Multi-Mode Email Scanner](./frontend/public/screenshots/03-email-scanner.png)

---

#### 4. Email Safety Check — Reporter View (`/threat-analysis`)

*Plain-language risk summary (`Danger: Likely Phishing / Fraud Email`) explaining flagged reasons, risky links, safe next steps, and Cyber Officer report confirmation.*

![MailSentinel - Threat Analysis Safety Check](./frontend/public/screenshots/04-threat-analysis.png)

---

#### 5. Investigation History (`/history`)

*Paginated, searchable archive scoped to the signed-in user with filters for classification, min/max risk score, and date range.*

![MailSentinel - Investigation History](./frontend/public/screenshots/05-investigation-history.png)

---

#### 6. Campaign Intelligence & Relationship Graph (`/campaigns`)

*Explainable IOC clustering with explicit non-attribution disclaimer, cluster KPIs, and interactive SVG graph linking shared sender domain `micr0soft-security-check.xyz` (`Score 43/100`).*

![MailSentinel - Campaign Intelligence](./frontend/public/screenshots/06-campaign-intelligence.png)

---

#### 7. Email Forensic Investigation Report (`/reports`)

*Strict empty-state guard ensuring forensic dossiers are generated exclusively from real scanned evidence — never fabricated.*

![MailSentinel - Forensic Report Empty State](./frontend/public/screenshots/07-reports.png)

---

#### 8. Settings, Privacy & Data Retention (`/settings`)

*Server-enforced PII masking & preview preferences, configurable retention window (`30/90/180/365` days), expired-record preview/purge, and live backend endpoint badge.*

![MailSentinel - Settings and Privacy Retention](./frontend/public/screenshots/08-settings-privacy.png)

---

### 🛡️ Panel 2 — Cyber Officer Workspace (`analyst`)

#### 9. Cyber Officer Triage Queue (`/officer`)

*Role-gated queue displaying user-reported cases (with `Reporter PII masked`) alongside officer scans, status filter chips, `Verify Hash`, `Report`, and `Escalate` actions.*

![MailSentinel - Cyber Officer Queue](./frontend/public/screenshots/09-officer-queue.png)

---

#### 10. Threat Intelligence IOC Watchlist (`/intelligence`)

*Deduplicated live watchlist aggregating observed `Sender Domain`, `URL`, `Domain`, and public `IPv4` indicators with source provenance and status badges.*

![MailSentinel - Threat Intelligence Watchlist](./frontend/public/screenshots/10-threat-intelligence.png)

---

#### 11. Detection Evaluation Dashboard (`/evaluation`)

*Offline evaluation of the real deterministic pipeline against the zero-PII synthetic corpus — showing Confusion Matrix, Precision, Recall, F1, False Positive Rate, and average processing time.*

![MailSentinel - Detection Evaluation Dashboard](./frontend/public/screenshots/11-evaluation-dashboard.png)

---

### ⚖️ Panel 3 — Authority & Department Panel (`authority`)

#### 12. Escalated Cases & SHA-256 Chain of Custody (`/authority`)

*Displays only escalated high-risk cases with Officer justification, original `.eml` SHA-256 digest, and portal handoff SHA-256 integrity verification (`Verified (Unaltered)`).*

![MailSentinel - Authority Escalation Panel](./frontend/public/screenshots/12-authority-panel.png)

---

#### 13. Official Department Decision & Immutable Audit Trail (`/authority`)

*Decision recording controls paired with the append-only audit log tracking every role transition (`REPORTED_TO_OFFICER` → `ESCALATED_TO_AUTHORITY`) with timestamps and seal hashes.*

![MailSentinel - Official Decision and Immutable Audit Trail](./frontend/public/screenshots/13-authority-audit-trail.png)

<br/>

---

## 📈 Offline Detection Evaluation

Measured directly from the **real deterministic MailSentinel pipeline** (`mailparser` + `headerForensicsService` + offline `urlThreatService` heuristics + `threatScoringService`) on the labelled zero-PII corpus `SYNTHETIC_INTERNAL_CORPUS_V1` (10 samples: 5 malicious, 5 benign) at threshold `riskScore ≥ 30` (captured on `/evaluation`, `24 Dec 2026 03:23:43 GMT`):

| Metric | Measured Value | Notes |
|:---|:---|:---|
| **Precision** | **100.0%** | `TP = 5`, `FP = 0` |
| **Recall** | **100.0%** | `TP = 5`, `FN = 0` |
| **F1 Score** | **100.0%** | Harmonic mean of Precision & Recall |
| **False Positive Rate** | **0.0%** | `FP = 0`, `TN = 5` |
| **Accuracy** | **100.0%** | `10 / 10` samples classified correctly |
| **Avg Processing Time** | **224.92 ms** | Per `.eml` sample (deterministic offline pipeline) |
| **External Calls** | **0** | URLhaus, DNS, IP Geo & Gemini disabled during evaluation |

> [!NOTE]
> These metrics reflect performance on the **10-sample internal synthetic test corpus** (`MIT`, zero PII) — not a real-world production phishing dataset benchmark. Gemini output confidence is never treated as a calibrated probability.

<br/>

---

## 📦 Key Features & Phases (1–4)

### Phase 1 — Chain of Custody, Header Trust & Security Hardening
- **Pre-Parse SHA-256 Hashing**: Digest computed on exact raw `.eml` bytes **before** BOM stripping or `mailparser` parsing (`chainOfCustodyService.js`).
- **Constant-Time Integrity Verification**: Dedicated endpoints compare re-uploaded files against expected/stored digests using `crypto.timingSafeEqual`.
- **Epistemic Header Trust**: Missing SPF/DKIM/DMARC headers are marked `UNKNOWN` or `NONE` (never falsely `FAIL`), and `TRUSTED_MTA_DOMAINS` prevents spoofed `Authentication-Results` headers from overriding trusted claims.
- **Defense-in-Depth Hardening**: Magic-byte + binary signature rejection, sanitized filenames, strict HTTPS SSRF guards (`isSafeExternalApiUrl`), sliding-window rate limiters, defensive HTTP security headers, and immediate temp file deletion.
- **3-Panel RBAC Workflow**: Server-enforced roles (`user`, `analyst`, `authority`) loaded from `public.users` with append-only `investigation_audit_logs`.

### Phase 2 — IP/ASN Intel, Live DNS, Evidence Timeline & PDF Upgrade
- **`ipIntelService.js`**: Strictly blocks private, loopback, link-local, CGNAT, multicast, documentation, and invalid IPv4/IPv6 addresses from reaching external APIs; caches public lookups with an approximate-location disclaimer.
- **`domainIntelService.js`**: Live, read-only Node `dns/promises` lookups for `MX`, `A`, `TXT` SPF, and `_dmarc` TXT records (skips reserved/example TLDs).
- **`timelineService.js`**: Chronological timeline explicitly separating `email-reported`, `platform-processing`, and `workflow-audit` timestamps.
- **`forensicPdfExport.js`**: Upgraded 12-section PDF report differentiating verified evidence, reported MTA claims, heuristic indicators, and AI interpretations.

### Phase 3 — Campaign Correlation & Detection Evaluation
- **`campaignCorrelationService.js`**: Weighted correlation engine prioritizing exact shared malicious URLs (up to 60 pts), exact URLs, and public relay IPs over subject similarity; excludes non-public IPs and free webmail domains; includes explicit non-attribution disclaimer.
- **`evaluationService.js`**: Evaluates the deterministic pipeline on the 10-sample, zero-PII `SYNTHETIC_INTERNAL_CORPUS_V1` dataset (`backend/src/data/evaluationCorpus.js`) and computes Confusion Matrix, Precision, Recall, F1, FPR, Accuracy, and per-sample processing time.

### Phase 4 — Privacy & Retention Controls
- **`privacyRetentionService.js`**: Per-user retention policy (`30`, `90`, `180`, or `365` days), privacy masking settings, expired-investigation preview, and safe cascade deletion strictly scoped to `req.user.id`.
- **Zero Permanent Raw Storage**: Uploaded `.eml` files and screenshots are deleted immediately after processing; attachments are recorded as metadata filenames only and never executed.

<br/>

---

## 🧪 Security, Epistemic Guarantees & Safe Demo Fixtures

| Guarantee | Implementation |
|:---|:---|
| **No Raw Evidence Retention** | Temp uploads are unlinked in `finally` blocks immediately after parsing |
| **No Payload Execution** | Attachments stored as sanitized filenames only; suspicious URLs are never visited |
| **Prompt-Injection Isolation** | Untrusted email fields are truncated, tag-sanitized, and wrapped in `<untrusted_email_data>` |
| **No Fake Probabilities or Attribution** | Scores are documented as deterministic rules (not calibrated probabilities); correlations never claim definitive threat-actor attribution |
| **Honest Location Claims** | IP geolocation explicitly notes approximate ISP/network location, not exact physical location |
| **Cross-User Privacy** | Strict `user_id` ownership scoping + dynamic email masking in shared Officer Queue views |
| **Backend-Only Secrets** | `SUPABASE_SERVICE_ROLE_KEY`, `AI_API_KEY`, and `URLHAUS_AUTH_KEY` stay strictly on the Express server |

### Built-In Safe Demo Samples (`demo-emails/`)
| File | Scenario |
|:---|:---|
| `1-phishing-microsoft.eml` | Synthetic credential phishing with brand lookalike domain, `From`/`Reply-To` mismatch, and failed SPF/DMARC |
| `2-bec-wire-fraud.eml` | Synthetic Business Email Compromise payment-diversion sample with urgent wire instructions and external `Reply-To` |
| `3-legitimate-update.eml` | Synthetic benign documentation update with passing SPF/DKIM/DMARC claims |
| `4-demo-portal-handoff-phishing.eml` | End-to-end sample for testing User → Officer → Authority handoff and cross-portal SHA-256 hash verification |

<br/>

---

## 🤖 Technologies & Frameworks

### Frontend Technologies

| Technology | Purpose |
|:---|:---|
| **React 19** | Modern component UI with hooks and concurrent rendering |
| **Vite** | Fast dev server and production bundler (deployed on Vercel) |
| **Tailwind CSS v3.4** | Responsive utility-first styling |
| **React Router v7** | Client-side routing across all 11 platform views |
| **Lucide React** | Clean security & UI iconography |
| **jsPDF v4.2** | Client-side 12-section forensic PDF report generation |

### Backend, Database & External Integrations

| Technology | Purpose |
|:---|:---|
| **Node.js (ESM)** | JavaScript runtime + built-in `node:test`, `node:crypto`, and `node:dns/promises` |
| **Express.js v4.21** | Modular REST API (deployed on Render) |
| **Supabase (PostgreSQL + Auth + RLS)** | Persistent investigations, custody metadata, RBAC, and audit logs |
| **mailparser v3.7** | RFC 5322 email header, body, URL, and attachment metadata parsing |
| **multer v2.5** | Strict multipart upload handling (5 MB limit, ext & MIME filtering) |
| **Google Gemini API** | Optional behavioral threat analysis & screenshot OCR vision |
| **abuse.ch URLhaus API** | Read-only malicious URL threat intelligence lookup |
| **Optional IP Geo API** | Public-IP approximate geolocation & ASN enrichment (`ipwho.is` default) |

<br/>

---

## ⚙️ Installation & Setup

### Prerequisites

| Requirement | Recommended |
|:------------|:------------|
| **Node.js** | `v18.0.0+` (uses built-in `node --test` and `fetch`) |
| **npm** | `v9.0.0+` |
| **Supabase Project** | PostgreSQL database with Auth enabled (optional for local session scanning) |

### 1. Clone the Repository

```bash
git clone https://github.com/Khatri-369/PS-7-MSU_HACKATHON.git
cd PS-7-MSU_HACKATHON
```

### 2. Apply Supabase SQL Migrations (In Order)

Run these additive, non-destructive scripts in the **Supabase SQL Editor**:
1. `backend/supabase/migrations/000_full_initial_schema.sql` — 7 core tables + Phase 1 custody columns + RLS + triggers
2. `backend/supabase/migrations/002_atomic_save_scan_rpc.sql` — atomic `persist_email_scan` PostgreSQL RPC
3. `backend/supabase/migrations/003_roles_escalations_audit.sql` — RBAC roles (`user` / `analyst` / `authority`), escalation fields & immutable `investigation_audit_logs`
4. `supabase/migrations/004_privacy_retention_policies.sql` — `user_privacy_settings` table + RLS + triggers

### 3. Backend Setup

```bash
cd backend
npm install
```

Copy `backend/.env.example` to `backend/.env` and fill in **your own** credentials (never commit `.env`):

```env
# Server
PORT=5000
NODE_ENV=development
CORS_ORIGIN=http://localhost:5173

# Supabase (Backend-Only)
SUPABASE_URL=your_supabase_project_url
SUPABASE_SERVICE_ROLE_KEY=your_supabase_service_role_key
AUTO_CONFIRM_SIGNUP=false

# AI Analysis (Optional — Gemini)
AI_API_KEY=your_gemini_api_key
AI_MODEL=gemini-3.5-flash-lite
AI_API_URL=

# Threat & Network Intelligence
URLHAUS_AUTH_KEY=your_urlhaus_auth_key
URL_INTEL_ENABLED=true
URL_INTEL_TIMEOUT_MS=4000
IP_INTEL_ENABLED=true
IP_INTEL_PROVIDER_URL=
IP_INTEL_TIMEOUT_MS=4000
DOMAIN_INTEL_ENABLED=true
DOMAIN_INTEL_TIMEOUT_MS=3500

# Header Trust & Rate Limits
TRUSTED_MTA_DOMAINS=
SCAN_TIMEOUT_MS=25000
RATE_LIMIT_WINDOW_MS=60000
RATE_LIMIT_SCAN_MAX=20
RATE_LIMIT_AI_MAX=10
RATE_LIMIT_PREVIEW_MAX=30
RATE_LIMIT_VERIFY_MAX=20
```

Run tests and start the backend API:

```bash
npm test
npm run dev
```
> Backend API launches at `http://localhost:5000` (health check: `GET /api/health`).

### 4. Frontend Setup

Open a second terminal:

```bash
cd frontend
npm install
```

Copy `frontend/.env.example` to `frontend/.env`:

```env
VITE_API_BASE_URL=http://localhost:5000/api
```

Build or run the dev server:

```bash
npm run build
npm run dev
```
> Frontend launches at `http://localhost:5173`.

<br/>

---

## 🔌 API Endpoints

### Health & Authentication

| Method | Endpoint | Auth | Purpose |
|:---|:---|:---|:---|
| `GET` | `/api/health` | Public | Backend health & integration configuration status |
| `POST` | `/api/auth/register` | Public | Create new Supabase Auth account (defaults to `user` role) |
| `POST` | `/api/auth/login` | Public | Authenticate and return access token + role |
| `GET` | `/api/auth/me` | JWT | Verify token and return current user profile |

### Scanning, Forensics & Integrity

| Method | Endpoint | Auth | Purpose |
|:---|:---|:---|:---|
| `POST` | `/api/emails/scan` | Opt JWT | Scan uploaded `.eml` (multipart `emailFile`); persists when signed in |
| `POST` | `/api/emails/scan-text` | Opt JWT | Scan pasted email text / raw RFC 5322 headers |
| `POST` | `/api/emails/scan-screenshot` | Opt JWT | Analyze PNG/JPG/WEBP screenshot via Gemini Vision (`screenshotFile`) |
| `POST` | `/api/emails/parse-preview` | Public | Lightweight raw email parse preview (rate-limited) |
| `POST` | `/api/emails/analyze-ai` | JWT | Standalone backend AI email analysis |
| `POST` | `/api/emails/verify-integrity` | Opt JWT | Verify `.eml` SHA-256 against expected hash (or own stored case) |
| `POST` | `/api/emails/:investigationId/verify-integrity` | JWT | Verify uploaded `.eml` bytes against stored investigation hash |

### Investigations, Dashboard & Threat Intel

| Method | Endpoint | Auth | Purpose |
|:---|:---|:---|:---|
| `GET` | `/api/emails` | JWT | Paginated, filtered user-scoped investigation history |
| `GET` | `/api/emails/:investigationId` | JWT | Full investigation detail (headers, URLs, findings, note, report) |
| `GET` | `/api/emails/dashboard/stats` | JWT | Live KPI stats & risk distribution from persisted scans |
| `GET` | `/api/emails/intelligence/iocs` | JWT | Deduplicated IOCs (URLs, domains, sender domains, relay IPs) |
| `PUT` | `/api/emails/:investigationId/notes` | Officer/Authority | Update investigation status & analyst notes |

### 3-Panel Escalation & Audit Workflow

| Method | Endpoint | Auth | Purpose |
|:---|:---|:---|:---|
| `POST` | `/api/emails/:investigationId/report-to-officer` | JWT | Submit own scan into Cyber Officer Queue |
| `GET` | `/api/emails/:investigationId/audit-log` | Authorized | View immutable `investigation_audit_logs` |
| `GET` | `/api/officer/cases` | Officer/Authority | List user-reported + officer-owned cases (PII masked) |
| `GET` | `/api/officer/cases/:investigationId` | Officer/Authority | Load Officer Queue case detail |
| `POST` | `/api/officer/cases/:investigationId/verify-hash` | Officer/Authority | Cross-portal SHA-256 verification (Officer) |
| `POST` | `/api/officer/cases/:investigationId/escalate` | Officer/Authority | Escalate case to Authority Department |
| `GET` | `/api/authority/escalations` | Authority | List escalated cases awaiting official decision |
| `GET` | `/api/authority/escalations/:investigationId` | Authority | Load escalated case dossier |
| `POST` | `/api/authority/escalations/:investigationId/verify-hash` | Authority | Cross-portal SHA-256 verification (Authority) |
| `POST` | `/api/authority/escalations/:investigationId/decision` | Authority | Record official decision & append audit log |

### Campaign Correlation, Evaluation & Privacy

| Method | Endpoint | Auth | Purpose |
|:---|:---|:---|:---|
| `GET` | `/api/campaigns` | JWT | Explainable correlation clusters (`scope=user` or Officer `scope=officer`) |
| `GET` | `/api/evaluation/summary` | Opt JWT | Retrieve latest offline evaluation metrics |
| `POST` | `/api/evaluation/run` | JWT | Re-run offline deterministic evaluation with custom threshold |
| `GET` | `/api/privacy/policy` | Opt JWT | Data retention schedule documentation |
| `GET` / `PUT` | `/api/privacy/settings` | JWT | Load or update per-user retention & masking preferences |
| `GET` | `/api/privacy/retention/preview` | JWT | Preview count of own expired investigations |
| `POST` | `/api/privacy/retention/purge` | JWT | Safely cascade-delete own expired investigations |

<br/>

---

## 🔒 Data Retention Policy

| Data Type | Retention | Storage |
|:---|:---|:---|
| Raw uploaded `.eml` files | **Never** (deleted immediately after parsing) | Temporary processing only |
| Uploaded email screenshots | **Never** (deleted immediately after inspection) | Temporary processing only |
| Email attachments | Metadata filenames only (never executed or stored) | Workspace metadata |
| SHA-256 hash & Chain of Custody | Per user window (`30`, `90`, `180`, or `365` days) | Supabase PostgreSQL |
| Headers, URL intel, findings & reports | Per user window (removed together on purge) | Supabase PostgreSQL |
| Sensitive previews & Reporter PII | Masked dynamically in shared Officer Queue views | Masked before display |

<br/>

---

## 📁 Project Structure

```text
PS-7-MSU_HACKATHON/
├── 📂 backend/                              # Node.js (ESM) + Express REST API
│   ├── 📂 src/
│   │   ├── app.js                           # Express app, CORS, security headers, routes
│   │   ├── index.js                         # Server bootstrap
│   │   ├── 📂 config/                       # env.js, supabase.js
│   │   ├── 📂 controllers/                  # auth, email, health, workflow, phase3, phase4
│   │   ├── 📂 data/                         # evaluationCorpus.js (zero-PII synthetic corpus)
│   │   ├── 📂 middleware/                   # auth, errorHandler, rateLimiter, securityHeaders, upload, validate
│   │   ├── 📂 routes/                       # auth, email, health, workflow, phase3, phase4
│   │   └── 📂 services/                     # parser, headerForensics, chainOfCustody, urlThreat, ipIntel,
│   │                                        # domainIntel, aiService, threatScoring, timeline,
│   │                                        # supabase, workflow, campaignCorrelation, evaluation, privacyRetention
│   ├── 📂 supabase/migrations/              # SQL migrations 000, 002, 003
│   ├── 📂 tests/                            # 13 node:test unit & integration test suites
│   ├── .env.example
│   └── package.json
│
├── 📂 frontend/                             # React 19 + Vite + Tailwind CSS UI
│   ├── 📂 public/screenshots/               # 13 live UI screenshots (01–13)
│   │   ├── 01-dashboard-overview.png
│   │   ├── 02-dashboard-investigations.png
│   │   ├── 03-email-scanner.png
│   │   ├── 04-threat-analysis.png
│   │   ├── 05-investigation-history.png
│   │   ├── 06-campaign-intelligence.png
│   │   ├── 07-reports.png
│   │   ├── 08-settings-privacy.png
│   │   ├── 09-officer-queue.png
│   │   ├── 10-threat-intelligence.png
│   │   ├── 11-evaluation-dashboard.png
│   │   ├── 12-authority-panel.png
│   │   └── 13-authority-audit-trail.png
│   ├── 📂 src/
│   │   ├── 📂 components/                   # common, dashboard, forensics, layout (Sidebar, AuthModal)
│   │   ├── 📂 data/                         # demoSampleEmails.js
│   │   ├── 📂 pages/                        # 12 pages (Login, Dashboard, Scanner, Analysis, History, Officer,
│   │   │                                    # Authority, Threat Intel, Campaigns, Evaluation, Reports, Settings)
│   │   ├── 📂 services/                     # apiClient.js, emailApi.js
│   │   ├── 📂 utils/                        # forensicPdfExport.js, investigationData.js, scanSession.js, statusStyles.js
│   │   ├── App.jsx
│   │   └── main.jsx
│   ├── vercel.json                          # Vercel SPA routing config
│   ├── .env.example
│   └── package.json
│
├── 📂 demo-emails/                          # Safe synthetic .eml test fixtures (4 samples)
├── 📂 supabase/migrations/                  # 004_privacy_retention_policies.sql
├── MailSentinel_HackAThrone_Presentation.pptx
└── README.md                                # You are here! 📍
```

<br/>

---

<div align="center">

### 🛡️ MailSentinel

**Built with ❤️ by Team TEC TITANS for MSU Hack-A-Throne (PS-7)**

*Evidence-driven email threat detection, geolocation, and digital forensics — separating verified facts from heuristics and AI analysis.*

</div>
