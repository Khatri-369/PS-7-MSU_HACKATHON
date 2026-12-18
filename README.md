# MailSentinel – AI Email Threat Forensics

An AI-powered email threat detection, geolocation, and forensic intelligence platform built with React, Vite, Tailwind CSS, Node.js, Express, Supabase (PostgreSQL), and `mailparser`.

## Project Structure

```text
PS-7/
├── backend/                  # Node.js + Express REST API
│   ├── .env.example          # Backend environment template
│   ├── package.json
│   └── src/
│       ├── app.js            # Express app, CORS, JSON parsing, error middleware
│       ├── index.js          # Server entry point
│       ├── config/
│       │   ├── env.js        # Environment configuration loader
│       │   └── supabase.js   # Supabase PostgreSQL client
│       ├── controllers/      # Route handlers
│       ├── middleware/       # Error handling & request validation
│       ├── routes/           # Express API routes (/api/health, /api/emails)
│       └── services/         # AI API, mailparser, and Supabase services
├── frontend/                 # React + Vite + Tailwind CSS UI
│   ├── .env.example          # Frontend environment template
│   ├── package.json
│   └── src/
│       ├── components/
│       │   ├── common/       # Reusable UI primitives (Button, Card, Badge, etc.)
│       │   └── layout/       # Navbar & page layout
│       ├── pages/            # Application views
│       └── services/         # API client & endpoint wrappers
├── .gitignore
└── README.md
```

## Prerequisites

- **Node.js** >= 18.x
- **npm** >= 9.x
- **Supabase** project (PostgreSQL URL + Service Role Key)
- **AI API Key** (for upcoming email threat analysis)

## Setup Instructions

### 1. Backend Setup

```bash
cd backend
npm install
cp .env.example .env
```

Edit `backend/.env` and add your credentials (never commit `.env`):

```env
PORT=5000
NODE_ENV=development
CORS_ORIGIN=http://localhost:5173
SUPABASE_URL=your_supabase_project_url
SUPABASE_SERVICE_ROLE_KEY=your_supabase_service_role_key
AI_API_KEY=your_ai_api_key
AI_MODEL=gemini-2.5-flash
```

Start the backend server:

```bash
npm run dev
```

The API will be available at `http://localhost:5000` (health check: `GET /api/health`).

### 2. Frontend Setup

Open a second terminal:

```bash
cd frontend
npm install
cp .env.example .env
```

Start the Vite development server:

```bash
npm run dev
```

The frontend will be available at `http://localhost:5173`.

## Current Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Returns backend status and integration readiness |
| `GET` | `/api/emails` | Scaffolded endpoint for stored email analyses |
| `POST` | `/api/emails/parse-preview` | Parses raw `.eml` content via `mailparser` |
