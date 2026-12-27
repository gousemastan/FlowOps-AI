# FlowOps AI — Enterprise AI Workflow & Multi-Agent Automation Platform

A runnable portfolio MVP with a React dashboard, FastAPI backend, persistent database, role-aware workflows, approval queue, document upload, audit history and optional Gemini-powered assistant.

## What is implemented
- 16 navigable workspaces: Dashboard, AI Workspace, Agent Centre, HR, Finance, IT, Customer Support, Documents, Knowledge Base, Workflows, Approvals, Reports, Task History, Audit Logs, Admin, Settings.
- FastAPI REST API, user registration/login, signed bearer tokens, role checks, task/approval/document/audit persistence.
- SQLite local default; PostgreSQL via `DATABASE_URL` and Docker Compose.
- Gemini API integration is optional. Without a key, AI Workspace uses a clearly labelled deterministic demo response.
- HR, finance, IT and customer-support demo workflows. Finance actions are simulated; no real payments or emails are sent.
- Document text ingestion for TXT/MD and basic PDF/DOCX extraction when optional libraries are installed.
- Human approval before sensitive workflow completion.
- Basic backend automated tests.

## Requirements
- Windows 10/11
- Python 3.11+
- Node.js 20+
- Docker Desktop only if using PostgreSQL locally

## Quick start (Windows PowerShell)
Extract the ZIP to `D:\FlowOps-AI`, then:

### 1. Backend
```powershell
cd D:\FlowOps-AI\backend
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
API docs: http://127.0.0.1:8000/docs

### 2. Frontend (open a second PowerShell window)
```powershell
cd D:\FlowOps-AI\frontend
npm install
Copy-Item .env.example .env
npm run dev
```
Open http://localhost:5173

### 3. First account
Set `BOOTSTRAP_ADMIN_EMAIL` in `backend/.env` to the email address that should receive the initial admin role, then register using that email. All other registrations are `employee`. Do not make the first public registrant an administrator. For a clean demo database, delete `backend\flowops.db` while the backend is stopped.

## Optional Gemini
Add your key only to `backend\.env`:
```env
GEMINI_API_KEY=your_key_here
GEMINI_MODEL=gemini-3.5-flash-lite
```
Never commit `.env`. Do not paste API keys into chat or source code.

## Optional PostgreSQL
```powershell
cd D:\FlowOps-AI
docker compose up -d db
```
Set `DATABASE_URL=postgresql+psycopg://flowops:flowops_local_only@localhost:5432/flowops` in `backend\.env`, restart backend. SQLite is the default quick-start database.

## Tests
```powershell
cd D:\FlowOps-AI\backend
.\.venv\Scripts\Activate.ps1
python -m pytest -q
```

## Production / deployment
This is a portfolio MVP, not a security-audited enterprise release. Before real company data: use managed PostgreSQL, HTTPS, strong secrets, email verification/password reset, rate limiting, malware scanning, object storage, backups, monitoring, tenant isolation review, and security testing.

Suggested deployment:
- Frontend: Render Static Site (build `npm run build`, publish `dist`; env `VITE_API_BASE_URL` = backend URL + `/api/v1`).
- Backend: Render Web Service (root `backend`, build `pip install -r requirements.txt`, start `uvicorn app.main:app --host 0.0.0.0 --port $PORT`).
- Database: Render PostgreSQL; set backend `DATABASE_URL`.
- Set `SECRET_KEY`, `CORS_ORIGINS`, `GEMINI_API_KEY` in hosting environment. Never place secrets in GitHub.
- Run migrations/backup strategy before production; this MVP creates tables on startup and has no Alembic migration history yet.

## GitHub
Create a new empty repository named `FlowOps-AI`, then:
```powershell
cd D:\FlowOps-AI
git init
git add .
git commit -m "Initial FlowOps AI MVP"
git branch -M main
git remote add origin https://github.com/YOUR_GITHUB_USERNAME/FlowOps-AI.git
git push -u origin main
```
Replace `YOUR_GITHUB_USERNAME`. Keep `.env` files out of Git.

## Important limitations
- HR, finance, IT and support flows are demo workflow records; no integration with HRIS, ERP, ticketing or payment systems.
- Finance validation is demonstrative and does not approve or pay real invoices.
- The knowledge search is a lightweight local text search, not production pgvector semantic RAG.
- Agent Centre displays bounded demo agents; orchestration is a controlled supervisor workflow, not autonomous unrestricted tool use.
- Password reset, email notifications, multi-tenant organisation provisioning, SSO, full admin permission editor and production-grade audit immutability are not included.


## Security fixes in this update
- Production startup refuses to run without `SECRET_KEY` when `ENVIRONMENT=production`.
- PostgreSQL URLs are normalized to the installed `psycopg` v3 driver.
- Administrator registration is controlled by `BOOTSTRAP_ADMIN_EMAIL`; public first-user auto-admin has been removed.
- Employee task, approval, document, knowledge-search, dashboard and report data is scoped to that employee; administrators can review workspace data.
- Upload size is enforced while reading the stream, not after loading an unbounded file.
- Invalid token payloads return HTTP 401 rather than an unhandled server error.
- HR and Finance agent runs both enter `awaiting_approval`.

This remains a single-workspace MVP. It does not provide organization-level multi-tenancy, production RAG, SSO, email verification, password reset, malware scanning, or an independently audited security posture.
