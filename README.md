# SecureWatch

SecureWatch is a professional Windows Security log monitoring and threat detection application. Analysts upload CSV or JSON exports, review normalized events, investigate detection indicators, manage alerts and incidents, use analytics, and generate reports.

SecureWatch supports uploaded logs only. It does not claim live Windows endpoint monitoring or confirmed attack detection.

## 1. Problem and objectives

Windows security logs contain useful authentication evidence, but individual events are difficult to review continuously. SecureWatch provides a fresher-level SOC workflow:

- import Windows Security 4624 successful logons and 4625 failed logons;
- normalize username, IP, timestamp and event fields;
- detect repeated failures, account failures and success-after-failure sequences;
- store evidence and alert status;
- convert evidence into incidents for investigation;
- present database-backed dashboards and export reports.

## 2. Features

- Argon2 password hashing and JWT authentication
- Admin/analyst role separation
- CSV and JSON uploads with a 10 MB limit
- SHA-256 duplicate import prevention
- Security event search and filtering
- Configurable detection thresholds
- Trusted IP configuration
- Alert status and investigation notes
- Incident assignment, status history and findings
- Recharts dashboard and analytics
- CSV/PDF report downloads
- Audit records for sensitive actions
- FastAPI Swagger documentation
- SQLite local development and PostgreSQL/Supabase production support

## 3. Technology stack

Frontend: React, Vite, Tailwind CSS, Recharts, Axios, Lucide, React Router.

Backend: Python, FastAPI, Pydantic, SQLAlchemy, Pandas, ReportLab, Argon2.

Database: SQLite locally; PostgreSQL or Supabase in production.

Deployment: Render, Docker and GitHub Actions.

## 4. Architecture
<p align="center">
  <img src="docs/architecture.png"
       alt="SecureWatch System Architecture"
       width="100%">
</p>

## 5. Folder structure


The project follows a modular architecture that separates backend services, frontend components, documentation, and deployment configuration.

```text
SecureWatch/
│
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py
│   │   ├── database.py
│   │   ├── models/
│   │   ├── schemas/
│   │   ├── routers/
│   │   ├── services/
│   │   ├── utils/
│   │   └── tests/
│   │
│   ├── migrations/
│   ├── requirements.txt
│   ├── Dockerfile
│   └── .env.example
│
├── frontend/
│   ├── src/
│   ├── package.json
│   ├── vite.config.js
│   └── Dockerfile
│
├── docs/
│
├── docker-compose.yml
└── README.md
```

### Directory Overview

- **backend/** – Contains the Python backend application and supporting services.
- **app/** – Organizes application configuration, database connectivity, models, schemas, routers, services, utilities, and tests.
- **migrations/** – Manages database schema changes.
- **frontend/** – Contains the frontend application built with Vite.
- **src/** – Holds frontend source code.
- **docs/** – Stores project documentation and architecture diagrams.
- **docker-compose.yml** – Defines the services used for containerized deployment.
- **Dockerfile** – Defines the build configuration for backend and frontend containers.
- **README.md** – Provides project information, setup instructions, and documentation.

## 6. Database design

Main entities:

- `users`: analyst identity, password hash and role
- `imports`: filename, SHA-256 hash and processing status
- `security_events`: normalized Windows event fields and raw JSON
- `alerts`: rule, severity, evidence and status
- `incidents`: alert linkage, assignment, findings and notes
- `incident_history`: status-change audit trail
- `audit_logs`: security-sensitive analyst actions
- `settings`: detection thresholds and trusted IPs

An import has many security events. One incident belongs to one alert in this implementation. A user can upload imports and be assigned incidents.

## 7. Detection rules

| Rule | Default behavior | Severity |
|---|---|---|
| Failed Login Detection | 4625 event | Low |
| Repeated Failed Login | 5 failures from one IP in 5 minutes | High |
| Account-Based Detection | 5 failures for one username in 5 minutes | Medium |
| Suspicious Login Sequence | Successful login after failures in 30 minutes | High |
| Unknown Source IP | Source IP absent from trusted list | Medium |

Private and loopback addresses are not automatically considered malicious. Missing IP data is handled by account and event-specific rules. These rules generate investigation indicators, not confirmed attack claims.

## 8. Local setup

Requirements:

- Windows
- Python 3.11 or newer
- Node.js 20 or newer

Backend:

```powershell
cd backend
python -m venv .venv
..\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Frontend:

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. API documentation is at `http://localhost:8000/docs`.

The first registered account is assigned the `admin` role. Later accounts are `analyst`.

## 9. Demonstration

1. Register an account.
2. Open Log Upload.
3. Upload [sample_windows_security_logs.csv](backend/sample_windows_security_logs.csv).
4. Open Alerts Center to inspect repeated failures and suspicious sequences.
5. Create an incident from an alert.
6. Add notes and change its status.
7. Download CSV or PDF reports.

The original sample contains ten failed administrator logins from `192.0.2.44`, followed by a success, normal successful logins and failures with missing IP data. Labeled, smaller synthetic scenarios in CSV and JSON formats are in [backend/test_traces](backend/test_traces/README.md).

## 10. API overview

- `POST /api/auth/register`
- `POST /api/auth/login`
- `GET /api/auth/me`
- `PATCH /api/auth/password`
- `GET /api/dashboard/summary`
- `GET /api/dashboard/event-trends`
- `GET /api/dashboard/analytics`
- `GET /api/dashboard/severity-distribution`
- `POST /api/uploads`
- `GET /api/uploads`
- `GET /api/events`
- `GET /api/events/{id}`
- `POST /api/detection/run`
- `GET /api/detection/rules`
- `GET /api/alerts`
- `PATCH /api/alerts/{id}/status`
- `POST /api/incidents`
- `GET /api/incidents`
- `GET /api/incidents/assignees`
- `PATCH /api/incidents/{id}`
- `POST /api/incidents/{id}/notes`
- `GET /api/reports/summary`
- `GET /api/reports/export/csv`
- `GET /api/reports/export/pdf`
- `GET /api/settings`
- `PATCH /api/settings/detection-rules`
- `PATCH /api/settings/trusted-ips`
- `GET /health`

## 11. Testing

Backend:

```powershell
cd backend
..\.venv\Scripts\python.exe -m pytest -q
```

Frontend:

```powershell
cd frontend
npm test
npm run build
```

Tests cover authentication, invalid login, private endpoints, CSV parsing, invalid records and missing source IP handling.

## 12. Docker

```powershell
docker compose up --build
```

Frontend: `http://localhost:5173`

Backend: `http://localhost:8000`

## 13. Cloud deployment

### Supabase

1. Create a Supabase project.
2. Copy the PostgreSQL connection URL.
3. Use `postgresql://` or add it as `DATABASE_URL`; the backend normalizes PostgreSQL URLs.
4. Run `alembic upgrade head` in the backend deployment command.

### Render backend

- Build command: `pip install -r requirements.txt`
- Start command: `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- Set `DATABASE_URL`, `JWT_SECRET`, `CORS_ORIGINS` and `ACCESS_TOKEN_MINUTES`.
- Health check: `/health`

### Render frontend

- Build command: `npm install && npm run build`
- Publish directory: `dist`
- Set `VITE_API_URL` to the Render backend HTTPS URL.

Never commit `.env` files or real secrets.

## 14. Limitations and future work

- EVTX support is optional and not implemented in this phase.
- Uploaded logs are batch imports, not live Windows event forwarding.
- Detection is rule-based and does not provide machine-learning or external threat intelligence.
- Frontend report downloads require a valid backend JWT.
- Future improvements can add EVTX parsing, fine-grained RBAC, Elasticsearch/OpenSearch storage and real SIEM integrations.
