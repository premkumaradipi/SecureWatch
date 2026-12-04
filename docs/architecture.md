# SecureWatch Architecture

This as-built view reflects the repository implementation: React/Vite in the browser, FastAPI APIs, SQLAlchemy persistence, and rule-based analysis of uploaded CSV/JSON event records. SQLite is the local default; PostgreSQL/Supabase can be selected with `DATABASE_URL`. SecureWatch does not collect live Windows telemetry.

## Application Architecture

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
~~~mermaid
flowchart TD
    subgraph Client["Client Layer"]
        Browser["Web browser"]
        ReactApp["React 18 and Vite"]
        Axios["Axios API client"]
    end
    subgraph ApiLayer["FastAPI Service Layer"]
        Api["FastAPI REST API"]
        Auth["JWT authentication"]
        Parser["CSV and JSON parser"]
        Detector["Python detection engine"]
        Reports["CSV and PDF report service"]
    end
    subgraph DataLayer["Persistence Layer"]
        ORM["SQLAlchemy ORM"]
        Database[("SQLite local or PostgreSQL")]
    end
    subgraph Hosting["Hosting Providers"]
        Render["Render frontend and API hosting"]
        Supabase["Supabase PostgreSQL hosting"]
    end

    Browser --> ReactApp
    ReactApp --> Axios
    Axios -->|"HTTPS JSON and bearer token"| Api
    Api --> Auth
    Api --> Parser
    Api --> Detector
    Api --> Reports
    Auth --> ORM
    Parser --> ORM
    Detector --> ORM
    Reports --> ORM
    ORM -->|"queries and transactions"| Database
    Render -->|"serves frontend and API"| ReactApp
    Render --> Api
    Supabase -->|"hosts production database"| Database
~~~

### Technology Stack Summary

| Layer | Technology | Version | Purpose |
|---|---|---:|---|
| Frontend | React | 18.3.1 | SOC pages and interactive workflows |
| Frontend | Vite | 6.0.7 | Development server and static production build |
| Frontend | Tailwind CSS | 3.4.17 | Utility styling |
| Frontend | Recharts | 2.15.0 | Dashboard and analytics charts |
| Frontend | Axios | 1.7.9 | Authenticated API requests |
| Frontend | React Router | 7.1.1 | Client-side navigation |
| Backend | FastAPI | 0.135.4 | REST endpoints and OpenAPI docs |
| Backend | Pydantic | 2.10.4 | API validation and schemas |
| Backend | SQLAlchemy | 2.0.36 | ORM and database access |
| Backend | PyJWT | 2.15.1 | JWT signing and validation |
| Backend | Argon2 | argon2-cffi 23.1.0 | Password hashing |
| Backend | Pandas | 2.2.3 | Available for data analysis tasks |
| Backend | ReportLab | 4.2.5 | PDF report output |
| Data | SQLite | Local default | Local development database |
| Data | PostgreSQL | Configurable | Hosted database option, including Supabase |
| Hosting | Render | Configured | Static frontend and backend service deployment |

### Data Storage & External Services

The backend defaults to a SQLite file at `backend/securewatch.db`; a PostgreSQL connection can be supplied through `DATABASE_URL` and is normalized to the Psycopg SQLAlchemy dialect. Supabase is a supported PostgreSQL hosting target, not a required external API. Render configuration describes the frontend and backend deployment. No cache, queue, external threat-intelligence service, or live Windows event collector is used.

### Key Architectural Decisions

- React sends JWT bearer tokens through a centralized Axios client; password hashes and signing secrets remain backend-side.
- Upload handling normalizes common event fields while preserving original records as JSON evidence.
- Detection rules create reviewable indicators, not confirmed-attack verdicts; missing IPs and private/reserved ranges are not inferred to be malicious.

## Component Relationships

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
~~~mermaid
flowchart LR
    subgraph Presentation["Presentation Layer"]
        cLogin["Login and route guard"]
        cOps["Dashboard events uploads alerts incidents"]
        cReportsUI["Analytics reports and settings"]
        cAxios["Axios client"]
    end
    subgraph Http["HTTP and Authentication"]
        cAuthRoutes["Authentication routes"]
        cDataRoutes["Upload event and detection routes"]
        cOpsRoutes["Dashboard alert and incident routes"]
        cReportRoutes["Report and settings routes"]
        cJwt["JWT and admin dependencies"]
    end
    subgraph Processing["Processing Layer"]
        cParser["CSV and JSON parser"]
        cDetector["Rule-based detection"]
        cReportService["CSV and PDF generator"]
    end
    subgraph Persistence["Persistence Layer"]
        cDbSession["SQLAlchemy session"]
        cModels["SQLAlchemy models"]
        cStore[("SQLite or PostgreSQL")]
    end

    cLogin --> cAxios
    cOps --> cAxios
    cReportsUI --> cAxios
    cAxios -->|"authenticated HTTP requests"| cAuthRoutes
    cAxios --> cDataRoutes
    cAxios --> cOpsRoutes
    cAxios --> cReportRoutes
    cAuthRoutes --> cJwt
    cDataRoutes --> cParser
    cDataRoutes --> cDetector
    cReportRoutes --> cReportService
    cParser --> cDbSession
    cDetector --> cDbSession
    cReportService --> cDbSession
    cAuthRoutes --> cDbSession
    cOpsRoutes --> cDbSession
    cReportRoutes --> cDbSession
    cDbSession --> cModels
    cModels --> cStore
    cJwt -.->|"protects private routes"| cDataRoutes
    cJwt -.->|"protects private routes"| cOpsRoutes
    cJwt -.->|"admin checks"| cReportRoutes
~~~

### Component Inventory

| Component | Layer | Type | Responsibility |
|---|---|---|---|
| `App.jsx` login and route guard | Presentation | React component | Login/register, protected shell, navigation |
| Dashboard, events, uploads, alerts, incidents pages | Presentation | React page components | Display backend data and submit analyst actions |
| Analytics, reports, settings pages | Presentation | React page components | Charts, downloads, profile and detection configuration |
| `api.js` | Presentation | Axios client | Adds bearer token and centralizes unauthorized handling |
| `routers/auth.py` | HTTP | FastAPI router | Registration, login, profile and password change |
| `routers/uploads.py` | HTTP | FastAPI router | Upload validation, event persistence and detection trigger |
| `routers/events.py` | HTTP | FastAPI router | Event search, filters, pagination and details |
| `routers/detection.py` | HTTP | FastAPI router | Rule listing and manual analysis |
| `routers/dashboard.py` | HTTP | FastAPI router | Summary, event trends and severity distribution |
| `routers/alerts.py` | HTTP | FastAPI router | Alert search, status changes and investigation notes |
| `routers/incidents.py` | HTTP | FastAPI router | Incident lifecycle, notes and status history |
| `routers/reports.py` | HTTP | FastAPI router | Report summary and CSV/PDF downloads |
| `routers/settings.py` | HTTP | FastAPI router | Analyst settings and admin-only rule/IP updates |
| `utils/security.py` | Cross-cutting | Authentication dependency | Argon2, JWT, current-user and administrator checks |
| `services/log_parser.py` | Processing | Parser | CSV/JSON parsing, Event ID validation and normalization |
| `services/threat_detector.py` | Processing | Rule engine | Failed-login, repeated, account, sequence and trusted-IP checks |
| `services/report_service.py` | Processing | Report service | Database summary and CSV/PDF generation |
| `database.py` and `models/` | Persistence | SQLAlchemy | Sessions, table mappings and relationships |

## Data Flow

1. An authenticated analyst selects a CSV or JSON file in the React upload page.
2. The upload route enforces file type/size checks and rejects a repeated SHA-256 file hash.
3. The parser normalizes Event IDs 4624/4625, timestamps, usernames and optional source IPs.
4. The backend persists import/event data, runs the detection rules, stores alert evidence, then commits the transaction.
5. The frontend reads dashboard, event, alert, incident, settings, and report APIs using JWT-protected requests.

## Database Relationships

| Relationship | Meaning |
|---|---|
| `users` to `imports` | One analyst can upload many imports |
| `imports` to `security_events` | One import contains many normalized events |
| `alerts` to `incidents` | One alert can have one incident |
| `users` to `incidents` | An incident can be assigned to an analyst |
| `incidents` to `incident_history` | Status transitions are recorded as history entries |
| `users` to `audit_logs` | Sensitive analyst actions are attributed to a user |
| `settings` | Stores detection thresholds and trusted IP configuration |

## Detection Defaults and Synthetic Traces

Defaults in `services/threat_detector.py` are five failures within five minutes for repeated-IP/account rules and a 30-minute success-after-failure window. Each 4625 also creates a Low-severity failed-login alert. The checked-in synthetic test files demonstrate normal success, an isolated failure, five repeated failures, success after failures, and repeated account failures with no IP.

See [Synthetic test traces](../backend/test_traces/README.md) and [Sample run transcripts](sample-run-transcripts.md). All records are fabricated examples, not real host data.

## Implementation Notes

- The current source keeps page components together in `frontend/src/App.jsx`; diagrams group them by responsibility, not separate files.
- An initial Alembic revision is included and the container runs migrations before startup. SQLAlchemy metadata creation remains enabled as a local-development fallback.
- The default development JWT secret is intentionally insecure and must be replaced with a strong environment secret before deployment.
