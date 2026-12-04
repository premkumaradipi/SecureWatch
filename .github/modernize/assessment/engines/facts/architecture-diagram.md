# Architecture Diagram

This diagram summarizes the checked-in SecureWatch implementation. The application analyzes uploaded CSV/JSON Windows Security events; it is not a live endpoint monitoring agent.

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
| Frontend | React | 18.3.1 | SOC pages and analyst workflows |
| Frontend | Vite | 6.0.7 | Development and production bundle |
| Frontend | Tailwind CSS | 3.4.17 | Styling |
| Frontend | Recharts | 2.15.0 | Charts |
| Frontend | Axios | 1.7.9 | API client |
| Backend | FastAPI | 0.115.6 | REST API and OpenAPI |
| Backend | SQLAlchemy | 2.0.36 | ORM and persistence |
| Backend | Pydantic | 2.10.4 | Validation and API schemas |
| Backend | python-jose | 3.3.0 | JWT |
| Backend | argon2-cffi | 23.1.0 | Password hashing |
| Data | SQLite or PostgreSQL | Configurable | Local or hosted persistence |
| Hosting | Render and Supabase | Hosted services | App hosting and PostgreSQL option |

### Data Storage & External Services

SQLite is the default local database. PostgreSQL can be selected through `DATABASE_URL`; Supabase is the intended hosted PostgreSQL option. Render is configured for frontend/backend deployment. The application has no cache, broker, live Windows collector, or threat-intelligence API.

### Key Architectural Decisions

- Bearer-token authentication is centralized in the Axios client and enforced on private API routes.
- Raw event fields are retained as JSON alongside normalized columns to support investigation.
- Rule matches are analyst indicators only; private/reserved and absent IP addresses are not treated as malicious by default.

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
| `App.jsx` and route guard | Presentation | React components | Login, navigation and protected views |
| Dashboard/event/upload/alert/incident pages | Presentation | React page components | Display data and analyst actions |
| Analytics/report/settings pages | Presentation | React page components | Visual analytics, exports and configuration |
| `api.js` | Presentation | Axios client | JWT attachment and unauthorized handling |
| Authentication router | HTTP | FastAPI router | Registration, login, profile and password change |
| Upload/event/detection routers | HTTP | FastAPI routers | Import, query, filter and run rules |
| Dashboard/alert/incident routers | HTTP | FastAPI routers | Summaries, alert workflow and incident lifecycle |
| Report/settings routers | HTTP | FastAPI routers | Export summaries and manage configuration |
| `utils/security.py` | Cross-cutting | Authentication dependency | Argon2, JWT and authorization checks |
| `services/log_parser.py` | Processing | Parser | CSV/JSON decoding and event normalization |
| `services/threat_detector.py` | Processing | Detection engine | Rule evaluation and evidence generation |
| `services/report_service.py` | Processing | Report service | CSV/PDF output from database data |
| `database.py` and `models/` | Persistence | SQLAlchemy | Database sessions and table mappings |

This component view is mirrored in [docs/architecture.md](../../../../../docs/architecture.md).
