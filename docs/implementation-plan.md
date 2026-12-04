# SecureWatch Implementation Plan

## Phase 1 status

Phase 1 establishes the architecture and database relationships. No runtime behavior is claimed
complete until the relevant phase tests pass.

## Data flow

```mermaid
sequenceDiagram
    participant Analyst
    participant React
    participant FastAPI
    participant Parser
    participant Detector
    participant PostgreSQL

    Analyst->>React: Upload CSV or JSON
    React->>FastAPI: POST /api/uploads + JWT
    FastAPI->>Parser: Validate and normalize file
    Parser->>PostgreSQL: Begin transaction
    Parser->>PostgreSQL: Create import + normalized events
    Parser->>Detector: Analyze normalized events
    Detector->>PostgreSQL: Create alerts and evidence
    PostgreSQL-->>FastAPI: Commit result
    FastAPI-->>React: Import and alert counts
    React-->>Analyst: Success/error notification
```

## API map

| Area | Protected operations |
|---|---|
| Authentication | Register, login, current-user lookup |
| Dashboard | Summary, event trends and severity distribution |
| Uploads | Create import, list imports, inspect import |
| Events | Paginated search/filter and event detail |
| Detection | Run detection and list rule definitions |
| Alerts | List/detail, status update and analyst notes |
| Incidents | Create, list/detail, update, and add notes |
| Reports | Summary, CSV export and PDF export |
| Settings | Read profile/settings, update thresholds and trusted IPs |

## Database migration order

1. Create `users`.
2. Create `imports`.
3. Create `security_events`.
4. Create `alerts`.
5. Create `incidents`.
6. Create `audit_logs`.
7. Add indexes and foreign-key constraints.
8. Add a small synthetic seed dataset only for local development.

The production migration must not seed demo users or credentials unless explicitly configured
for a disposable environment.

## Validation and test strategy

Backend tests use SQLite locally and PostgreSQL-compatible SQLAlchemy patterns where practical.
Frontend tests use Vitest and React Testing Library. Cloud verification uses an HTTP health check
and a real database connection test.

Phase 1 validation:

- Architecture and relationship documents exist.
- Folder plan matches implementation boundaries.
- Database entity names and foreign keys are agreed.
- Detection rules and severity meanings are documented.
- No implementation phase is marked complete until its tests run.

## Interview talking points

- FastAPI separates routers, schemas, models and services so HTTP and security logic are maintainable.
- SQLAlchemy transactions keep import, event and alert writes consistent.
- Duplicate imports are prevented with a SHA-256 file hash.
- Missing IP values are handled without guessing and account-based rules avoid false assumptions.
- Private IP addresses are not automatically malicious.
- Alert evidence is stored as JSON containing matched event identifiers and rule explanation.
- JWT authentication and role checks protect sensitive operations.
- The application is honest about analyzing uploaded evidence, not providing live endpoint monitoring.
