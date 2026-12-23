# Sentinel — AI-Powered Identity Threat Detection Platform

Sentinel ingests structured authentication events, evaluates them with deterministic rules and explainable risk scoring, and correlates suspicious activity into incidents with alerts available to analysts through the API.

Task 010A provides on-demand behavioural features from scoped authentication histories. The local developer utility shows the schema and fictional vectors using `python -m services.intelligence schema` and `python -m services.intelligence demo`. See the [feature schema](docs/BEHAVIOURAL_FEATURE_SCHEMA.md) and [verification handover](docs/010A_FEATURE_ENGINEERING_HANDOVER.md).

Task 010B provides rebuildable account profiles with eligibility, baseline maturity and historical activity statistics. Run `python -m services.intelligence profile-demo` for fictional examples. [Profile schema](docs/BEHAVIOURAL_PROFILE_SCHEMA.md) · [Verification handover](docs/010B_BEHAVIOURAL_PROFILES_HANDOVER.md)

Task 010C provides internal statistical comparisons for unusual UTC hours and high authentication activity. Run `python -m services.intelligence statistical-demo` for fictional findings and abstentions. [Statistical schema](docs/STATISTICAL_ANOMALY_SCHEMA.md) · [Verification handover](docs/010C_STATISTICAL_ANOMALY_HANDOVER.md)

## Engineering Collaboration

- **Person A (Daneesh):** Threat Detection Engine, Risk Scoring, Incident Correlation, Attack Simulator.
- **Person B (Tanish):** Backend Application Architecture, Persistent Storage, REST APIs, Detection Adapter, RBAC Security, System Integration.

---

## Architecture & Technology Stack

- **Backend Framework:** FastAPI + Starlette (ASGI)
- **Database & Persistence:** SQLAlchemy 2.0 ORM with SQLite for local development; PostgreSQL 16.16 verified locally with the optional driver
- **Authentication & RBAC:** PyJWT (HS256) + Salted Bcrypt
- **Data Validation:** Pydantic v2 (Strict Schema Contracts)
- **Testing:** Pytest; run the full suite using the pinned development dependencies

---

## Windows PowerShell development setup

From the repository root, use Python 3.14 and the project virtual environment:

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt -c constraints.lock
.\.venv\Scripts\python.exe -m pip check
```

For a local SQLite instance, copy the example configuration, keep `ENVIRONMENT=development` and `DATABASE_URL=sqlite:///./sentinel.db`, and replace the intentionally invalid `SECRET_KEY` placeholder in `.env` with a stable, randomly generated value. Migrate the database before starting the API. Keep `.env` and `sentinel.db` outside version control.

```powershell
Copy-Item .env.example .env
$secret = .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
(Get-Content .env) -replace '^SECRET_KEY=.*$', "SECRET_KEY=$secret" | Set-Content .env
Remove-Variable secret
$env:DEBUG = 'true' # Override a conflicting machine-level DEBUG value if present.
.\.venv\Scripts\python.exe -m backend.migrate upgrade --database-url sqlite:///./sentinel.db
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

The health endpoint is `http://127.0.0.1:8000/health`; interactive API documentation is at `/docs`. Use only synthetic authentication data and bind development servers to loopback. Before using protected endpoints, create the first administrator locally and provision a source-bound event producer as described in [Security operations](docs/SECURITY.md).

Run tests from the repository root with a writable pytest temporary directory:

```powershell
$env:DEBUG = 'true'
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp=.\sentinel-pytest
```

`requirements.txt` contains runtime packages; `requirements-dev.txt` adds test packages; `requirements-postgres.txt` adds the optional PostgreSQL driver. `constraints.lock` pins the resolved development environment. For PostgreSQL installation, use `-r requirements-postgres.txt -c constraints.lock`; this does not create or connect to a database.

---

## API Summary

- **Authentication (`/api/v1/auth`):** viewer-only public registration, login, profile, admin-only user listing and role management
- **Ingestion (`/api/v1/events` & root `/events`):** source-bound producer key required for all POST routes; protected event queries and filtering
- **Incidents (`/api/v1/incidents`):** List incidents, retrieve details with contributing event traces, update investigation status (`open`, `investigating`, `resolved`, `false_positive`)
- **Alerts (`/api/v1/alerts`):** Persisted security alerts with severity and acknowledgement, ordered by acknowledgement state then recency
- **Simulator (`/api/v1/simulator`):** admin-only `/generate`; API persistence also requires explicit development or testing enablement. The offline CLI needs no API credentials.

## Detection reevaluation

Future-dated events are accepted as pending. A local administrator can process
eligible events at the current UTC time, or supply an explicit aware ISO time
that is neither future-dated nor earlier than a persisted processing watermark:

```powershell
.\.venv\Scripts\python.exe -m backend.manage reevaluate-due
.\.venv\Scripts\python.exe -m backend.manage reevaluate-due --at 2026-11-15T12:00:00Z --namespace internal-synthetic --identity synthetic-user
```

The command is local and has no HTTP route. Late events automatically recompute
their scoped account. Incident and alert lists show current records by default;
`include_historical=true` includes superseded records. The supported original
database adoption path, transaction policy, and recovery limits are in
[database migrations and transactions](docs/DATABASE_MIGRATIONS_AND_TRANSACTIONS.md).

---

## Documentation Links

- [Offline authentication dataset schema](docs/ML_DATASET_SCHEMA.md)
- [Task 011A dataset handover and local commands](docs/011A_ML_DATASET_HANDOVER.md)
- [Offline Isolation Forest model and scoring schema](docs/ML_MODEL_SCHEMA.md)
- [Task 011B model handover and local commands](docs/011B_ISOLATION_FOREST_HANDOVER.md)
- [Offline model evaluation and calibration](docs/011C_MODEL_EVALUATION_HANDOVER.md)
- [Controlled detection effectiveness report](docs/ML_DETECTION_EFFECTIVENESS_REPORT.md)
- [Product specification](docs/PROJECT_SPEC.md)
- [Authentication telemetry architecture](docs/AUTHENTICATION_TELEMETRY_ARCHITECTURE.md)
- [Behavioural intelligence architecture](docs/BEHAVIOURAL_INTELLIGENCE_ARCHITECTURE.md)
- [Demonstration employee portal](docs/DEMO_APPLICATION_SPEC.md)
- [Development roadmap](docs/DEVELOPMENT_ROADMAP.md)
- [System Architecture & Schema Guide](docs/ARCHITECTURE.md)
- [Identity namespace migration and operations](docs/IDENTITY_NAMESPACE_MIGRATION.md)
- [Task 009B frontend handover](docs/009B_FRONTEND_HANDOVER.md)
- [Database Migrations and Transactions](docs/DATABASE_MIGRATIONS_AND_TRANSACTIONS.md)
- [Backend to Detection Engine Integration Contract](docs/BACKEND_DETECTION_INTEGRATION.md)
- [Final Handover Report](docs/HANDOVER_REPORT.md)
- [Authentication Event Contract v1](docs/EVENT_SCHEMA.md)
- [Implemented Ingestion API Contract](docs/API_CONTRACTS.md)
- [Offline Detection Pipeline](docs/DETECTION_PIPELINE.md)
- [Offline Incident Correlation](docs/INCIDENT_CORRELATION.md)
- [Deterministic Risk Scoring](docs/RISK_SCORING.md)
- [Authentication Attack Simulator](docs/ATTACK_SIMULATOR.md)

## Final backend integration review

See [review and verification](docs/FINAL_BACKEND_REVIEW.md) and the [complete API reference](docs/BACKEND_API_REFERENCE.md). Sentinel uses rule-based detection. The employee portal demonstrates genuine website authentication telemetry in an isolated environment.

## Authentication namespaces

Register a namespace and exact source alias before provisioning an event key.
Revision 0004 requires an approved provenance or quarantine plan for existing data.
Use the [namespace migration guide](docs/IDENTITY_NAMESPACE_MIGRATION.md) before upgrading
a populated database. Request limits and quotas apply across ingestion aliases.

## Employee authentication demonstration

The separate Django employee portal supports controlled provisioning, real sign-in, and a protected dashboard on localhost port 8001. See the [portal README](demo_apps/employee_portal/README.md) and [Task 009C handover](docs/009C_PORTAL_HANDOVER.md).

## Optional employee telemetry

Task 009E stores known employee authentication outcomes in a bounded portal outbox. An independent worker delivers the original v1 events, including an optional first-party browser identifier, to Sentinel. Use the [009E handover](docs/009E_RELIABLE_TELEMETRY_HANDOVER.md) to run the three processes against disposable databases and inspect the queue.

Task 009F covers browser sign-in, analyst investigation, delivery recovery and operational limits. See the [verification report](docs/009F_AUTHENTICATION_INTEGRATION_VERIFICATION.md), [operations runbook](docs/AUTHENTICATION_OPERATIONS_RUNBOOK.md) and [analyst frontend handover](docs/FRONTEND_AUTHENTICATION_TELEMETRY_HANDOVER.md).
