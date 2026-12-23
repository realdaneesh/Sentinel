# Sentinel System Architecture & Integration Guide

**Platform:** Sentinel — AI-Powered Identity Threat Detection Platform  
**Authors:** Person A (Daneesh — Detection Engine) & Person B (Tanish — Backend Integration)  
**Version:** 1.0.0  

---

## 1. System Overview

Sentinel ingests structured authentication events, evaluates them using deterministic rules and heuristic risk scoring, and makes correlated incidents and persisted alerts available through protected REST APIs.

An internal on-demand path projects canonical authentication rows for one scoped account into `services.intelligence`. The read-only history adapter uses the account and event timestamp index. The feature extractor runs independently from the API and live detection pipeline. See the [behavioural feature schema](BEHAVIOURAL_FEATURE_SCHEMA.md).

Historical profiling projects an account and its authentication history in one database statement, then evaluates the immutable in-memory snapshot at an explicit UTC boundary. Reusable snapshots avoid repeated reads during local replay. The profile path has no persistent derived state, writer locks or live ingestion hooks. [Behavioural profile schema](BEHAVIOURAL_PROFILE_SCHEMA.md)

The internal statistical service loads a target and scoped history in one statement, then derives compatible features, profile and reference intervals from that snapshot. It returns versioned evidence and explanations on demand. Statistical evaluation is independent of live rules, scoring and incident processing. [Statistical anomaly schema](STATISTICAL_ANOMALY_SCHEMA.md)

```mermaid
flowchart TD
    Client["Client / Auth Producer / Simulator"]
    
    subgraph REST_API["FastAPI REST Application (/api/v1)"]
        AuthRouter["/auth (JWT, Register, Login)"]
        EventRouter["/events & /events/login"]
        IncidentRouter["/incidents (RBAC Protected)"]
        AlertRouter["/alerts (RBAC Protected)"]
        SimRouter["/simulator/generate"]
    end
    
    subgraph Core_Services["Backend Services Layer"]
        AuthService["AuthService (Bcrypt, JWT HS256)"]
        EventService["EventService (Deduplication, Conflict Check)"]
        IncidentService["IncidentService (Lifecycle, Filtering)"]
        AlertService["AlertService (Priority, Deduplication)"]
        AuditService["AuditService (Transactional Audit Records)"]
        Adapter["DetectionAdapter (Historical Fetch & Dispatch)"]
    end
    
    subgraph Detection_Engine["Daneesh's Detection Engine (services.detection)"]
        Rules["rules.py (Burst & Novelty Detection)"]
        Scorer["risk_scoring.py (Explainable Weights)"]
        Correlation["incident_correlation.py (Episode Correlation)"]
    end
    
    subgraph Database["Persistence Layer (SQLAlchemy 2.0)"]
        DB[(SQLite / PostgreSQL)]
    end
    
    Client --> EventRouter
    Client --> AuthRouter
    Client --> IncidentRouter
    Client --> AlertRouter
    
    AuthRouter --> AuthService
    EventRouter --> EventService
    IncidentRouter --> IncidentService
    AlertRouter --> AlertService
    
    EventService --> DB
    EventService --> Adapter
    Adapter --> Rules
    Adapter --> Scorer
    Adapter --> Correlation
    Adapter --> DB
    
    IncidentService --> DB
    IncidentService --> AuditService
    AlertService --> DB
    AlertService --> AuditService
    AuditService --> DB
```

---

## 2. Database Schema & Models

The relational schema is implemented with SQLAlchemy 2.0 ORM:

1. **`users`**:
   - `id`: Primary key (`usr-...`)
   - `username`: String(64), unique, indexed
   - `email`: String(255), unique, nullable
   - `password_hash`: String(255) (Bcrypt salted hash)
   - `role`: String(32) (`admin`, `analyst`, `viewer`)
   - `account_status`: String(32) (`active`, `suspended`, `disabled`)
   - `created_at`, `updated_at`: UTC timestamps

2. **`login_events`**:
   - `event_id`: Primary key (1–128 chars)
   - `user_id`: String(256), indexed
   - `timestamp`: DateTime (UTC timezone-aware), indexed
   - `event_type`: String(32) (`LOGIN_SUCCESS`, `LOGIN_FAILURE`)
   - `source`: String(64)
   - `ip_address`: String(45), nullable, indexed
   - `device_id`: String(256), nullable, indexed
   - `failure_reason`: String(256), nullable
   - `payload_hash`: String(64) (SHA-256 canonical hash for conflict checking)
   - `raw_payload`: JSON
   - `detection_status`: String(32) (`pending`, `evaluated`, `failed`)
   - `detection_result`: JSON (structured detection envelope)
   - Compound indexes: `(user_id, timestamp)`, `(user_id, event_type, timestamp)`

3. **`incidents`**:
   - `incident_id`: Stable database primary key (`inc-` plus random UUID hex)
   - `title`, `description`: Text
   - `user_id`: String(256), indexed
   - `incident_type`: String(128)
   - `risk_score`: Integer (0–100)
   - `severity`: String(32) (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
   - `status`: String(32) (`open`, `investigating`, `resolved`, `false_positive`)
   - `start_time`, `end_time`: DateTime (UTC aware)
   - `signals`, `explanations`: JSON arrays
   - `scorer_version`: String(32)
   - Task 008C: stable `incident_id` distinct from offline `evidence_fingerprint`;
     `is_current`, `superseded_by_id`, `split_from_id`, and JSON `evidence_history`
   - Relationship: `events` (via `incident_events`), `alerts` (cascade delete)

4. **`incident_events`** (Junction Table):
   - `incident_id`: Foreign key $\to$ `incidents.incident_id`
   - `event_id`: Foreign key $\to$ `login_events.event_id`

5. **`alerts`**:
   - `alert_id`: Primary key (`alt-...`)
   - `incident_id`: Foreign key $\to$ `incidents.incident_id`
   - `alert_type`, `severity`: String
   - `message`: Text
   - `is_acknowledged`: Boolean, indexed
   - Task 008C: `is_current` distinguishes active from historical alerts
   - `acknowledged_by`: String, nullable
   - `acknowledged_at`: DateTime, nullable

6. **`audit_logs`**:
   - `id`: Integer primary key (autoincrement)
   - `actor`: String(256), indexed
   - `action`: String(128)
   - `resource_type`, `resource_id`: String
   - `timestamp`: DateTime (UTC)
   - `details`: JSON

7. **`event_producers`** (Task 008B): source-bound producer ID, name, SHA-256 key
   digest, active flag, and creation/revocation timestamps. Existing installations
   need a table migration; see [SECURITY.md](SECURITY.md).

8. **`identity_processing_states`** (Task 009B): internal `account_id` primary key,
   monotonic `evaluated_through` timestamp, and lock version for serialized
   reconciliation and analyst writes.

9. **`administrator_guards`** (Task 008D): singleton guard row for bootstrap
   and active-administrator role invariants.

---

## 3. REST API Endpoint Reference

### Authentication (`/api/v1/auth`)
| Method | Path | Auth / Role | Description |
|---|---|---|---|
| `POST` | `/api/v1/auth/register` | Public | Register viewer account only |
| `POST` | `/api/v1/auth/login` | Public | Obtain Bearer JWT token |
| `GET` | `/api/v1/auth/me` | Bearer Token | View current user profile |
| `GET` | `/api/v1/auth/users` | `admin` | List registered users |
| `PATCH` | `/api/v1/auth/users/{user_id}/role` | `admin` | Change role with a database-backed final-admin guard |

### Ingestion & Events (`/api/v1/events` and root `/events`)
| Method | Path | Auth / Role | Description |
|---|---|---|---|
| `POST` | `/events` & `/api/v1/events` | Source-bound producer key | Canonical v1 ingestion with strict idempotency |
| `POST` | `/api/v1/events/login` | Source-bound producer key | Convenience login ingestion format |
| `GET` | `/api/v1/events` | `viewer`+ | List events with filtering & pagination |
| `GET` | `/api/v1/events/{id}` | `viewer`+ | Retrieve event by ID |

### Incident Management (`/api/v1/incidents`)
| Method | Path | Auth / Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/incidents` | `viewer`+ | Query incidents (filters: `severity`, `user_id`, `status`, `min_risk_score`) |
| `GET` | `/api/v1/incidents/{id}` | `viewer`+ | Incident detail with contributing event trace |
| `PATCH`| `/api/v1/incidents/{id}` | `analyst`, `admin` | Update investigation status & notes |

### Alert Management (`/api/v1/alerts`)
| Method | Path | Auth / Role | Description |
|---|---|---|---|
| `GET` | `/api/v1/alerts` | `viewer`+ | List alerts ordered by acknowledgement state then recency |
| `GET` | `/api/v1/alerts/{id}` | `viewer`+ | Alert detail with linked incident |
| `PATCH`| `/api/v1/alerts/{id}` | `analyst`, `admin` | Acknowledge alert |

### Simulator (`/api/v1/simulator`)
| Method | Path | Auth / Role | Description |
|---|---|---|---|
| `POST` | `/api/v1/simulator/generate` | `admin` JWT | Generate synthetic scenarios; persistence requires explicit nonproduction enablement |

---

## 4. Setup & Running Instructions

### Prerequisites
- Python 3.14 is the documented development environment.
- See [setup and dependency files](../README.md#windows-powershell-development-setup) for runtime, test and optional PostgreSQL requirements.

### Environment Configuration
Copy `.env.example` to `.env`:
```bash
cp .env.example .env
```
Default configuration uses local SQLite:
```env
DATABASE_URL=sqlite:///./sentinel.db
```

`SECRET_KEY` has no usable default. Generate a stable random value and store it
outside version control. Bootstrap, producer keys, required headers, and simulator
controls are documented in [SECURITY.md](SECURITY.md). PostgreSQL migrations and
selected scenarios were verified in a disposable PostgreSQL 16.16 cluster. See the
[review](FINAL_BACKEND_REVIEW.md) for coverage and deployment limits. Replace the
invalid example signing-key placeholder before starting Sentinel.

Task 008C adds incident and alert columns. Task 008D adds versioned Alembic
migrations and persistent coordination tables. Existing original backend databases
require validated adoption; `create_all` is only for isolated tests and never
upgrades an existing schema. See
[database migrations and transactions](DATABASE_MIGRATIONS_AND_TRANSACTIONS.md).
Use the local `python -m backend.manage reevaluate-due` command for due events.
Incident and alert list APIs default to current records and support
`include_historical=true`; details remain retrievable by persistent ID.

### Running the API Server
Start the development server with Uvicorn:
```bash
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```
- Interactive API documentation (Swagger UI): `http://localhost:8000/docs`
- ReDoc documentation: `http://localhost:8000/redoc`

### Running Tests
Execute the full test suite (Person A + Person B):
```bash
python -m pytest -q
```

---

## 5. Measured Performance & Benchmarks

Historical benchmark using 30 sequential event ingestion requests with in-memory SQLite. Treat the figures as a smoke measurement. Production capacity and full-history scaling require separate tests.
- **Throughput:** ~134.3 events/second
- **Average Response Time:** ~7.45 ms/event (including payload validation, atomic database transaction, historical index lookup, detection rule execution, and response serialization).

---

## 6. Known Limitations & Future Work

1. **In-Process Synchronous Detection:** Currently, detection runs synchronously during event ingestion. For high-volume multi-tenant production systems exceeding thousands of events per second, an asynchronous message queue (e.g. RabbitMQ or Redis Streams) with an ordered worker consumer is recommended.
2. **Behavioral Baseline Longevity:** Novelty detection evaluates all historical successes for that user. In massive production databases with millions of rows per user, a rolling baseline summary table (e.g. `user_known_devices` and `user_known_ips`) would further optimize query overhead.


## Task 008F status

See FINAL_BACKEND_REVIEW.md for current verification and limitations and BACKEND_API_REFERENCE.md for actual routes and schemas. Detection is deterministic rules and heuristic scoring. No trained ML model, website connector or Windows monitoring agent is implemented. PostgreSQL 16.16 was verified in a disposable cluster in Task 008E-PG.

The [authentication telemetry architecture](AUTHENTICATION_TELEMETRY_ARCHITECTURE.md) records current cross-source identity findings and proposed live integrations. The [roadmap](DEVELOPMENT_ROADMAP.md) and [security gates](SECURITY.md#real-world-telemetry-gates-task-009a) describe when to connect an authentication source.

## Offline authentication datasets

Task 011A builds versioned numerical rows from fictional scoped authentication projections. A target's event time and controlled visibility determine which observations can feed the existing feature, profile and statistical calculations. The offline CLI separates numerical rows, lineage, independent labels and fitted preprocessing. It operates outside ingestion and detection. [Dataset schema](ML_DATASET_SCHEMA.md) · [Verification handover](011A_ML_DATASET_HANDOVER.md)

Task 011B validates those datasets and fits configurable base and statistical Isolation Forest experiments using frozen training-only preprocessing. The standalone tool writes and verifies local model artifacts and emits continuous scores with evidence availability. Training and scoring use optional Python dependencies confined to the offline tooling. [Model schema](ML_MODEL_SCHEMA.md) · [Model handover](011B_ISOLATION_FOREST_HANDOVER.md)

Task 011C loads only the frozen artifacts for independent evaluation, publishes a validation-derived plan and reads its approved fingerprint before test scoring. It replays existing rule and statistical functions offline and publishes detailed local reports under an ignored artifact root. The measured evidence supports shadow-only work in Task 012. [Evaluation schema](ML_EVALUATION_SCHEMA.md) · [Integration readiness](HYBRID_DETECTION_READINESS.md)

## Task 009B identity and admission

Revision `0004` adds an operator-managed namespace registry, unique source aliases and
one monitored account per exact external ID within each namespace. Events and incidents
reference that account. Events retain verified producer attribution when available and
use an account/time index for detection history. Reconciliation, locks and watermarks
use the internal account ID. The detector receives only one account’s history while
existing offline rule and fingerprint semantics stay compatible. Alerts inherit the
account context from their incident. Archived mixed evidence has no single namespace.
Operator permissions still span the installation.

Body limits guard canonical and convenience ingestion. Database-backed quotas share one
counter per producer across aliases and workers. See the
[namespace migration guide](IDENTITY_NAMESPACE_MIGRATION.md) and the
[frontend handover](009B_FRONTEND_HANDOVER.md).
