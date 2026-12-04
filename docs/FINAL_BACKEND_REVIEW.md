# Task 008F backend integration review

Review date: 2026-12-04. Branch: `feat/backend-integration`; starting HEAD
`d040aa0`. No staged changes, branch switch, commits, push or PR creation.
The existing database and untracked `burst.json` were preserved.

## Scope and findings

Reviewed the integration diff against main, application routing/configuration,
sessions, models, migrations 0001–0003, JWT/RBAC, producer credentials, ingestion,
coordination/reconciliation, alerts, CLI, simulator, and integration test fixtures.
The complete intended merge inventory is [BACKEND_MERGE_FILES.txt](BACKEND_MERGE_FILES.txt).
Most files in that list are already committed on this branch; they need no staging.
Excluded artifacts: `burst.json`, `sentinel.db`, `.venv`, `.env`, pytest output,
and temporary PostgreSQL files. None should be staged.

Verified defect fixed: registration allowed more than bcrypt's 72 UTF-8 byte
limit. Registration now rejects such input during validation; ASCII and multibyte
boundary regression cases cover both acceptance and rejection. The pre-existing
0003 SQL Boolean literal fix remains intentional and has its existing regression.

No remaining merge blockers identified for a development backend integration.
Non-blocking limitations requiring attention before external telemetry deployment:

- No request rate limiting, body-size limit, background retry worker, deployment
  hardening, immutable audit store, or bounded full-history reconciliation.
- CORS allows all origins with credentials. Deployment must review origin policy.
- Alert `acknowledged_by` can be supplied by an analyst; audit actor is authoritative.
- Alert ordering actually uses acknowledgement state then recency, not severity.
- Simulator malformed reference times/counts may produce server errors; use valid
  synthetic inputs. No live agent or website telemetry connector is implemented.
- Schema startup checks cover revision, columns and critical indexes, not every
  default/type/constraint or index predicate. They are not a complete drift audit.
- Public registration is intentionally viewer-only. There is no account deletion
  or deactivation endpoint. Local administration assumes trusted OS access.
- Canonical ingestion parses JSON manually, so OpenAPI omits its request schema;
  root event aliases are hidden. Runtime errors extend the OpenAPI response list.

## Verification

Default tests explicitly unset `SENTINEL_POSTGRES_TEST_URL`. Before the password
fix: 377 passed, 7 skipped, 0 failed, 7 warnings, 77.70 seconds. The seven skips
are opt-in PostgreSQL cases. Final result: 381 passed, 7 skipped, 0 failed,
7 warnings in 70.62 seconds. Four additional passes cover password boundaries.
Warnings concern Starlette
httpx/422 deprecations and an intentional SQLAlchemy duplicate-identity test.
`pip check` passed. No lint/static-analysis framework is configured in the repo.

PostgreSQL fixtures were reviewed and unchanged in Task 008F. They skip without
explicit configuration and require PostgreSQL on loopback port 55439 with database
`sentinel_task008e_test` before truncation/DDL. They never fall back to SQLite.
The default E2E fixture uses isolated SQLite; opting into PostgreSQL deliberately
changes that fixture. Do not point that URL at any valuable database. The targeted
fixture clears rows before cases; the external disposable cluster lifecycle is
the operator's responsibility. Task 008E-PG stopped and removed its cluster.

Previously executed PostgreSQL evidence: PostgreSQL 16.16, 13 cases passed
(7 targeted cases and 6 API scenarios); fresh migration and separate seeded
0002→0003 migration passed. This was not rerun in Task 008F. Those tests do not
establish native PostgreSQL UUID support (IDs are strings), complete schema drift
detection, sustained lock performance, a CLI bootstrap-to-acknowledgement single
workflow, concurrent final-admin removal (no removal API), or every failure point.
The bootstrap race uses service logic rather than the CLI. These are coverage
limits, not claims of production readiness.

## Portable setup and verification

Use Python 3.14 and commands from the repository root. Existing setup, security
and migration guides describe `.env`, a stable generated signing key, bootstrap,
source-bound producer key provisioning, rotation/revocation and recovery.
PostgreSQL URL format is `postgresql+psycopg2://user:password@localhost:5432/database`;
store actual credentials outside Git. Configure `DATABASE_URL` before migrations
and CLI operations. SQLite uses `sqlite:///./<new-local-database>.db`.
Back up and validate an original unversioned database before `adopt-original`;
only empty databases or supported revisions/original schema can be upgraded.
Manual intermediate schemas, automatic downgrades, and cross-database data
transfer are unsupported. Never run review commands against an existing database.

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt -c constraints.lock
Remove-Item Env:SENTINEL_POSTGRES_TEST_URL -ErrorAction SilentlyContinue
$env:DEBUG = 'true'
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp=.\sentinel-pytest\task008f-final
.\.venv\Scripts\python.exe -m pip check
git diff --check
```

Opt-in PostgreSQL verification requires a fresh disposable cluster bound only
to loopback at port 55439. With PostgreSQL `bin` on PATH, an unused temp directory,
and valid test signing settings configured:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-postgres.txt -c constraints.lock
$pgTestData = Join-Path $env:TEMP 'sentinel-pg-review-disposable'
initdb -D $pgTestData -U sentinel_test --auth=trust --encoding=UTF8
pg_ctl -D $pgTestData -l "$pgTestData.log" -o '-p 55439 -h 127.0.0.1' start
createdb -h 127.0.0.1 -p 55439 -U sentinel_test sentinel_task008e_test
$env:ENVIRONMENT = 'testing'
$env:DEBUG = 'true'
$env:SECRET_KEY = 'test-only-sentinel-jwt-signing-key-for-isolated-automated-tests-2026'
$env:SENTINEL_POSTGRES_TEST_URL = 'postgresql+psycopg2://sentinel_test@127.0.0.1:55439/sentinel_task008e_test'
$env:DATABASE_URL = $env:SENTINEL_POSTGRES_TEST_URL
.\.venv\Scripts\python.exe -m backend.migrate upgrade --database-url $env:SENTINEL_POSTGRES_TEST_URL
.\.venv\Scripts\python.exe -m pytest tests/backend/test_postgres_verification.py tests/backend/test_e2e_integration.py -q -k 'not performance'
pg_ctl -D $pgTestData stop
```

This excludes the SQLite in-memory performance threshold. Dispose only of the
cluster you created after stopping it; these commands do not remove files.
See [API reference](BACKEND_API_REFERENCE.md) for routes, roles, request/response
schemas and errors, and [ingestion contract](API_CONTRACTS.md) for strict JSON
examples. Alerts are database records, with no email/webhook delivery implemented.

## Suggested review submission

Commit: `fix: finalize backend integration validation and documentation`

PR title: `Integrate and harden the Sentinel rule-based backend`

PR description: Integrates FastAPI authentication, source-bound producer ingestion,
rule-based detection, persistent incident reconciliation and analyst alert handling.
Adds reviewed Alembic migrations, database coordination and replay/recovery tests.
Documents API contracts, operations and explicit PostgreSQL verification limits.
Default regression and dependency/diff checks are recorded in the Task 008F report;
PostgreSQL 16.16 verification is prior Task 008E-PG evidence. No production
readiness claim. Review migration adoption and documented limitations before merge.

Recommended next task: design and validate one synthetic-to-real authentication
telemetry adapter, with source credential handling, stable event IDs, retry policy,
privacy boundaries and rate limits, before implementing a live connector.
