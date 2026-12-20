# Task 009F authentication integration verification

**Development recommendation:** Ready for development merge with documented limitations. **Production deployment remains unapproved.** See the [operations runbook](AUTHENTICATION_OPERATIONS_RUNBOOK.md) and [analyst frontend handover](FRONTEND_AUTHENTICATION_TELEMETRY_HANDOVER.md).

## Baseline and scope

The initial checkout was `feat/telemetry-integration` at `70738707556c9a6d6e82d0d9dc13d62bd9422e32`. Task 009E was committed independently. Initial status contained only untracked `burst.json`. The portal uses Django migration `employees.0002_telemetry_outbox`. Sentinel uses Alembic revision `0004` after the scoped-identity migration. Verification used separate disposable locally hosted portal/Sentinel databases, a source-bound producer in each fixture namespace, independently started workers, fictional employees and separate viewer, analyst and administrator identities. The HTTPS lab used a temporary CA, and the opt-in suite used its own loopback PostgreSQL 16 cluster.

Portal credential verification produces one eligible immutable v1 event in SQLite. The portal invokes no delivery transport during login. A separate worker claims the event with a fenced lease and sends its original payload. Sentinel validates the producer and namespace, accepts the event transactionally, then evaluates the scoped account. The authorized analyst APIs retrieve event results and incidents independently of the portal. Credential success is captured before Django finishes session establishment. Outbox confirmation is durable acceptance on Sentinel. Detection has its own processing state. [Architecture](AUTHENTICATION_TELEMETRY_ARCHITECTURE.md) · [V1 contract](EVENT_SCHEMA.md) · [009E design](009E_RELIABLE_TELEMETRY_HANDOVER.md)

## Browser and portal coverage

Native Chrome reached the protected dashboard using authorized localhost fiction, rejected an incorrect password and inactive credentials, and redirected a signed-out dashboard request to login. The dedicated lab's authorized event list returned the following sanitized sequence in time order:

| Chrome interaction | Outcome | Device group | Detection |
| --- | --- | --- | --- |
| First private context, valid password | Success | A | Evaluated |
| Same context after logout, incorrect password | Failure | A | Evaluated |
| Same context, inactive fictional employee | Failure | A | Evaluated |
| Same context, valid password again | Success | A | Evaluated |
| Same context after portal restart with stable keys | Success | A | Evaluated |
| Fresh private context after closing the first | Success | B | Evaluated |

Portal tests separately verified removing only the recognition cookie, generating replacements for malformed and expired cookies, session rotation, shared-browser behavior, and absence of the raw recognition value in the payload and error pages. Direct HTTPS requests verified cookie attributes and CSRF acceptance and rejection. No raw cookie value, password, JWT or producer credential is included in the evidence here.

The live HTTP flow compared the outbox payload with authorized API events by individual event ID, external UUID, UTC timestamp, event type, source, direct peer, device ID and generic failure reason. Unknown accounts, incomplete submissions, CSRF rejections, throttled attempts and disabled telemetry produced no outbox row. An inactive known account produced a monitored failure. Arbitrary forwarded fields could not override the directly observed IPv4 peer. A second listener verified legitimate IPv6 peer attribution.

## Detection verification matrix

Counts below describe the events exercising each check. Some checks share baseline events. The five-failure threshold uses the existing 15-minute rule and one successful observation establishes the default novelty baseline.

| ID | Authentication context and event count | Expected and actual result | Event score | Incident, alert, evidence | Status |
| --- | --- | --- | ---: | --- | --- |
| A | Two successful portal logins, same browser and peer | Recognized repeat has no novelty | 0 | 0 / 0 / 0 | Pass |
| B | One additional portal success, different browser | Unfamiliar device reason only | 20 | 0 / 0 / 0 | Pass |
| C | One additional portal success on direct `::1`, retaining the browser cookie from `127.0.0.1` | Unfamiliar IP reason only | 20 | 0 / 0 / 0 | Pass |
| D | Five consecutive failed credential checks | Threshold-crossing failure has burst evidence | 35 | 0 / 0 / 0 before success | Pass |
| E | Five failures plus new-browser success, prior successful history | Burst and device novelty combine | 55 | One HIGH at 55, one HIGH alert, six linked events, seven after late evidence | Pass |
| F | First known-employee success | Missing prior baseline gives no novelty | 0 | 0 / 0 / 0 | Pass |
| G | Two employees use the same browser | Same device ID, separate account histories | 0 for the second account | 0 / 0 / 0 | Pass |
| H | Same external UUID in two namespaces, second namespace receives a controlled canonical success | Different account IDs and no imported baseline or incident. Wrong source 403 and conflict 409 | 0 for alternate namespace | 0 / 0 / 0 in alternate namespace | Pass |
| I | Two real portal successes sent later-first | Original event time authoritative. Earlier arrival reconciles later novelty | 0 → 20 | 0 / 0 / 0 | Pass |
| J | One intentionally future-dated canonical test event | Durable pending event, null result, scoped recovery after due | None → 0 | 0 / 0 / 0 | Pass |

The separate unfamiliar-IP check and combined unfamiliar-device incident were exercised live. The combined unfamiliar-IP-and-device variant is covered by the existing detector suite. These signals describe observed novelty and support investigation.

## Analyst workflow, durability and lifecycle

Live operator verification covered JWT issuance and authenticated profile, authorized event/namespace reads, pagination and event-type filtering, risk explanations, incident detail, evidence, alert acknowledgement, disposition and role administration. The analyst received 403 for admin-only actions and the viewer received 403 for investigation mutations. Missing, invalid and expired JWTs returned 401. Producer keys failed to authorize operator reads and operator JWTs failed to authorize ingestion. Audit authorship was inspected in the disposable database because the server has no public audit-history endpoint.

The combined-authentication incident kept the original incident ID, `investigating` disposition and acknowledged alert after an exact replay and one late contributing failure. The evidence count increased from six to seven for the new evidence, with two original analyst audit actions and no duplicate alert. A changed replay received 409. The legacy archive policy is covered by migration/regression tests. Live investigation focused on a current scoped incident. [Namespace migration](IDENTITY_NAMESPACE_MIGRATION.md) · [Transaction policy](DATABASE_MIGRATIONS_AND_TRANSACTIONS.md)

The local relay withheld a 201 after Sentinel durably accepted the combined event. The worker left the row unconfirmed and later received 200 duplicate on the identical record. The event, detection result and incident evidence remained stable across that replay. Sentinel outage and worker restart preserved authentication and original event times. The worker also resumed an abandoned lease past the configured 60 seconds and confirmed it on attempt two. The deterministic portal suite verifies rejection of stale completion attempts.

One controlled event was accepted durably while fault injection forced detection to fail. The worker marked it delivered, the API exposed `failed` with a null result, and local `backend.manage reevaluate-due --namespace portal-lab --identity <external-id>` recovered it after normal detection resumed. The simulation for `pending` used a deliberately future-dated event.

The operator rotated a real disposable producer key while retaining its public producer ID. The worker using the old secret recorded `invalid_producer`. Requeue with the replacement key delivered the original event. The local installation-label mismatch produced `binding_mismatch`. Portal regression covers changed origin, namespace, source and public producer ID. V1 acknowledgements do not attest to installation labels or detect a cloned trusted installation.

The default limits are 1,000 active rows, 5,000 retained rows, 2,048 payload bytes, 1,536 binding bytes, 12 attempts, 86,400 seconds event age and delivered retention, 604,800 seconds dead-letter retention, and 60 seconds lease. The disposable eight-row saturation run preserved existing work and continued valid employee authentication with a sanitized warning for the new loss. Automated capacity tests cover active and total limits, concurrent writers, terminal transitions and approved retention cleanup. The SQLite limit describes logical row storage.

## Snapshots and operational boundaries

The backup rehearsal used SQLite's backup API and checked restored file integrity. A portal snapshot preserved accounts and unchanged payloads in pending, leased, delivered and dead-letter states. An older portal snapshot resumed the original binding against the newer Sentinel database and deduplicated restored work. The older Sentinel snapshot lacked later accepted events. A restore of such a Sentinel copy cannot by itself recover rows the portal already marked delivered. Keep separate backup and restore policy for the database files, producer registration and recognition keys. [Operations runbook](AUTHENTICATION_OPERATIONS_RUNBOOK.md) · [SQLite backup](https://www.sqlite.org/backup.html)

## Local performance

Windows 11 build 26100, Intel Core i5-13420H, Python 3.14.2, independent SQLite databases, one worker, loopback direct HTTP and existing 250 ms pacing. The two sequential phases each used 24 successful credential checks. One phase built a 24-event history for one account. The other built four events per account across six new accounts. The first 20 requests in each phase prefilled the queue, then four more ran with the worker active. The lab host also ran other verification jobs. Values are wall times and are not production capacity estimates.

| Workload | Event count | Elapsed | Including startup | After startup | Worker startup |
| --- | ---: | ---: | ---: | ---: | ---: |
| One account | 24 | 39.67 s | 0.605/s | 0.628/s | 1.45 s |
| Six accounts | 24 | 46.84 s | 0.512/s | 0.532/s | 1.73 s |

The distributions below report milliseconds. P95 is shown for samples of at least 20.

| Measurement | n | Min | Median | P90 | P95 | Max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| One account, isolated round trip | 24 | 989.0 | 1,286.9 | 1,723.4 | 1,779.1 | 2,082.4 |
| Six accounts, isolated round trip | 24 | 1,134.5 | 1,588.6 | 1,843.4 | 2,029.0 | 2,428.2 |
| One account, backend ingestion | 24 | 54.5 | 79.7 | 97.8 | 109.5 | 242.5 |
| Six accounts, backend ingestion | 24 | 58.9 | 75.0 | 97.5 | 102.2 | 114.9 |
| One account, detection and reconciliation | 24 | 19.0 | 32.4 | 45.8 | 46.4 | 70.7 |
| Six accounts, detection and reconciliation | 24 | 19.5 | 26.2 | 37.3 | 40.9 | 43.1 |
| One account, claim | 24 | 13.1 | 19.0 | 27.1 | 28.2 | 38.3 |
| Six accounts, claim | 24 | 14.0 | 20.3 | 35.3 | 39.7 | 54.5 |
| One account, completion | 24 | 8.1 | 14.4 | 21.5 | 25.1 | 28.2 |
| Six accounts, completion | 24 | 10.2 | 13.4 | 20.4 | 26.9 | 41.2 |
| One account, portal POST while draining | 4 | 130.4 | 133.7 | 155.0 | — | 163.5 |
| Six accounts, portal POST while draining | 4 | 246.8 | 273.3 | 350.4 | — | 379.4 |
| One account, portal POST while prefilling | 20 | 131.6 | 145.9 | 184.5 | 274.5 | 311.2 |
| Six accounts, portal POST while prefilling | 20 | 217.5 | 244.4 | 303.4 | 357.5 | 371.3 |
| Isolated child startup and imports | 12 | 1,355.1 | 1,581.7 | 1,862.3 | — | 2,220.9 |
| Direct same-process HTTP duplicate probe | 12 | 34.5 | 38.2 | 45.6 | — | 57.2 |

The per-attempt process startup benchmark includes interpreter launch and the transport module imports. The direct probe uses already accepted events and omits fresh reconciliation. It is a comparison of path costs rather than an equivalent end-to-end workload. For the one-account history, detection median increased from 24.3 ms over the first eight events to 40.0 ms over the last eight. The adapter reevaluates scoped history, so long histories need separate testing. Child startup dominated these small runs, followed by fixed pacing. No runtime optimization was made. A possible future optimization is supervised reusable isolation with forced replacement at the attempt deadline, benchmarked against the existing crash and lease tests. The current throughput supports this controlled low-volume demo. Sustained rates, longer histories, concurrent logins and production topology require additional evidence.

In the separate outage workload, all eight queued observations recovered in 19.18 seconds from backend restart. Worker startup and drainage of eight never-attempted events took 14.71 seconds. The 4.47-second difference combines retry eligibility, startup and scheduling effects. It is an observed workload comparison, with no isolated retry-cost estimate. The other recovery rehearsal measured 66.11 seconds across lease recovery and restored-queue replay.

## Security, privacy and production gates

Direct-peer extraction ignores `X-Forwarded-For`, `Forwarded` and `X-Real-IP`. The current portal does not configure `SECURE_PROXY_SSL_HEADER` and rejects unexpected hosts. An unconfigured reverse proxy will contribute its own TCP peer address. A future approved proxy topology needs network isolation between proxy and origin, removal and rebuilding of forwarding headers at the edge, validation of trusted peers and secure-scheme integration tests. [Django proxy settings](https://docs.djangoproject.com/en/5.2/ref/settings/#secure-proxy-ssl-header)

The worker delivered over direct HTTPS using a temporary CA trusted only in the test process. Untrusted, expired and hostname-mismatched certificates were rejected. An HTTPS 307 was rejected and the second TLS endpoint received zero requests. The Django HTTPS listener issued host-only Secure/HttpOnly/SameSite recognition and session cookies and rejected both a missing CSRF token and an unapproved HTTPS origin. A request with the expected token and origin authenticated. This was a disposable direct-TLS rehearsal. No production reverse proxy or system trust changes were made. [Python TLS configuration](https://docs.python.org/3.14/library/ssl.html#ssl.create_default_context)

Portal tests cover Argon2id, inactive accounts, CSRF, session rotation and invalidation, safe redirects, throttling, logout and employee/admin separation. Recognition is independent of credential verification. The current backend retains broad CORS, publicly reachable viewer registration if exposed, installation-wide authenticated reads, and non-immutable audit storage. Request limits and producer quotas protect the ingestion path. A pilot also needs ingress request/rate controls, approval for operator provisioning and audience, production HTTPS/proxy tests, retention and backup ownership, and an operational response to saturation, lost telemetry, detection failures and role changes.

| Data | Origin and purpose | Storage, transmission, access and retention |
| --- | --- | --- |
| Schema version and event ID | Portal mapping defines contract and retry identity | Portal outbox and Sentinel events. Sent to bound ingestion using the producer key. Restricted local operators and authorized Sentinel readers. Portal policy applies by state. Server retention requires approval. |
| External employee UUID, source and namespace/account IDs | Portal immutable employee UUID and source. Sentinel binds the namespace and assigns its internal account ID. Used for exact scoped histories. | Portal DB/outbox stores the external UUID. Sentinel stores derived account/namespace records and exposes them to authorized readers. Server retention and access policy require approval. |
| Outcome, timestamp and fixed failure reason | Actual credential result, UTC capture time, generic failure classification | Portal outbox and Sentinel event/evidence storage. Limited to the bound destination. Same portal and server retention policies as the event. |
| Client IP | Validated direct socket peer for IP novelty | Optional in outbox and Sentinel. Authorized telemetry access only. Treat as network context. Deployment needs an approved collection and retention policy. |
| Device ID and raw recognition cookie | A first-party random signed cookie yields a scoped keyed identifier | The cookie stays in the browser and portal request. HttpOnly, host-only, SameSite=Lax and 30 days by default, with Secure on HTTPS. Only the derived identifier enters the outbox, Sentinel and authorized responses. |
| Delivery binding, times, attempt, state and failure category | Worker coordination, retry decisions and operator diagnostics | Portal SQLite/local diagnostics. No key value in the row. Delivered retention defaults to one day. Dead-letter retention defaults to seven days and cleanup is explicit. Pending events age into dead letter. |
| Unknown-attempt count | Bounded coarse process-local counter | In-memory aggregate with a one-minute bucket. No account or submitted text enters the outbox. |
| Detection, incidents, alerts and audit attribution | Derived from scoped history and authenticated operator actions | Sentinel databases and authorized read responses where supported. Audit access is local in this version. Retention and review rights require approval. |

Passwords, password hashes, authentication session identifiers, CSRF tokens, raw recognition cookies, producer secrets and raw unknown identifiers are excluded from the telemetry envelope. Authentication material remains in its owning authentication subsystem. No keystrokes, screenshots, unrelated browsing history, personal files or unrelated employee profile data are collected by this path. Recognition describes a cookie in a first-party application scope. A copied valid cookie can reproduce its identifier. A private context, reset or key rotation can change it. Shared browsers can legitimately recur across accounts. Custody, access and rotation of the separate recognition key require an assigned owner.

**Draft employee notice for review.** The employee sign-in service would record sign-in time and outcome for monitored work accounts, an account reference, and available network and browser recognition context. Security staff would use the records to review anomalous sign-in patterns and investigate incidents. The browser cookie would support first-party recognition across sessions. Employees should receive an approved notice stating collection scope, usage, authorized access, retention, their points of contact, and applicable internal procedures before data collection begins.

## Phase 010A readiness

Start with deterministic, event-time feature engineering by internal account and namespace. Candidate features include recent login counts, success and failure streaks, interarrival times, successful-history counts, prior observed browser and IP novelty, and time-of-day counts after a timezone policy is approved. Use authentication time for windows. Treat ingestion time as an operational lag field. Keep duplicate handling upstream and exercise late arrivals, future timestamps, missing optional identifiers, browser resets and shared browsers. Cold-start segments require explicit unknown/baseline states. Preserve provenance, avoid labels inferred from rule outputs, and document revision behavior. Leave models, training and behavioral scoring for a separately approved task.

## Merge preparation

Local `main` and `origin/main` were both `faf31df`. Compared with the local tracking ref, the feature branch was four commits ahead and zero behind: `a619b73`, `43c7fe9`, `cfc9b38`, `7073870`. No conflict appears against that ancestor. During the browser rehearsal, GitHub's existing repository tab displayed a newer main merge of the telemetry branch as PR #11 at `803479d`. No local refs were refreshed. Treat the remediation as a follow-up to the merged foundation when confirmed from refreshed refs with approval. [Observed GitHub merge](https://github.com/realdaneesh/Sentinel/commit/803479d9f41bf244f5637d4f41263e0e81d95ffb)

The backend dependencies have pinned development constraints and an optional PostgreSQL driver. The portal pins its own Django and Argon2 dependencies. No migration was added by 009F. Confirm the refreshed merge base and review the frontend integration and remaining security gates before any deployment.

**Proposed 009F commit** `test: verify authentication telemetry integration and normalize event timestamps`

**Proposed telemetry phase PR title** `Integrate scoped authentication telemetry and verify analyst workflows`

**Proposed description.** Add namespace-scoped ingestion and authenticated producer bindings, an independent Django portal, browser recognition and a durable delivery outbox. Verify original event replay, credential outcomes, incident reconciliation, authorized analyst actions, localhost HTTPS and operator recovery. Record development evidence, privacy approval gates, database migration requirements and outstanding production controls. For a follow-up after PR #11, scope the change description to the 009F verification and event read timestamp correction.

## Test and correction notes

The live event explorer comparison exposed that the SQLite-backed HTTP response did not carry an explicit timezone even though the database stored the original UTC instant. Event response validation now normalizes the observed and stored timestamps to aware UTC, preserving the OpenAPI date-time schema. The backend test checks both list and detail output. The same response type serves linked event evidence. Database storage, ingestion, migrations and detection coordination were left as implemented.

The Django suite passed 51 tests. System checks, fresh portal migrations, an upgrade from portal `0001` with existing fictional accounts, fresh Sentinel migrations and both environments' dependency checks passed. The isolated PostgreSQL 16.16 cluster passed all 26 selected backend cases, including the eight normally skipped PostgreSQL cases and the dedicated provenance migration exercise. No installed PostgreSQL service settings were changed. An initial PostgreSQL harness launch inherited a machine-level `DEBUG` string and required an explicit supported value. The first TLS fixtures lacked a CA key-usage extension under strict verification, then the HTTPS warmup had consumed the first cookie response. Correcting the fixtures allowed the full certificate, redirect and CSRF rehearsal to pass without reducing verification.

A default-suite run under concurrent labs reported 391 passes and failed the existing rapid-ingestion timing assertion at 63.15 ms per event against a 50 ms bound. The isolated rerun passed 392 tests with eight PostgreSQL opt-in skips and eight existing warnings in 88.59 seconds. The test threshold and test semantics were preserved. Relative documentation links and `git diff --check` passed. SHA-256 matched for the original `sentinel.db`, `burst.json` and ten pre-existing portal scratch databases. The verification created no commit, staged changes, or branch-history changes.

## Exact 009F staging inventory

Review these files as one change. The original burst file and ignored artifacts are excluded.

```text
README.md
backend/schemas/event.py
demo_apps/employee_portal/README.md
demo_apps/employee_portal/verify_integration.py
demo_apps/employee_portal/verify_operations.py
demo_apps/employee_portal/verify_performance.py
demo_apps/employee_portal/verify_telemetry.py
docs/009F_AUTHENTICATION_INTEGRATION_VERIFICATION.md
docs/AUTHENTICATION_OPERATIONS_RUNBOOK.md
docs/DEVELOPMENT_ROADMAP.md
docs/FRONTEND_AUTHENTICATION_TELEMETRY_HANDOVER.md
docs/SECURITY.md
tests/backend/test_events_api.py
```

## Committed feature inventory against local origin/main

This comparison is for the four committed feature changes and precedes the uncommitted 009F work.

```text
M	.env.example
M	README.md
M	backend/api/v1/alerts.py
M	backend/api/v1/events.py
M	backend/api/v1/incidents.py
M	backend/config.py
M	backend/database.py
M	backend/manage.py
M	backend/migrate.py
M	backend/models/__init__.py
M	backend/models/alert.py
M	backend/models/coordination.py
M	backend/models/event.py
A	backend/models/identity.py
M	backend/models/incident.py
M	backend/models/producer.py
M	backend/schemas/alert.py
M	backend/schemas/event.py
A	backend/schemas/identity.py
M	backend/schemas/incident.py
M	backend/security/dependencies.py
M	backend/services/alert_service.py
M	backend/services/coordination.py
M	backend/services/detection_adapter.py
M	backend/services/event_service.py
A	backend/services/identity_service.py
M	backend/services/incident_service.py
A	backend/services/producer_quota.py
M	backend/services/producer_service.py
A	demo_apps/employee_portal/.env.example
A	demo_apps/employee_portal/.gitignore
A	demo_apps/employee_portal/README.md
A	demo_apps/employee_portal/employees/__init__.py
A	demo_apps/employee_portal/employees/admin.py
A	demo_apps/employee_portal/employees/browser.py
A	demo_apps/employee_portal/employees/delivery_attempt.py
A	demo_apps/employee_portal/employees/delivery_worker.py
A	demo_apps/employee_portal/employees/forms.py
A	demo_apps/employee_portal/employees/management/__init__.py
A	demo_apps/employee_portal/employees/management/commands/__init__.py
A	demo_apps/employee_portal/employees/management/commands/provision_employee.py
A	demo_apps/employee_portal/employees/management/commands/send_telemetry.py
A	demo_apps/employee_portal/employees/management/commands/telemetry_queue.py
A	demo_apps/employee_portal/employees/migrations/0001_initial.py
A	demo_apps/employee_portal/employees/migrations/0002_telemetry_outbox.py
A	demo_apps/employee_portal/employees/migrations/__init__.py
A	demo_apps/employee_portal/employees/models.py
A	demo_apps/employee_portal/employees/outbox.py
A	demo_apps/employee_portal/employees/outcomes.py
A	demo_apps/employee_portal/employees/telemetry.py
A	demo_apps/employee_portal/employees/telemetry_config.py
A	demo_apps/employee_portal/employees/telemetry_transport.py
A	demo_apps/employee_portal/employees/tests.py
A	demo_apps/employee_portal/employees/tests_outbox.py
A	demo_apps/employee_portal/employees/tests_telemetry.py
A	demo_apps/employee_portal/employees/urls.py
A	demo_apps/employee_portal/employees/views.py
A	demo_apps/employee_portal/manage.py
A	demo_apps/employee_portal/portal/__init__.py
A	demo_apps/employee_portal/portal/asgi.py
A	demo_apps/employee_portal/portal/settings.py
A	demo_apps/employee_portal/portal/urls.py
A	demo_apps/employee_portal/portal/wsgi.py
A	demo_apps/employee_portal/requirements.txt
A	demo_apps/employee_portal/static/css/portal.css
A	demo_apps/employee_portal/templates/base.html
A	demo_apps/employee_portal/templates/employees/dashboard.html
A	demo_apps/employee_portal/templates/employees/login.html
A	demo_apps/employee_portal/verify_telemetry.py
A	docs/009B_FRONTEND_HANDOVER.md
A	docs/009C_PORTAL_HANDOVER.md
A	docs/009D_TELEMETRY_HANDOVER.md
A	docs/009E_RELIABLE_TELEMETRY_HANDOVER.md
M	docs/API_CONTRACTS.md
M	docs/ARCHITECTURE.md
A	docs/AUTHENTICATION_TELEMETRY_ARCHITECTURE.md
M	docs/BACKEND_API_REFERENCE.md
A	docs/BEHAVIOURAL_INTELLIGENCE_ARCHITECTURE.md
M	docs/DATABASE_MIGRATIONS_AND_TRANSACTIONS.md
A	docs/DEMO_APPLICATION_SPEC.md
A	docs/DEVELOPMENT_ROADMAP.md
M	docs/EVENT_SCHEMA.md
A	docs/IDENTITY_NAMESPACE_MIGRATION.md
M	docs/PROJECT_SPEC.md
M	docs/SECURITY.md
A	migrations/versions/0004_identity_namespaces.py
M	tests/backend/test_database_correctness.py
A	tests/backend/test_identity_namespaces.py
M	tests/backend/test_postgres_verification.py
M	tests/backend/test_reconciliation.py
M	tests/backend/test_security_hardening.py
```
