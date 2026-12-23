# Security operations implemented in Task 008B

These commands operate locally against `DATABASE_URL`. Protect shell and database access. The
`SECRET_KEY` value must be explicitly configured, at least 32 UTF-8 bytes, varied, and stable
across restarts. The previous default and example placeholders are rejected. Only HS256 is
permitted. Set a randomly generated secret in an untracked `.env` or a secure environment
variable. Changing it invalidates existing JWTs. Do not put the key on a command line.
JWTs require `sub`, `iat`, and `exp`; the server verifies the HS256 signature and expiry.

## Accounts and roles

Public `POST /api/v1/auth/register` accepts username, optional email, and password, and
creates a viewer. A submitted `role` field is rejected with 422. Password hashes are stored
using bcrypt and omitted from all user API responses.

After configuring the database and signing key, create the first active administrator:

```powershell
.\.venv\Scripts\python.exe -m backend.manage bootstrap-admin --username sentinel_admin
```

The command prompts twice for the password. It refuses to create another admin while an
active admin exists. An authenticated administrator can promote or demote an existing user
with `PATCH /api/v1/auth/users/{user_id}/role`, JSON `{"role":"analyst"}` (also `viewer`
or `admin`), and `Authorization: Bearer <JWT>`. Viewers and analysts cannot use this route.
The final active administrator cannot be demoted. Changes are recorded in `audit_logs`.
Authorization checks reload the active user and role from the database on each request,
so old JWTs do not preserve revoked roles. Disabled or suspended users are rejected.

Task 008D serializes bootstrap and role changes through a database guard row
before reading the active-admin count. Separate-session SQLite tests cover
concurrent bootstrap and simultaneous demotions. PostgreSQL bootstrap race and final-admin protection were tested in Task 008E-PG; no account deactivation or deletion API is exposed.

## Event producers

Producer keys are separate from user JWTs. Register the namespace and exact v1 source alias before provisioning.

```powershell
.\.venv\Scripts\python.exe -m backend.manage create-namespace --slug example-app --name "Example app"
.\.venv\Scripts\python.exe -m backend.manage add-source-alias --namespace example-app --source app-web
.\.venv\Scripts\python.exe -m backend.manage provision-producer --namespace example-app --name app-web-1 --source app-web
```

The command prints a producer ID and a random key once. Store the key in a secure secret
store and deliver it to the authorized agent or website backend. The database retains only
its SHA-256 digest; requests compare digests in constant time. Send
`X-Sentinel-Producer-Key: <key>` on `POST /events`, `POST /api/v1/events`, and
`POST /api/v1/events/login`. The JSON `source` must exactly match the source assigned to
the key. Missing, invalid or revoked keys and keys in a disabled namespace get 401. A source mismatch gets 403. The event
payload and its replay/conflict semantics remain the same after authentication.

Rotate or revoke by producer ID:

```powershell
.\.venv\Scripts\python.exe -m backend.manage rotate-producer --id <producer-id>
.\.venv\Scripts\python.exe -m backend.manage revoke-producer --id <producer-id>
```

Rotation invalidates the previous key for subsequent checks and prints the replacement
once. Revocation disables subsequent key checks. A request already authorized before a
concurrent rotation or revocation may still finish; Task 008D does not cancel
in-flight requests already authorized before the credential change. A wildcard test source is accepted only when
`ENVIRONMENT=testing`; normal provisioning requires an exact source.

## Simulator

`POST /api/v1/simulator/generate` requires an administrator JWT. It can generate
responses without persistence in any environment. `ingest=true` additionally requires
`ENVIRONMENT=development` or `testing` and `SIMULATOR_PERSISTENCE_ENABLED=true`.
Production denies API simulator persistence even if the flag is set. The offline
`python -m services.simulator` CLI is independent of API authentication and persistence.

## Existing database migration

Task 008B adds the `event_producers` table through Alembic revision `0002`.
The Task 008D migration path validates an unversioned original backend schema
before adoption and upgrade. Existing historical public ingestion credentials
do not exist, so each legitimate producer must be provisioned. See
[database migrations and transactions](DATABASE_MIGRATIONS_AND_TRANSACTIONS.md).
PostgreSQL migrations were verified locally; deployment guarantees remain unverified.

## Remaining limits

The role and producer administration commands require secure local OS and database access.
Task 008C reconciles persistent incidents. Task 008D uses database-backed guards
for bootstrap, role changes, and same-identity reconciliation. Bootstrap and its
audit row now share one transaction, as do role changes and supported analyst
updates. SQLite concurrent operations have isolated regression tests. A
database-level immutable audit policy is not implemented. Production readiness remains unverified. PostgreSQL local verification is described in FINAL_BACKEND_REVIEW.md.

## Real-world telemetry gates (Task 009A)

This table records the Task 009A findings. Task 009B implemented scoped detection, producer bindings, bounded ingestion, authenticated quotas and both validation corrections. The other gates still apply to the pilot. Synthetic development fixtures can continue on an isolated installation. An isolated demo with controlled test accounts can validate the live integration after 009B–009E. An organizational pilot needs the deployment controls before collecting live employee records. See the [telemetry architecture](AUTHENTICATION_TELEMETRY_ARCHITECTURE.md) and [roadmap](DEVELOPMENT_ROADMAP.md).

| Classification | Finding | Mitigation and acceptance criteria |
| --- | --- | --- |
| Blocking real-world integration | Cross-source collisions contaminate events used for rules, incident evidence, analyst locking and watermarks. | 009B scopes the entire identity pipeline. Independent sources with equal external IDs stay isolated across ingestion, late replay, analyst writes and API filters. |
| Blocking real-world integration | Credential bindings cover an exact source label, while aliases can be provisioned more than once and events have no persisted verified producer or namespace. | 009B resolves trusted scope from the verified key, makes alias ownership unambiguous and rejects spoofed sources before write. Test same-label provisioning, key rotation/revocation, historical provenance and cross-scope replay without evidence disclosure. |
| Blocking real-world integration | Ingestion buffers full bodies with no explicit cap. | 009B applies a configurable byte limit at the ingress and while reading the application stream on all POST routes. Oversized requests, including missing length or streamed bodies, receive 413 with no persistence. Bound decoding and reject unsupported encodings. |
| Blocking real-world integration | Unthrottled requests can consume database and synchronous reconciliation resources. | 009B implements authenticated per-producer quotas with 429 and `Retry-After`. Configure pre-auth connection, rate and timeout controls at the ingress. Test concurrent producers and quota isolation. Establish a conservative pilot concurrency budget and measure long histories before sustained load. [OWASP guidance](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/) |
| Blocking real-world integration | Malformed or inconsistent telemetry can give wrong results or trigger storage errors. The convenience route maps unknown status text to failure and v1 accepts oversized failure reasons at the parser. | Choose canonical ingestion for new producers. In 009B define supported status aliases and explicit validation, align sizes, document any tightened malformed-input behavior and test format, body shape, content type, timestamp skew policies and SQLite/PostgreSQL parity. Return controlled errors without echoing request values. Keep verified v1 timestamp and replay compatibility. |
| Blocking real-world integration | Forwarded IP headers can falsify website observations if clients can set them. | 009D uses the validated direct peer and ignores forwarding headers. Approve a proxy topology and validate the full trust chain before a reverse-proxied pilot. |
| Required before deployment | Public viewer registration plus installation-wide reads exposes authentication data if reachable. Broad CORS and caller-supplied alert attribution need review. | Disable or gate public operator registration for live data, restrict origins and network ingress, and verify operator provisioning and object/read access. Use the authenticated audit actor as authoritative. In a shared deployment prove tenant-boundary enforcement on lists, detail, historical evidence and actions. Separate installations can serve independent organizations until those controls exist. |
| Required before deployment | IP, browser IDs, SID, precise times, raw payloads, error content and support exports may expose sensitive metadata. | Minimize fields at capture. Use structured redacted logs, crypto in transit and approved at-rest controls, restrict evidence/export permissions and audit access. Assert secrets and prohibited fields are absent from payloads, queues, logs, API errors and exports. |
| Required before deployment | Data can be retained past its operational purpose. | Approve expiry schedules for raw records, queues, profiles, backup copies and derived evidence. Verify purge, legal/operational hold behavior where applicable, incident references and the deduplication horizon after expiry using a disposable dataset. |
| Required before deployment | Recognition identifiers may be replayed, copied or reset. | 009E issues source-local tokens with expiry and integrity protection, sends only the derived observation and treats it as low-confidence. Test invalid tokens, resets and cross-app isolation. Make reuse limits visible in analyst documentation. |
| Future enhancement, required before behavioural scoring | Contaminated profiles or training data may legitimize abnormal activity. | 010B and 011A compute features before baseline updates, quarantine flagged periods, bound repeat observations and preserve data lineage. Test temporal leakage, excluded records and reproducible profile reversal. |
| Future enhancement | Slow recovery and limited audit assurance at scale. | Track detection lag, queue saturation and capacity. Consider ordered background evaluation and tamper-resistant audit export after operational needs are measured. Verify recovery and access controls before using either in production. |

Review namespace/provenance mapping, operational quota and retention values, allowed collection and proxy topology, and the portal/admin deployment boundary with the owner before a pilot. Record any authorized Windows audit policy or optional IP-geography processing separately. No Task 009A document grants permission to collect organizational records.

## Task 009B namespace policy

Use the [namespace migration guide](IDENTITY_NAMESPACE_MIGRATION.md) before
upgrading an installation with historical data. Namespace filters narrow
operator results. Viewer access still spans the installation. Restrict public
registration and API exposure before collecting live records.

## Employee portal security

Task 009E gates collection of known-account events on explicit telemetry configuration. The portal stores only the v1 event fields and non-secret delivery binding. Browser recognition uses a dedicated stable key, a signed host-only cookie and a scoped derived identifier. Secure and HttpOnly attributes protect the HTTPS cookie, and the portal treats recognition as observation only. Before collecting employee telemetry, approve the use and retention of pseudonymous IDs and direct-peer addresses, provide an appropriate employee notice, restrict queue and backup access, and assign responsibility for saturation, dead letters and key rotation. The [009E handover](009E_RELIABLE_TELEMETRY_HANDOVER.md) describes local controls, copied-cookie limits and server-side producer assumptions.

The separate employee portal uses a confined SQLite database, portal-specific configuration, Argon2id hashes, CSRF protection and database-backed sessions. Employee login has a local per-peer throttle. Public use requires a production HTTPS setup and shared ingress controls for both employee and admin login. See [portal security and telemetry](../demo_apps/employee_portal/README.md#security-and-telemetry).

The delivery worker uses an operator-selected endpoint and source-bound producer key, rejects redirects, and requires verified TLS for non-loopback endpoints. The [009D handover](009D_TELEMETRY_HANDOVER.md) records the transport baseline.

The [009F verification report](009F_AUTHENTICATION_INTEGRATION_VERIFICATION.md) records the local HTTPS rehearsal, operator-access checks, data inventory and deployment gates. The [operations runbook](AUTHENTICATION_OPERATIONS_RUNBOOK.md) covers producer recovery, queue retention and consistent SQLite snapshots.

## Behavioural features

Task 010A reads approved authentication telemetry in one internal account and namespace. Numerical vectors exclude raw IPs, browser identifiers, operator actions and detection outcomes. Feature metadata carries opaque scope and event identifiers. Derived counts and temporal patterns can still reveal account routines, so apply restricted access and approved retention and export policies to feature artifacts. The utility uses fictional employees and disposable databases. The [feature schema](BEHAVIOURAL_FEATURE_SCHEMA.md) describes event-time safeguards and the limits of stored receipt time for historical replay.

Task 010B profiles contain scoped browser identifiers, IP histories and authentication routines. Restrict whole-profile access, exports and retention to approved purposes. Eligibility controls support scoped holds, exclusions and reversals. The default development mode treats ordinary successes as candidates, which can include activity by another person with valid credentials. Explicit admission requires a trusted authorized source before real employee use. Alerts, dispositions and successful sign-ins do not establish identity. [Profile policy and privacy boundaries](BEHAVIOURAL_PROFILE_SCHEMA.md)

Task 010C statistical evidence can expose account routines even without raw browser or IP identifiers. Keep comparisons internal and apply approved access, purpose, employee notice, retention and export policies. Schedule changes can cause deviations, and a cold-start comparison can abstain. Statistical outputs have no automatic blocking, disciplinary or scoring effect. [Statistical interpretation and availability limits](STATISTICAL_ANOMALY_SCHEMA.md)

## Offline authentication datasets

Task 011A uses fictional or explicitly controlled authentication projections. Keep corpus files and dataset outputs on the controlled development machine with access limited to the experiment team. Corpus files may include fictional browser IDs and documentation-range IPs. Numerical arrays omit identifiers, while separate lineage and derived timing can still reveal routines. Keep credentials, password hashes, cookies, tokens, personal files and unrelated activity out of every artifact. Approve any external export separately and delete experiment artifacts after their approved retention period.

Real employee collection, approved access and export destinations, retention, and real namespace pooling require a separate owner decision. Existing stored timestamps cannot prove historical committed visibility. Dataset artifacts are for offline experiment preparation and confer no authority for automated blocking or employment decisions. [Dataset schema and availability contract](ML_DATASET_SCHEMA.md)

## Offline model artifacts

Keep the `ml-models/` store on the controlled development machine with access restricted to experiment operators. Treat model state, fitted preprocessing and provenance as sensitive derived data. Load only artifacts from an approved local run with a fingerprint recorded independently at training time. A matching checksum stored beside an artifact does not authenticate it. Export, retention exceptions, real employee use and cross-tenant pooling require separate owner approval. Delete approved named artifacts when retention expires. [Model loading and score contract](ML_MODEL_SCHEMA.md)

## Offline model evaluation

Keep detailed `ml-evaluations/` reports local to approved experiment operators. Separately recorded plan fingerprints bind thresholds and memberships to the approved experiment. Treat derived behavioural evidence and scoped references as sensitive. Verify the purpose, retention and authorized recipients before any export. Delete only approved named outputs at the end of retention. The experiment supplies no authority for production scoring, authentication blocking or employee decisions. [Evaluation contract](ML_EVALUATION_SCHEMA.md)
