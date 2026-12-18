# Authentication telemetry architecture

## Repository baseline (Task 009A)

Reviewed `feat/telemetry-integration` at `faf31df416b6e03f07783173636d4fc3cd595dc8` on 2026-12-16. The initial Git status showed only the existing untracked `burst.json`. The product specification was empty. The [final backend review](FINAL_BACKEND_REVIEW.md) describes the earlier backend branch and records historical verification.

The code confirms database coordination in migration `0003`, including the concurrent final-administrator guard, and orders alerts by acknowledgement state then recency. The audit service records supported changes transactionally. The store has no immutable audit enforcement. The canonical route validates the JSON envelope manually, so the generated API schema omits its request body model. Its unsupported-version error detail is `invalid_value`. Known follow-ups include inconsistent `failure_reason` storage limits and loose legacy status normalization. Task 009B should address these under ingestion safeguards. See the [backend API reference](BACKEND_API_REFERENCE.md) for current endpoint behavior and the [security gates](SECURITY.md#real-world-telemetry-gates-task-009a) for deployment findings.

## Proposed flow and trust boundaries

Authorized authentication source → source adapter → authenticated Sentinel ingestion API → validation → durable storage → detection → incident correlation → alert generation → analyst dashboard.

The source makes the authentication decision. Its adapter allowlists metadata, assigns an event ID, and sends one event over TLS using a server-side producer key. Sentinel authenticates the producer, resolves its configured namespace, validates the envelope and commits the event before evaluating it. Detection reads only eligible history in that namespace and correlates contributing events into incidents. High and critical current incidents can create persisted alerts. Tanish's Sentinel dashboard reads protected event, incident and alert APIs using operator credentials. The producer credential grants ingestion only. External notification delivery is outside this milestone.

Today new events are committed in transaction A and normally reconciled synchronously in transaction B during the same request. A 201 confirms acceptance even when detection is deferred or failed. Future-dated events remain pending and late arrivals can change existing incident evidence. Recovery uses the local reevaluation command and further ingestion. An identical replay returns the stored result without rerunning detection. A later worker can take over evaluation using the same durable state and locks if measured lag warrants it. See the [implemented contract](API_CONTRACTS.md) and [transaction policy](DATABASE_MIGRATIONS_AND_TRANSACTIONS.md).

## Website adapter

| Observation | Collection rule |
| --- | --- |
| Identity | Resolve the account in the application's credential store and use its immutable opaque ID for both success and known-account failure. For an unknown account, increment a coarse local metric and omit the v1 event. This avoids leaking guessed identifiers or accumulating unbounded account histories. |
| Outcome and time | Emit exactly one observation after the verifier has decided success or failure. Capture the outcome time in UTC at that point and preserve it on retry. Exclude session refreshes, page views, logout and transport errors from login outcomes. |
| Application | Set the registered source alias from server configuration. Obtain the producer key from a secret store or protected process environment. |
| Client IP | Use the transport peer in a direct deployment. Behind a trusted proxy, use the validated client address supplied by the configured boundary. Omit when unavailable or untrustworthy. |
| Browser recognition | Read the app-local recognition cookie, derive the source-specific opaque identifier and map it to v1 `device_id` once 009E enables recognition. |
| User-Agent | Treat it as untrusted. If approved for a future contract, parse only coarse browser and OS family with bounded input and omit the raw string. |
| Failure reason | Omit in the demo's v1 payload. A future version may carry an allowlisted coarse reason such as `invalid_credentials`. Keep employee-facing errors uniform. |

At the internet-facing proxy, remove inbound forwarding headers supplied by the client and construct the canonical forwarding value. Restrict direct access to the origin and accept forwarded data only from configured proxy IPs or authenticated hops. For approved multi-hop deployments, walk from the socket peer through the known trusted chain and stop at the first untrusted address. Reject ambiguous/conflicting chain syntax and use a single parsed IPv4 or IPv6 value. Test direct callers, spoofed headers, trusted and untrusted hops, IPv6, and missing headers. Sentinel's request peer is the adapter or its proxy, so Sentinel cannot reconstruct the employee's client IP. See [FastAPI proxy guidance](https://fastapi.tiangolo.com/advanced/behind-a-proxy/).

## Browser recognition

Use a cryptographically random persistent identifier in a first-party host-only cookie with `Secure`, `HttpOnly`, `SameSite=Lax`, a bounded lifetime and a defined reset path. Issue it independently of the login session early enough to capture supported failed logins. Validate the token format and protect it with a signature or server-side issuance check. Emit an app-specific keyed derivation so the cookie value never leaves the portal and values cannot be matched between apps. Store and rotate derivation keys deliberately: changing the key or resetting the cookie starts a new observation series. Recognize a browser installation/profile as represented by a cookie. Deletion, private browsing, separate profiles, storage policy and expiry can make the same browser appear new. A copied token or shared browser can look familiar. Treat both outcomes as low-confidence context. Exclude invasive fingerprinting. See [MDN secure cookie configuration](https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/Cookies).

## Windows authentication monitoring (Task 013 proposal)

Deploy a managed service only on explicitly authorized systems. Enable Audit Logon success and failure and grant its dedicated account read/subscribe access to the Security channel under the target Windows policy. Confirm the permissions on supported builds, alert on access or auditing failure, and keep permissions to modify or clear the channel outside the agent. Map Security-Auditing 4624 to `LOGIN_SUCCESS` and 4625 to `LOGIN_FAILURE` from the target account fields. Start with interactive (2), remote interactive (10) and cached interactive (11) when present. Distinguish network (3), unlock (7), batch (4) and service (5) and defer those to an explicit policy decision. A 4624 records creation of a logon session on the accessed host. A 4625 reports a failed logon observed by the receiving host. Validate event versions and field availability in fixtures. See [Audit Logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-logon), [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), and [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625).

Use the target SID when valid and resolvable under the approved namespace. For a missing or null target SID on failure, use a trusted account resolver for known accounts and count unresolved failures locally. Never use the reporting subject SID as the target. Distinguish local accounts by their machine authority. Use a managed enrollment ID for the reporting machine, stable across ordinary service restarts and key rotations. Detect cloned enrollment state and require re-enrollment on a reset. Capture event creation time in UTC and omit missing IPs, placeholder addresses and local-only observations with no meaningful remote endpoint. Under v1 the enrolled host can be represented by its configured source alias. Leave `device_id` absent when the only known machine is the reporting host. In a later version carry host ID and logon type separately from client/browser context.

Derive a stable event ID from enrollment ID, channel, log generation and record ID using a deterministic digest. Persist generation state and detect log resets, rollover gaps and stale bookmarks so reused record IDs cannot collide with previously processed records. Save a Windows bookmark and buffered normalized event atomically in the local durable store before advancing the capture cursor. Read from the last committed bookmark after restart. Remove queued records only after durable acknowledgement from Sentinel. Identify and surface unrecoverable gaps, including log truncation, rather than silently treating the stream as complete. Use bounded, access-restricted persistent buffering, a per-agent revocable key, restricted egress, TLS with certificate validation and delivery metrics. See [Microsoft Event Log bookmarks](https://learn.microsoft.com/en-us/windows/win32/wes/bookmarking-events).

## Task 009A identity findings before isolation

| Surface | Current behaviour and impact |
| --- | --- |
| Producer and persistence | The API binds the body source to the authenticated key's configured `source`. `EventProducer.source` is non-unique. Events store `source` and `user_id` but no verified producer or namespace foreign key. `event_id` is globally unique, and the conflict check runs after source authorization. Persisted legacy source labels alone cannot prove which credential submitted old data. |
| Queries | The event list optionally filters by source and raw user ID. Event detail uses global event ID. Incident lists filter by raw user ID, with no namespace field. Role-based reads operate across the installation. |
| Rules and scoring | The adapter loads all events for exact `LoginEvent.user_id`. Its projection and rule functions compare that ID. A burst can accumulate failures across apps; a success in one app can establish familiarity or generate a novelty signal in the other. The scorer receives the resulting signals. |
| Correlation and reconciliation | The correlator groups canonical events by raw `user_id`. The adapter selects current incidents by raw identity and correlator type and uses contributing evidence overlap to preserve or supersede IDs. Cross-source evidence can form an incident, alter its score, change current/historical status, or generate an alert. |
| Locks and watermarks | `identity_processing_states` is keyed by raw `user_id`. Reconciliation and analyst incident/alert edits share that identity lock. The CLI selects raw identities and applies their watermarks, so equal IDs in two apps share a lock and processing time state. |
| Responses | Events carry `source` and `user_id`. Incidents expose `user_id` and detail events, and alert details expose the incident. Incident and alert lists lack authoritative namespace context. The dashboard cannot reliably distinguish accounts from these summaries alone. |

### Source-scoped account model

Use `(namespace_id, external_user_id)` as the unique account key. The namespace is an operator-managed authorization boundary for an application or agreed authentication authority. Keep the exact external ID as the v1 `user_id` and use a stable internal Sentinel account ID, backed by the composite uniqueness constraint, for joins, locks and watermarks. Credential-to-namespace assignment occurs server-side. Maintain a registry that assigns each v1 source alias unambiguously to one namespace within the installation. Provisioning or changing bindings is audited. Require the v1 source to match the producer binding on every route and persist the namespace and producer ID from verified context. Derive separate explicit namespaces for internal synthetic data and legacy data with uncertain provenance. Test wildcard credentials stay confined to isolated tests.

A producer ID by itself would isolate each credential or agent and fragment history if producers are replaced or intentionally serve the same application. A submitted source string by itself lacks authoritative provenance and a display label can change. A composite key alone is valid but repeats external identifiers in operational tables. The proposed registry supports key rotation and explicit multi-producer sharing under one authority without changing account identity. Unrelated apps get separate namespaces even if naming conventions match. A namespace separates detection state. Deployment-level tenant authorization requires separate read controls.

### Task 009A proposal for migration and compatibility

1. Add versioned Alembic tables for namespaces and accounts, binding constraints for authorized source aliases and producers, and account/namespace references on events and incidents. Add account/time/type indexes for history and detection, composite account uniqueness and safeguards for incident-event links. Keep existing event IDs and incident URLs.
2. Inventory duplicate aliases and legacy data from a backup or disposable copy. Map an existing source to a live namespace only through an operator-approved provenance map. Preserve unknown or ambiguous rows under isolated, read-restricted legacy source namespaces. Backfill in a controlled writer cutover with counts and evidence checks. Preserve `user_id`, raw payload hashes and replay parity for mapped records.
3. Preserve IDs, analyst state and audit for verified single-namespace incidents when safe. Archive mixed-source or unproven incidents and associated alerts with historical lineage and restricted access. Build new scoped incidents by replay and never carry mixed dispositions or supersession links into active scoped records. Rebuild per-account processing watermarks from an explicit cutover/replay horizon instead of copying shared raw-user watermarks. Verify pending future events stay pending. Define preflight, failure and restore procedures before enabling producers.
4. Switch every production history, novelty, burst, correlation, incident/alert refresh, analyst lock, watermark and reevaluation entry point to the scoped key. Keep raw identifiers in existing response fields and add authorized namespace context and an additive scope filter for Tanish. Bare-user searches remain an authorized search across configured scopes and must never act as an account selector for replay or analysis. The CLI must require unambiguous scoped selection for targeted changes.
5. Preserve v1 global event IDs and conflict semantics. Compare stored namespace ownership before exposing any duplicate result. A conflicting ID in another namespace returns only a generic conflict with no original data. Generate unpredictable globally unique website IDs and enrollment-derived Windows IDs. Global IDs still allow contention if a producer learns and claims an unused ID, so treat namespace-local idempotency plus a separate server lookup ID as a future contract change if warranted.
6. Exercise two namespaces with identical user IDs, including same-time and late insertion, same-scope and cross-scope fingerprints/evidence, independent locks and watermarks, analyst updates, source mismatch, duplicate alias provisioning, key rotation and revocation, global ID collision, synthetic separation, and response filtering. Run seeded upgrade and fresh migration cases on SQLite and disposable PostgreSQL. Assert existing v1 clients can still post, replay and use existing lookup URLs.

### Future explicit identity linking

If approved later, link scoped accounts through an authorized, audited and reversible mapping to a separate investigation entity. Require evidence such as verified directory mapping, record the actor and reason, and support unlinking. Keep underlying authentication records and per-account profiles scoped. Any cross-account analysis needs a separately approved purpose, access policy and evaluation. Identical usernames, emails, IPs and browser observations cannot establish a person match.

## Authentication event contract

The implemented `EventIngestPayload` accepts v1 only, with unknown fields forbidden, optional fields omitted when absent, explicit UTC timestamps, and a single JSON object on the canonical route. Use `POST /api/v1/events` or `POST /events` with JSON and the producer header. The convenience route normalizes legacy aliases and can generate a random-salted ID on each call, so production adapters should supply their own IDs and use the canonical route. See [event schema](EVENT_SCHEMA.md) and [API contracts](API_CONTRACTS.md).

| Field | Existing contract and forward plan |
| --- | --- |
| Schema version | Literal `"1.0"`. Keep v1 route and parser compatible. |
| Event ID | Required producer-supplied string, 1–128 characters, globally unique today. Persist with frozen payload across retries. |
| Source | Required registered alias, 1–64 characters. The server derives authoritative namespace and producer attribution from the key. |
| External user ID | `user_id`, required string of 1–256 characters. Opaque account identifier, stable within its namespace. |
| Result and timestamp | `event_type` is `LOGIN_SUCCESS` or `LOGIN_FAILURE`. `timestamp` is producer-observed UTC with `Z` or `+00:00`. Record server receipt time separately. |
| IP and device | Optional IPv4/IPv6 and opaque `device_id` of 1–256 characters. Distinguish missing values, browser recognition and Windows host observations internally. |
| Failure reason | Optional string, limited in Task 009B to 256 characters to match storage. The demo may omit it. |
| Browser and authentication details | Raw User-Agent and method have no v1 field. Future optional coarse browser/OS family and a bounded method enum are producer observations. |
| Geography and network | Server-derived optional coarse location, network classification and provider/version/confidence, stored separately from immutable ingested data. Missing/invalid/private IP yields unavailable enrichment. Never infer precise user location. |
| Windows metadata | Future optional provider event ID, logon type and enrolled host ID, allowlisted and validated. Local record IDs stay in collector state unless a reviewed investigation need warrants them. |

### Existing v1 website payload

```json
{
  "schema_version": "1.0",
  "event_id": "evt-ad4bf97f-a989-4f4f-89bd-a365cb7504f7",
  "user_id": "emp-4fc219",
  "event_type": "LOGIN_SUCCESS",
  "timestamp": "2026-12-16T08:00:00Z",
  "source": "employee-portal-example",
  "ip_address": "203.0.113.24",
  "device_id": "browser-5b0c3c7fa024d888"
}
```

### Existing v1 Windows payload

```json
{
  "schema_version": "1.0",
  "event_id": "evt-win-044a5764ccda81b003aac662afc97951",
  "user_id": "S-1-5-21-101-102-103-1104",
  "event_type": "LOGIN_FAILURE",
  "timestamp": "2026-12-16T08:01:00Z",
  "source": "windows-host-example"
}
```

### Proposed v2 website payload (illustrative, unsupported today)

```json
{
  "schema_version": "2.0",
  "event_id": "evt-83ef8acf-313a-4ce6-8c42-4614e857442f",
  "user_id": "emp-4fc219",
  "event_type": "LOGIN_SUCCESS",
  "timestamp": "2026-12-16T08:02:00Z",
  "source": "employee-portal-example",
  "ip_address": "203.0.113.24",
  "browser": {"recognition_id": "browser-5b0c3c7fa024d888", "family": "Firefox"},
  "authentication_method": "password"
}
```

### Proposed v2 Windows payload (illustrative, unsupported today)

```json
{
  "schema_version": "2.0",
  "event_id": "evt-win-22b7869fe950200ea5e073e914ce0b63",
  "user_id": "S-1-5-21-101-102-103-1104",
  "event_type": "LOGIN_SUCCESS",
  "timestamp": "2026-12-16T08:03:00Z",
  "source": "windows-host-example",
  "windows": {"security_event_id": 4624, "logon_type": 2, "host_id": "host-f22549"}
}
```

Define and test a strict v2 schema before release, using an opt-in versioned endpoint and explicit negotiation by client deployment. Normalize both versions into one stored internal model, preserving version and replay comparison under the submitted contract. Freeze each queued event's version. Shadow-validate and compare fixtures and existing consumers during rollout. Leave historical v1-only fields missing where enrichment has no reliable source. Keep enrichment out of request hashes and prevent producers from supplying server-owned fields.

## Reliable event delivery

| Outcome | Producer action |
| --- | --- |
| 201 accepted or 200 duplicate with the expected ID and status | Acknowledge and remove the outbox row. Detection may still be pending or failed. |
| Network outage, timeout, uncertain response, 408, 429 or transient 5xx including 503 | Retry the original payload and ID with capped exponential backoff and jitter. Honor a valid `Retry-After` when present within the delivery policy. |
| 400, 413, 415, 422 or 409 | Stop automatic retries for that record. Quarantine minimally under restricted access, expose a redacted reason code, and require approved correction/replay. |
| 401 or 403 | Pause the affected producer and alert operators. Resume queued delivery after fixing credentials or source configuration. Unclassified permanent responses require investigation. |

Allocate an ID once after each authentic attempt and persist the canonical envelope before its first send. A timeout may occur after Sentinel commits. Retry with the same bytes or equivalent canonical data and never regenerate the ID merely because the acknowledgement got lost. Use a separate portal database outbox, persisted delivery state, explicit request deadlines, and claim leases or one worker to recover after crashes. Drain only acknowledged entries, expire claims after restart, and keep temporary failures eligible with their next-attempt time. Cap queue rows, bytes and age. On saturation keep older queued data and record dropped new attempts with a health alarm. Lost outbox writes must be visible; authentication proceeds when the telemetry-only write or remote delivery fails. Track queue depth and oldest age, attempts, latency, permanent failures, lost records, successful sends and last healthy delivery. Exclude credentials and record bodies from monitoring logs.

Synchronous delivery is easy to inspect in a local smoke test but couples sign-in to network and evaluation latency and needs separate treatment for response loss. An in-memory background task removes network delay from the request but loses outstanding events on restart. A durable local outbox and separate sender is the initial demo target in 009E. Task 009D can verify mapping with a local test sink or explicitly bounded development-only sender. Keep remote calls outside the authentication transaction and defer a dedicated broker until load or operational requirements justify it. See the [demo application specification](DEMO_APPLICATION_SPEC.md) and [roadmap](DEVELOPMENT_ROADMAP.md).

## Task 009B implementation

Revision `0004` is the implemented namespace and admission baseline for Tasks 009C–009F.
See the [namespace migration guide](IDENTITY_NAMESPACE_MIGRATION.md) for final behavior.
All prior incident and alert state is archived, including single-scope evidence that
may have depended on a shared baseline. Lookup IDs and audit links are preserved.
Approved scoped replay creates fresh findings. Website and Windows adapters remain planned.

## Task 009C portal boundary

The portal now verifies credentials and publishes one sanitized local outcome per completed employee credential check. The adapter in Task 009D maps known outcomes to canonical v1 and derives optional network context at the request boundary. See the [Task 009C handover](009C_PORTAL_HANDOVER.md).

## Task 009D implementation

The employee portal sends known-account outcomes to the canonical Sentinel endpoint using an explicitly bound producer. The first implementation uses a single bounded synchronous attempt, direct-peer IP attribution, and a process-local aggregate for unknown attempts. The [Task 009D handover](009D_TELEMETRY_HANDOVER.md) describes the acknowledgement, outage and trusted-proxy boundaries.
