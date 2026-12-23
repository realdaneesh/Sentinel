# Sentinel product specification

## Product overview

Sentinel is an authentication-focused identity threat detection and monitoring platform. Valid credentials can be used from an unfamiliar browser, network, or time of day, sometimes after repeated authentication failures. Sentinel turns authentication observations into explainable evidence of potential account compromise for human investigation. The available telemetry cannot establish who physically initiated a login.

## Target users

- **Security administrators** provision telemetry sources, manage analyst access, and set operating and retention policies.
- **Security analysts** investigate alerts and incidents, review the contributing evidence, and record dispositions.
- **Organizations monitoring authorized authentication systems** operate the platform within an approved collection and access boundary.
- **Application developers** integrate a source adapter, map actual authentication outcomes, and monitor delivery health.

## Current capabilities

| Status | Capability |
| --- | --- |
| Implemented | Canonical v1 authentication events, authenticated HTTP ingestion, durable event storage, event-ID replay and conflict detection, and synthetic scenarios via CLI and restricted API. |
| Implemented | Failed-login bursts, unfamiliar device ID and IP on successful authentication, deterministic risk scoring with reasons, and burst-plus-novelty incident correlation. |
| Implemented | FastAPI, SQLAlchemy, Alembic through `0003`, Sentinel operator JWT/RBAC, producer key provisioning/rotation/revocation, and event, incident and alert APIs. |
| Implemented | Separate transactions for event acceptance and detection reconciliation, historical incident handling, alert acknowledgement, supported analyst audit writes, and local reevaluation for due and failed events. SQLite has regression coverage. The backend review records earlier disposable PostgreSQL verification. |
| Implemented | Producer bindings, detection and incident state are scoped to monitored accounts. Requests are bounded and authenticated producers share their quota across ingestion routes. |
| Implemented | On-demand, versioned numerical features for scoped authentication histories with explicit missingness, temporal coverage and replay provenance. [Task 010A feature schema](BEHAVIOURAL_FEATURE_SCHEMA.md) |
| Implemented | On-demand historical account profiles with UTC distributions, separate observed and candidate statistics, reversible candidate eligibility, per-family maturity and deterministic lineage. [Task 010B profile schema](BEHAVIOURAL_PROFILE_SCHEMA.md) |
| Implemented | Internal statistical comparisons of UTC authentication hours and high observed activity with explicit evidence gates, abstentions and read-only lineage. [Task 010C statistical schema](STATISTICAL_ANOMALY_SCHEMA.md) |
| Implemented | Internal offline datasets for controlled post-authentication experiments, with point-in-time features, chronological splits and training-only preprocessing. [Task 011A dataset schema](ML_DATASET_SCHEMA.md) |
| Implemented | Offline Isolation Forest training, trusted local model artifacts and continuous anomaly scoring for fictional authentication experiments. [Task 011B model schema](ML_MODEL_SCHEMA.md) |
| Implemented | Offline validation calibration and independent test evaluation of frozen models, with event and episode comparisons against existing detection methods. [Task 011C effectiveness report](ML_DETECTION_EFFECTIVENESS_REPORT.md) |
| Partial | Operators can trigger detection recovery, and later ingestion can reevaluate an affected account. Analyst roles have installation-wide read access. Alerts are persisted for API consumers. |
| Planned | Live website and Windows acquisition, browser recognition, network and approximate location analysis, behavioural profiles, statistical and ML anomalies, hybrid scoring, structured analyst feedback, evaluation, and controlled retraining. |

Cross-check the [implemented API reference](BACKEND_API_REFERENCE.md), [backend review](FINAL_BACKEND_REVIEW.md), and [telemetry assessment](AUTHENTICATION_TELEMETRY_ARCHITECTURE.md).

## Core future capabilities

Monitor real website and Windows authentication outcomes from authorized sources. Use first-party browser recognition, network observations and optional coarse IP geography as context. Build per-account behavioural profiles and compare each eligible login with that account’s history. Evaluate transparent statistical detectors and a shared Isolation Forest over personalized deviation features. Combine rule, statistical and model evidence under an evaluated scoring policy. Give analysts evidence, coverage and provenance for investigation, record feedback, and version, evaluate and deliberately promote or roll back models. See [behavioural intelligence architecture](BEHAVIOURAL_INTELLIGENCE_ARCHITECTURE.md).

## Scope boundaries

Sentinel must never collect passwords, OTP values, session tokens, authentication secrets, keystrokes, screen recordings, private messages, or unrelated browsing activity. This applies to event bodies, debug logs, buffers, exports and model datasets. Operational credentials authenticate requests through their designated security headers and must never enter telemetry records. Collection is limited to approved authentication systems and the minimum data needed for investigation. The initial product monitors and supports analyst decisions. Automatic account blocking and general employee surveillance are outside its scope.

## Functional requirements

| ID | Requirement and acceptance criteria |
| --- | --- |
| FR-01 | Identify and authenticate producers. Given a revoked key or a source mismatch, ingestion rejects the request and produces no event or detection state. A rotated key retains the authorized namespace. |
| FR-02 | Persist validated authentication outcomes. An invalid or out-of-policy envelope produces a controlled error. An accepted event survives a subsequent detection failure. An exact retry after restart preserves one stored event. |
| FR-03 | Isolate account history. Given the same external account ID in two namespaces, their histories, scores, incidents, locks and processing watermarks stay independent. |
| FR-04 | Observe actual website logins. Real accepted and rejected credentials emit the matching outcome with a stable per-attempt ID. Neither the payload nor delivery diagnostics contain authentication secrets. |
| FR-05 | Recognize consenting/authorized browsers using app-local first-party identifiers. Repeated use of the cookie reproduces the same identifier. Missing, expired or reset cookies support a new or unavailable observation. |
| FR-06 | Recover telemetry delivery. After a timeout, restart or recoverable outage, buffered records retry with their original IDs. Buffer overflow and permanent errors are observable. Authentication remains available when remote delivery fails. |
| FR-07 | Detect and explain suspicious activity. Seeded burst and novelty sequences show reproducible scores and reasons. On an eligible future hybrid event, the API identifies profile readiness, contributing evidence and model/feature version. Rule detections remain available when ML inference fails. |
| FR-08 | Support authorized investigation. An analyst can inspect incident evidence, distinguish current and historical records, update investigation state and acknowledge alerts. Unauthorized actors cannot read or mutate those records. |
| FR-09 | Monitor authorized Windows logons. Selected 4624 and 4625 records map to success and failure, resume from durable checkpoints, and tolerate duplicate delivery. A missing client IP is represented as absent. |
| FR-10 | Evaluate behavioural changes and feedback. Record analyst labels with provenance and allow reproducible time-based evaluation. Promotion requires a versioned comparison with rules and statistical baselines and a rollback path. |

## Non-functional requirements

| Area | Requirement and verification |
| --- | --- |
| Security | Use TLS, source-bound credentials, least privilege, audited changes, and restricted network exposure. Verify prohibited cross-role and cross-source operations. |
| Privacy | Minimize collection and restrict sensitive fields and exports. Verify by inspecting representative requests, storage, diagnostics and exported datasets for prohibited data. |
| Reliability | Use durable acceptance and idempotent replay. Exercise acknowledgement loss, concurrent delivery and restart. Report acceptance and evaluation independently. |
| Maintainability | Preserve module boundaries between source mapping, contract validation, storage, detection and presentation. Record versions and compatibility in contract fixtures and migration tests. |
| Explainability | Provide rule reasons and versioned behavioural evidence with clear uncertainty and maturity indicators. Verify that an analyst can trace a sample incident to its authorized events. |
| Testability | Use synthetic fixtures, isolated databases, deterministic clocks and failure injection. Verify detector parity, SQLite and PostgreSQL migration behavior, and access controls in CI or a disposable environment. |
| Performance | Set and measure a deployment request budget, peak ingestion rate, queue age, and detection latency on credible volumes. Include long-history and hot-identity cases. Establish thresholds after collecting pilot workload measurements. |
| Data retention | Approve separate limits for raw events, buffers, incident evidence, backups and derived profiles. Verify expiry, supported deletion/hold behavior, and the effect on references and replay protection. |
| Failure recovery | Test producer restart, database unavailability, and detection rollback and replay. Document restore procedures and measure recovery lag and event loss against approved objectives. |

## Product limitations

False positives and false negatives are expected. Shared credentials can make multiple legitimate users look anomalous and can obscure compromise. New or infrequently used accounts may have too little history to establish normal behaviour. VPNs, proxies, NAT and dynamic addresses can create new observations for familiar activity or make different endpoints look similar. Browser cookies can be deleted, rotated, copied, blocked or isolated by private browsing, and a shared browser can represent multiple people. IP location is approximate and may describe a network exit rather than a user location. Monitoring covers the authorized sources and the events they actually deliver. See the [development roadmap](DEVELOPMENT_ROADMAP.md) for release gates.
