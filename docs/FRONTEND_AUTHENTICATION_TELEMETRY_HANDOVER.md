# Analyst frontend authentication telemetry handover

This handover covers the existing Sentinel operator API. Employee credentials and sessions belong to the standalone Django employee portal. The browser-facing analyst integration uses an operator bearer token and calls Sentinel. Producer keys stay on the delivery-worker side. The 009F tests used the live APIs with separate fictional viewer, analyst and administrator accounts. Frontend source and any separate frontend branch were outside the verification. [Backend API reference](BACKEND_API_REFERENCE.md)

## Routes and authorization

| Action | Route | Role |
| --- | --- | --- |
| Sign in, then resolve the active profile | `POST /api/v1/auth/login`, `GET /api/v1/auth/me` | Operator |
| List/filter events or open an event | `GET /api/v1/events`, `GET /api/v1/events/{event_id}` | Viewer, analyst, admin |
| Populate the namespace selector | `GET /api/v1/authentication-namespaces` | Viewer, analyst, admin |
| Read incidents and linked evidence | `GET /api/v1/incidents`, `GET /api/v1/incidents/{incident_id}` | Viewer, analyst, admin |
| Read alerts and linked incident | `GET /api/v1/alerts`, `GET /api/v1/alerts/{alert_id}` | Viewer, analyst, admin |
| Acknowledge an alert | `PATCH /api/v1/alerts/{alert_id}` | Analyst, admin |
| Change incident disposition or description | `PATCH /api/v1/incidents/{incident_id}` | Analyst, admin |
| List operators and change a role | `GET /api/v1/auth/users`, `PATCH /api/v1/auth/users/{user_id}/role` | Admin |

Use `Authorization: Bearer <token>` on protected requests. Login returns `access_token`, `token_type`, `username`, `user_id` and `role`. The active server-side account is authoritative. Handle 401 as missing, expired or invalid operator access and 403 as insufficient permission. Sending operator authentication to ingestion or a producer key to operator routes does not grant access. Public registration currently creates viewers. Namespace filtering narrows an installation-wide read and supplies no tenant access boundary.

## Explorer and investigation

- List calls return `total`, `limit`, `offset` and `items`. Default page size is 50 and maximum 200. Reset offset when filters change. A successful empty page has an empty `items` array.
- The namespace list returns `id` and `slug`. Send the namespace ID in `namespace_id` filters. Use `account_id` for stable internal identity and show `user_id` as the source-issued identifier. The same external ID can appear in two namespaces.
- Event filters include exact `user_id`, `namespace_id`, `source`, `event_type`, `ip_address` and time ranges. Event `timestamp` is observed authentication time. `created_at` is server storage time. Both serialize as UTC with a `Z` suffix. An optional device identifier is first-party browser recognition context.
- Show `pending` and `failed` with a null `detection_result`. A stored event can be pending or failed while its outbox state is delivered. Show a score of zero only for a result that contains zero. Evaluated results supply `risk_score`, `severity`, `reasons` and `detector_version`. Preserve event risk separately from incident risk.
- Incident details embed `events`. Show `signals` and `explanations` for the correlated incident. Valid dispositions are `open`, `investigating`, `resolved`, and `false_positive`. Keep evidence and incident details refreshable after delayed delivery or authorized analytical actions.
- Submit `{"is_acknowledged":true}` for acknowledgement and allow the server to use the authenticated username. The API accepts a caller-supplied display attribution as well. The audit actor is the authoritative operator. There is no public audit-history route in this version. Local audit rows recorded the real actor during the 009F rehearsal.
- Incident and alert lists return current records by default. Use `include_historical=true` for explicit historical views. Observe `is_current`, optional `superseded_by_id` and `archive_reason`. A superseded incident can remain readable by ID. Mixed archived legacy history may lack a namespace or account ID.
- Distinguish loading, a successful empty result, 404 for missing details, 422 input validation and 503 storage unavailability where supported. Queue diagnostics and producer operations use local management commands. The frontend should present only available API information.

## Redacted excerpts from the verified responses

These excerpts retain observed fields and values relevant to the UI. Opaque identifiers are shortened to labels, timestamps are omitted, and the evidence array is reduced to one example.

```json
{
  "event_id": "<combined-success-id>",
  "namespace_id": "<portal-lab-namespace-id>",
  "account_id": "<portal-lab-account-id>",
  "user_id": "<fictional-employee-uuid>",
  "event_type": "LOGIN_SUCCESS",
  "source": "portal-lab",
  "detection_status": "evaluated",
  "detection_result": {
    "risk_score": 55,
    "severity": "HIGH",
    "detector_version": "1.0.0"
  }
}
```

```json
{
  "incident_id": "<incident-id>",
  "risk_score": 55,
  "severity": "HIGH",
  "status": "investigating",
  "is_current": true,
  "signals": ["failed_login_burst", "unfamiliar_device"],
  "events": [{"event_id": "<combined-success-id>", "event_type": "LOGIN_SUCCESS"}]
}
```

```json
{
  "alert_id": "<alert-id>",
  "incident_id": "<incident-id>",
  "severity": "HIGH",
  "is_acknowledged": true,
  "acknowledged_by": "analyst.demo",
  "is_current": true
}
```

The incident initially linked six events. A delayed contributing failure expanded the link set to seven. The same incident stayed current with its disposition and alert acknowledgement. Treat this verified outcome as one same-incident reconciliation case. If evidence instead splits, merges or supersedes findings, existing server history and disposition policies apply. [009F report](009F_AUTHENTICATION_INTEGRATION_VERIFICATION.md) · [Transaction and reconciliation policy](DATABASE_MIGRATIONS_AND_TRANSACTIONS.md)
