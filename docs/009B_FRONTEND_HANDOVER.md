# Task 009B frontend handover

Tanish’s dashboard should use `account_id` for an authentication account, `namespace_id` for its scope and `user_id` as the source’s external display identifier. Two records can both display `EMP001` and refer to different accounts. Show the namespace name beside that display ID in event, incident and alert views. Keep existing event, incident and alert IDs for links.

## Read APIs

| Endpoint | Additions |
| --- | --- |
| `GET /api/v1/authentication-namespaces` | List of namespaces containing `id`, `slug`, `name`, `kind`, and `is_active`. Uses the same viewer/analyst/admin access as event reads. |
| `GET /api/v1/events` and detail | Add `account_id` and `namespace_id`. List accepts exact `namespace_id` in addition to `source` and `user_id`. |
| `GET /api/v1/incidents` and detail | Add `account_id`, `namespace_id`, and nullable `archive_reason`. List accepts exact `namespace_id`, including alongside existing historical filters. Detail includes contributing events. |
| `GET /api/v1/alerts` and detail | Add account and namespace context inherited from the incident. List accepts exact `namespace_id`. Detail retains the nested incident. |
| Incident and alert PATCH | Existing request shapes and authorization stay supported. Successful responses include the same new context as details. |

An example filter is `GET /api/v1/events?namespace_id=279208dfc42d4ebba54ba46b69d25336&user_id=EMP001`. A bare `user_id` query can match several namespaces. Scope filters narrow results but do not enforce tenant permissions. Existing operator roles still read installation-wide. A producer key grants ingestion only. Opaque IDs are not UI labels. A legacy namespace is archival-only. Mixed historical incidents and linked alerts can have null account and namespace IDs. Use the historical list without a namespace filter to find those incidents, and link to each contributing event’s own namespace context.

## JSON examples

Canonical producer input is unchanged. The provider sends its authorized source alias, using its key in the header.

```json
{
  "schema_version": "1.0",
  "event_id": "evt-frontend-example",
  "user_id": "EMP001",
  "event_type": "LOGIN_SUCCESS",
  "timestamp": "2026-12-16T08:00:00Z",
  "source": "portal-web"
}
```

A durable acceptance can still have deferred detection.

```json
{
  "schema_version": "1.0",
  "event_id": "evt-frontend-example",
  "status": "accepted",
  "detection_result": null
}
```

Example authorized event detail for that accepted record.

```json
{
  "account_id": "d0821d64172c428ca56fab3f8b199677",
  "namespace_id": "279208dfc42d4ebba54ba46b69d25336",
  "event_id": "evt-frontend-example",
  "user_id": "EMP001",
  "timestamp": "2026-12-16T08:00:00Z",
  "event_type": "LOGIN_SUCCESS",
  "source": "portal-web",
  "ip_address": null,
  "device_id": null,
  "failure_reason": null,
  "detection_status": "pending",
  "detection_result": null,
  "created_at": "2026-12-16T07:59:55Z"
}
```

Distinguish pending, failed, and evaluated results. Live incident and alert lists still default to current data. Historical detail URLs remain stable. The historical indicator and archive reason describe the record’s treatment after migration, while the existing investigation status and acknowledgement retain the analyst’s decision.

## Errors and compatibility

Existing JWT and RBAC semantics, pagination, lookup URLs and authorized same-namespace replay remain. Ingestion errors include `400 INVALID_BODY_FRAMING`, `413 PAYLOAD_TOO_LARGE`, `415 UNSUPPORTED_CONTENT_ENCODING`, and `429 RATE_LIMITED` with a `Retry-After` header in seconds. `409 EVENT_ID_CONFLICT` returns the same generic response for a foreign namespace. `422 VALIDATION_ERROR` covers invalid convenience statuses and excessive failure reasons. `401` and `403` retain their authorization behavior. These ingestion responses belong to server-side adapters. The dashboard uses the authenticated read APIs and needs no producer credential.

```json
{
  "error": {
    "code": "RATE_LIMITED",
    "message": "Producer quota exceeded",
    "details": [{"field": "$", "code": "rate_limited"}]
  }
}
```

See the [API reference](BACKEND_API_REFERENCE.md), [ingestion contract](API_CONTRACTS.md), and [namespace migration](IDENTITY_NAMESPACE_MIGRATION.md).
