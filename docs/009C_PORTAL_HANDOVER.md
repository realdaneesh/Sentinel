# Task 009C portal handover

The employee portal runs on `127.0.0.1:8001` with its own Django accounts, SQLite database and sessions. Its pages show employee account details. Portal superusers administer employee accounts through Django admin. The [portal README](../demo_apps/employee_portal/README.md) contains PowerShell setup, migration, provisioning and test commands.

## Authentication and identity

Django checks credentials and rotates the session at sign-in. Incorrect credentials, unknown usernames, inactive users and staff attempting employee login receive the same error. An employee must authenticate to reach the dashboard. Deactivation invalidates earlier sessions, including after reactivation. Logout is a CSRF-protected POST that flushes the session. The stable employee UUID stays with the account across username and display-name changes. Use its string form as the future canonical `user_id`.

## Local outcome interface

`EmployeeLoginView.observe_outcome` emits `employee_login_observed` after a real successful login or a complete failed credential check. The immutable `LoginOutcome` carries a server-generated event UUID, aware UTC timestamp, server-derived success flag and optional employee UUID. Receivers get no raw request or authentication secrets. Incomplete forms, throttled requests, CSRF rejections, logout and Django admin login sit outside this hook. [Login view](../demo_apps/employee_portal/employees/views.py) · [Outcome type](../demo_apps/employee_portal/employees/outcomes.py)

A failed check for a known employee retains their UUID, including if the account is inactive. Unknown usernames and staff on the employee login surface produce no monitored UUID. Task 009D should count those attempts locally in aggregate and omit canonical events. The local outcome carries no submitted identifier and creates no account.

## Task 009D adapter

Provision an application namespace and exact alias such as `portal-web` on an isolated Sentinel instance. Keep the key in server-side configuration and send it in the `X-Sentinel-Producer-Key` header for canonical ingestion. Map the existing UUID and UTC timestamp directly, derive `event_type` from the outcome, and supply the configured source alias. Sentinel resolves authoritative scope from the key. [Namespace provisioning](IDENTITY_NAMESPACE_MIGRATION.md) · [Ingestion contract](API_CONTRACTS.md)

```json
{
  "schema_version": "1.0",
  "event_id": "40b5eec9-2569-4f1d-a7c9-311ec5b51132",
  "user_id": "a3463698-c999-41e4-bad7-65e13c7387b7",
  "event_type": "LOGIN_SUCCESS",
  "timestamp": "2026-12-18T08:00:00Z",
  "source": "portal-web"
}
```

Capture client context at the view boundary while the request is available. Add only a validated IP from the direct peer or an explicitly trusted proxy. Omit optional fields when unavailable. Future browser recognition can populate `device_id`. Use only an approved coarse, bounded failure reason if needed. Keep raw request data and speculative identifiers outside the event.

Verify success and known-account failure against a local sink or approved isolated Sentinel instance. Task 009E owns the durable outbox, retry worker and browser recognition. The portal runs without a subscriber or a configured Sentinel connection. Keep it on loopback until the [deployment requirements](../demo_apps/employee_portal/README.md#security-and-telemetry) are satisfied.
