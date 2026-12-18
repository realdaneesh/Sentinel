# Task 009D telemetry handover

The employee login view creates one immutable `LoginOutcome` after a complete server-side credential check. The adapter converts a known employee outcome to canonical v1 JSON and makes one synchronous server-to-server POST to `/api/v1/events`. Sentinel attributes the event to the namespace bound to the producer key, persists it, and runs its existing detection path. Login, logout, and employee sessions remain portal operations. [Mapping and observation](../demo_apps/employee_portal/employees/telemetry.py) · [HTTP transport](../demo_apps/employee_portal/employees/telemetry_transport.py)

## Mapping and privacy

| Canonical field | Portal observation |
| --- | --- |
| `schema_version` | `1.0` |
| `event_id` | Original outcome UUID in string form |
| `user_id` | Stable employee UUID in string form |
| `event_type` | `LOGIN_SUCCESS` or `LOGIN_FAILURE` from the credential check |
| `timestamp` | Original outcome instant serialized in UTC with a `Z` suffix |
| `source` | Operator-configured authorized alias |
| `ip_address` | Normalized IPv4 or IPv6 address from `REMOTE_ADDR`, when valid |
| `failure_reason` | Generic `authentication_rejected` for known-account failures |

Inactive employees use the same failed outcome and generic reason as known employees with incorrect passwords. Unknown accounts and staff credentials entered on the employee login page have no monitored employee UUID. They increment one fixed-minute counter under a process-local lock. The counter stores one bounded integer, resets on the next minute or restart, and is independent across workers. A local diagnostic marks the first attempt in each window. The count is accessible inside the portal process. There is no per-identifier or per-network history, and these attempts cannot contribute to existing Sentinel per-account detection. Django admin login, incomplete forms, CSRF rejections, throttled requests, and logout are outside this flow.

The portal ignores `X-Forwarded-For`, `Forwarded` and `X-Real-IP`. Missing, malformed or scoped addresses are omitted. Loopback addresses describe the test connection. A reverse proxy would cause `REMOTE_ADDR` to describe its own connection to the app, so an approved trusted-proxy topology is needed before interpreting upstream client IPs. The payload excludes device identifiers, credentials, cookies, profile details and internal namespace IDs.

Example known-account failure with a direct IPv4 peer

```json
{
  "schema_version": "1.0",
  "event_id": "50b7f48a-b60a-4be0-8033-97ce2bf7b735",
  "user_id": "a3463698-c999-41e4-bad7-65e13c7387b7",
  "event_type": "LOGIN_FAILURE",
  "timestamp": "2026-12-18T08:00:00Z",
  "source": "employee-portal",
  "ip_address": "127.0.0.1",
  "failure_reason": "authentication_rejected"
}
```

## Configuration and acknowledgements

Set the following variables in the portal server process. Invalid enabled configuration stops Django startup with a redacted error. See the [example environment](../demo_apps/employee_portal/.env.example).

| Variable | Default or requirement |
| --- | --- |
| `PORTAL_SENTINEL_ENABLED` | `0`. Set `1` to enable one attempt per known outcome. |
| `PORTAL_SENTINEL_BASE_URL` | Required when enabled. HTTPS origin or loopback HTTP origin, with no credentials, path, query or fragment. |
| `PORTAL_SENTINEL_API_KEY` | Required when enabled. Use the key for the dedicated logical producer. |
| `PORTAL_SENTINEL_SOURCE` | Required when enabled. Supply the exact authorized alias. |
| `PORTAL_SENTINEL_CONNECT_TIMEOUT` | `0.25` seconds, range `0.05`–`2`. Used for socket connect and write operations. |
| `PORTAL_SENTINEL_READ_TIMEOUT` | `0.75` seconds, range `0.05`–`3`. Shared deadline across response headers and body. |

The transport uses the Python standard library, verifies certificate and host identity on HTTPS, and follows no redirects. It sends the producer key only in `X-Sentinel-Producer-Key` and caps acknowledgement bodies at 32 KiB. A `201 accepted` or `200 duplicate` acknowledges durable storage only with a matching v1 event ID and a valid response envelope. Null detection results can mean deferred or failed processing. Authorized operators can inspect `detection_status` through the event read API. [Ingestion contract](API_CONTRACTS.md)

| Condition | Delivery disposition |
| --- | --- |
| `400`, `401`, `403`, `409`, `413`, `415`, `422` | Rejected, with no automatic replay. Disabled or revoked credentials can return `401`. A conflict never counts as delivery. |
| `408`, `429`, `5xx`, connection error or timeout | Retry candidate for 009E. Parse a valid `Retry-After` delta or date when supplied. |
| Redirect or certificate verification error | Rejected and requires configuration review. |
| Malformed, truncated, mismatched or ambiguous acknowledgment | Delivery unconfirmed. Preserve the event ID and payload if a later sender retries. |

Portal diagnostics record a fixed result code, opaque event UUID, HTTP status and detection availability. They exclude credential values, response bodies, customer identifiers and exception contents. Known failures and unknown failures receive the same browser response and the same minimum configured delay when telemetry is enabled. Synchronous networking adds latency. The OS resolver and network scheduling can exceed the socket timing budget for non-loopback hosts. Use the temporary sender only for authorized local testing. An outage can lose telemetry, including when a request outlives the acknowledgement.

## Run both applications on Windows

Use two PowerShell windows starting at the repository root. The first window generates a new disposable Sentinel SQLite path. `DATABASE_URL` is also set explicitly so subsequent provisioning targets that same database. Keep the printed producer key in the trusted shell and enter it privately in the second window.

```powershell
$sentinel009dDir = Join-Path (Resolve-Path .).Path ('sentinel-pytest\009d-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $sentinel009dDir | Out-Null
$env:DATABASE_URL = 'sqlite:///' + ((Join-Path $sentinel009dDir 'telemetry.sqlite3') -replace '\\','/')
$env:ENVIRONMENT = 'development'
$env:DEBUG = 'false'
$env:SECRET_KEY = .\.venv\Scripts\python.exe -c 'import secrets; print(secrets.token_urlsafe(64))'
.\.venv\Scripts\python.exe -m backend.migrate upgrade --database-url $env:DATABASE_URL
.\.venv\Scripts\python.exe -m backend.manage create-namespace --slug employee-portal-demo --name 'Employee portal demo'
.\.venv\Scripts\python.exe -m backend.manage add-source-alias --namespace employee-portal-demo --source employee-portal
.\.venv\Scripts\python.exe -m backend.manage provision-producer --namespace employee-portal-demo --source employee-portal --name portal-demo
.\.venv\Scripts\python.exe -m backend.manage bootstrap-admin --username demo-operator
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Create the portal virtual environment first if needed. [Portal setup](../demo_apps/employee_portal/README.md#run-on-windows)

```powershell
Set-Location .\demo_apps\employee_portal
$env:PORTAL_SECRET_KEY = .\.venv\Scripts\python.exe -c 'import secrets; print(secrets.token_urlsafe(64))'
$env:PORTAL_DEBUG = '1'
$env:PORTAL_ALLOWED_HOSTS = '127.0.0.1,localhost'
$env:PORTAL_DB_NAME = 'telemetry-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
$env:PORTAL_SENTINEL_BASE_URL = 'http://127.0.0.1:8000'
$env:PORTAL_SENTINEL_SOURCE = 'employee-portal'
$portal009dInput = Read-Host -AsSecureString 'Enter the dedicated disposable producer key'
$env:PORTAL_SENTINEL_API_KEY = [System.Net.NetworkCredential]::new('', $portal009dInput).Password
Remove-Variable portal009dInput
$env:PORTAL_SENTINEL_ENABLED = '1'
.\.venv\Scripts\python.exe manage.py check
.\.venv\Scripts\python.exe manage.py migrate --noinput
.\.venv\Scripts\python.exe manage.py provision_employee --username riley.demo --display-name 'Riley Demo' --department Operations
.\.venv\Scripts\python.exe manage.py runserver 127.0.0.1:8001 --noreload
```

Use a fictional employee password. A confirmed event is visible to an authorized operator at `GET /api/v1/events`, optionally scoped by `namespace_id`. Use the Sentinel operator token for reads. After testing, stop the servers and remove the producer key from the portal shell with `Remove-Item Env:PORTAL_SENTINEL_API_KEY`.

## Verified loopback scenarios

- Successful and failed employee authentications automatically produced events in the `employee-portal-demo` namespace. The authorized API returned their original event UUIDs, employee UUID, outcomes and timestamps. Chrome repeated one failure and one success, and both matched persisted event records.
- Five known failures triggered the burst at 35 points. A subsequent genuine login using IPv6 loopback after the IPv4 baseline added unfamiliar-IP evidence and produced a HIGH incident at 55 points with one HIGH alert. Detection thresholds stayed at their existing values.
- An unknown account was rejected, logged the beginning of its aggregate window, and added no Sentinel event. Invalid credentials for the producer and an unauthorized source produced `401` and `403` while valid employee credentials still worked.
- Exact replay returned `200 duplicate`, and changed content under the same ID returned `409`. Event and incident evidence counts stayed stable. After the disposable Sentinel server stopped, correct credentials still established a portal session and incorrect credentials still failed. The portal reported bounded delivery failures without an acknowledgement.

## Task 009E

Persist mapped events with their original IDs before attempting delivery. Add a bounded outbox, a separate sender with retry scheduling and `Retry-After` support, and operator visibility into queue and delivery state. Keep authenticated responses independent of the sender. Implement first-party browser recognition through the approved cookie policy and map it to `device_id` only when available.
