# Task 009E durable telemetry and browser recognition

The Django portal maps a completed employee credential check to a v1 event and commits it to the portal's SQLite outbox. A separately started management command claims and sends the original event to Sentinel. The portal runtime has no Sentinel imports or database access. The worker reuses the verified 009D HTTP transport with certificate and hostname verification, redirect rejection and a bounded acknowledgement body. Sentinel remains authoritative for storage and detection. See the [v1 schema](EVENT_SCHEMA.md), [HTTP contract](API_CONTRACTS.md) and [producer registration](IDENTITY_NAMESPACE_MIGRATION.md).

## Persistence and delivery

Migration `employees.0002_telemetry_outbox` creates the UUID-keyed outbox, due/lease/retention indexes and state constraints. SQLite triggers cap the payload at 2,048 bytes and binding at 1,536 bytes and prevent updates to the UUID, canonical JSON, binding and creation time. The creation time is captured with the original outcome and also starts the event-age budget. The migration adds an independent table. Apply it to a disposable database first and schedule any existing portal upgrade with the database owner's approval.

The current portal runs in autocommit. After credential verification and before session login processing on success, the view invokes outbox persistence once. A successful enqueue commits in its own SQLite write. Django applies its normal login and session logic independently. A crash after verification and before commit can lose the event. A crash or session failure after the outbox commit can leave a recorded successful credential check without a completed browser sign-in. A telemetry database error or full queue logs a sanitized warning and the response continues when the underlying authentication and session database operations still work. There is a 100 ms local response floor for known and unknown complete failures when telemetry is enabled. SQLite locks or other costs can exceed that floor. Throttled, incomplete and CSRF-rejected requests produce no outbox row. Unknown-account checks increment a bounded process-local count. With telemetry disabled the portal skips known-account enqueue and the worker refuses to start. Existing rows remain available for local inspection.

| State | Transition |
| --- | --- |
| `pending` | Admitted and eligible for an initial claim. |
| `in_flight` | Claimed under a random lease token. A claim consumes one attempt before HTTP. |
| `retry` | Temporary or ambiguous outcome. Eligible at the recorded time or for an age-expiry transition. |
| `delivered` | A valid `201 accepted` or `200 duplicate` matched the event ID and envelope. Timestamp records the local confirmation. |
| `dead_letter` | Permanent rejection, binding mismatch, expired event or exhausted attempts. The row retains a sanitized reason and most recent known failure. |

Claims use compare-and-set SQLite updates. A worker sends only after the atomic claim statement completes, with no SQLite transaction open. The 60-second lease permits reclaim after a crash. Completion requires the claim's token and an unexpired lease. Attempts run in one child process at a time. Connect and read settings are per transport phase, and DNS, connection setup and writes are covered by a separate 10-second subprocess wait limit and child watchdog. Platform process creation and cleanup can take additional time. If a stalled worker later receives a reply after another worker claims the same event, the stale update cannot replace the newer state. Use **one continuous worker per portal database** in this demo. The tests cover concurrent writers and competing claims. Operate with the same settings and clock for all processes on the same host and local disk. SQLite serializes writes. [SQLite isolation](https://www.sqlite.org/isolation.html) · [Python subprocess timeouts](https://docs.python.org/3.14/library/subprocess.html)

The worker waits 250 ms after each HTTP attempt and polls every second by default. `--once` runs one bounded pass. `--poll` accepts 0.1–60 seconds and `--batch-size` accepts 1–100, default 20. Ctrl+C requests shutdown after the current attempt and state update. A forced termination leaves a claim for expiry and recovery.

## Retry, storage and recovery defaults

| Setting | Default and behavior |
| --- | --- |
| `PORTAL_OUTBOX_RETRY_INITIAL` | 2 seconds. The first delay is uniformly distributed over 1–2 seconds. |
| `PORTAL_OUTBOX_RETRY_MAX` | 900 seconds. Exponential delay doubles per consumed attempt, with equal jitter up to the cap. A valid `Retry-After` supplies a minimum up to the cap, with extra jitter when room remains. |
| `PORTAL_OUTBOX_MAX_ATTEMPTS` | 12 claims in one automatic delivery cycle. |
| `PORTAL_OUTBOX_MAX_AGE` | 86,400 seconds since authentication. Eligibility ends at expiry. An attempt started within budget may still confirm delivery. |
| `PORTAL_OUTBOX_MAX_ACTIVE` | 1,000 pending, retry and in-flight rows. |
| `PORTAL_OUTBOX_MAX_TOTAL` | 5,000 rows across all states. These cap the logical payload and binding at about 17.1 MiB combined, plus row metadata and indexes. SQLite file size, journals, sessions, backups and free pages have separate disk costs. |
| `PORTAL_OUTBOX_DELIVERED_RETENTION` | 86,400 seconds since confirmation. The worker removes up to one batch at startup and at most once per minute. |
| `PORTAL_OUTBOX_DEAD_RETENTION` | 604,800 seconds since terminal transition. Cleanup requires explicit operator confirmation. |

Admission and requeue capacity checks are part of their write statements. Saturation preserves existing rows and logs `queue_full` for each new known outcome the portal could not store. Queue status exposes current depth, limits, oldest active age, binding mismatch and expired active rows. Delivered cleanup selects only confirmed rows outside retention. Dead cleanup is explicit and only selects terminal rows beyond the approved cutoff. Ordinary cleanup leaves pending, retry and leased events in place.

Connection failures, deadlines, 408, 429, 5xx and malformed or unavailable acknowledgements can be retried. Invalid payloads, redirects, certificate failures, unauthorized producers or sources and 409 conflicts are terminal. A temporarily misconfigured installation may dead-letter many rows. Stop the worker when investigating widespread terminal errors. Protect queue access, review and alert on sanitized logs, and set a documented disk and retention policy before organizational deployment.

## Destination binding and lost acknowledgements

Each row binds the normalized origin, operator-assigned installation label, namespace slug, exact source alias and public producer ID. Restart both processes after coordinated configuration changes. A changed binding cannot send old rows and results in a visible mismatch on inspection or claim. Supported producer-key rotation changes the secret portion while retaining the producer ID. Restore the original configuration and use the backend's established rotation procedure when correcting an invalid key. Requeue one record at a time after reviewing it. Eligible reasons are binding mismatch, invalid producer, forbidden source and certificate error. Requeue requires the original binding, unexpired event and free active capacity. It resets the automatic attempt budget and preserves the canonical event, event ID and age clock. Investigate conflicts separately.

The installation and namespace labels are local assertions. The v1 acknowledgement does not attest to those labels. Operators must verify the HTTPS endpoint and actual producer-to-source/namespace registration. Deliberately cloning producer data or redirecting the same trusted origin to a different installation can defeat the local check. Provision distinct producers for distinct installations and identity namespaces. A change requiring a different producer ID cannot redirect the existing queue.

The worker can lose an acknowledgement after Sentinel has durably accepted the event. Replaying the same ID and canonical payload can receive an authorized duplicate response, which confirms storage and is marked delivered. A conflicting 409 leaves the original Sentinel event untouched and goes to dead letter. Retries can submit an event more than once, and delivery can end unconfirmed. A successful response may include a null detection result when Sentinel processing is pending or failed. Inspect Sentinel's event processing status through the authorized read API.

## Browser recognition

Set a separate stable `PORTAL_RECOGNITION_KEY` to enable the cookie. A first GET or POST to the employee login view issues a 256-bit random token when no valid token is supplied. Django timestamp signing validates integrity and age with a distinct purpose from keyed device ID derivation. A valid token yields a 74-character `portal-v1-…` identifier scoped to the original installation, namespace, source and producer binding. The recognition key is independent from Django's application signing key. The worker sends the captured ID embedded in the original event. [Django signing](https://docs.djangoproject.com/en/5.2/topics/signing/) · [Django cookie options](https://docs.djangoproject.com/en/5.2/ref/request-response/#django.http.HttpResponse.set_cookie)

The persistent cookie lasts 30 days by default. It uses HttpOnly, SameSite=Lax, path `/` and host-only scope. HTTPS mode uses Secure and a `__Host-` prefix. Loopback debug mode uses a separate name and allows HTTP. The portal replaces invalid or expired values. Logging out or rotating a session leaves recognition in place. A cookie blocked or cleared by the browser, a different profile, a private context or key rotation starts a new recognition series. A copied valid cookie can produce the same identifier. Different employees can share a browser while Sentinel keeps their histories separate. A familiar identifier supplies no proof of identity or possession of a physical device. The portal still verifies credentials on every login. The outbox and operator output exclude raw cookies, credentials, hashes, session identifiers, CSRF tokens, unknown usernames and unrelated profile or browsing data. Approve employee notice, collection scope, retention, authorization to view data, and recognition key custody before organizational use.

## Windows PowerShell startup

Run these from the repository root with the root and portal virtual environments installed from their respective requirements. Use fictional accounts and bind both web services to loopback. The first shell starts Sentinel.

```powershell
$lab = Join-Path (Resolve-Path .).Path ('sentinel-pytest\009e-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $lab | Out-Null
$env:DATABASE_URL = 'sqlite:///' + ((Join-Path $lab 'sentinel.sqlite3') -replace '\\','/')
$env:ENVIRONMENT = 'development'
$env:DEBUG = 'false'
$env:SECRET_KEY = .\.venv\Scripts\python.exe -c 'import secrets; print(secrets.token_urlsafe(64))'
.\.venv\Scripts\python.exe -m backend.migrate upgrade --database-url $env:DATABASE_URL
.\.venv\Scripts\python.exe -m backend.manage create-namespace --slug employee-portal-demo --name 'Employee portal demo'
.\.venv\Scripts\python.exe -m backend.manage add-source-alias --namespace employee-portal-demo --source employee-portal
.\.venv\Scripts\python.exe -m backend.manage provision-producer --namespace employee-portal-demo --source employee-portal --name portal-demo
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

In a separate shell configure the portal. Use a unique installation label for this disposable Sentinel installation. Enter the generated producer key at the private prompt. Start the portal and worker with the same database name, signing key, binding, producer key and queue settings. Preserve the portal recognition key across portal restarts.

```powershell
Set-Location .\demo_apps\employee_portal
$env:PORTAL_SECRET_KEY = .\.venv\Scripts\python.exe -c 'import secrets; print(secrets.token_urlsafe(64))'
$env:PORTAL_RECOGNITION_KEY = .\.venv\Scripts\python.exe -c 'import secrets; print(secrets.token_urlsafe(64))'
$env:PORTAL_DEBUG = '1'
$env:PORTAL_ALLOWED_HOSTS = '127.0.0.1'
$env:PORTAL_DB_NAME = '009e-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
$env:PORTAL_SENTINEL_ENABLED = '1'
$env:PORTAL_SENTINEL_BASE_URL = 'http://127.0.0.1:8000'
$env:PORTAL_SENTINEL_SOURCE = 'employee-portal'
$env:PORTAL_SENTINEL_NAMESPACE = 'employee-portal-demo'
$env:PORTAL_SENTINEL_INSTALLATION = 'lab-' + [guid]::NewGuid().ToString('N')
$producerInput = Read-Host -AsSecureString 'Disposable Sentinel producer key'
$env:PORTAL_SENTINEL_API_KEY = [System.Net.NetworkCredential]::new('', $producerInput).Password
Remove-Variable producerInput
.\.venv\Scripts\python.exe manage.py check
.\.venv\Scripts\python.exe manage.py migrate --noinput
.\.venv\Scripts\python.exe manage.py provision_employee --username riley.demo --display-name 'Riley Demo'
```

From that configured shell, open a third PowerShell window for the worker. It inherits the portal directory and environment. In the new window run the worker, and then start the portal in the original portal window.

```powershell
# Open the interactive worker PowerShell from the configured portal shell
Start-Process powershell.exe -WorkingDirectory (Get-Location).Path
# Run in the new worker window
.\.venv\Scripts\python.exe manage.py send_telemetry --poll 1 --batch-size 20
# Run in the original portal window
.\.venv\Scripts\python.exe manage.py runserver 127.0.0.1:8001 --noreload
```

Open `http://127.0.0.1:8001/login/`. Use Ctrl+C in the worker window to stop delivery. In a configured portal or worker shell use these commands.

```powershell
.\.venv\Scripts\python.exe manage.py telemetry_queue status
.\.venv\Scripts\python.exe manage.py telemetry_queue retries --limit 20
.\.venv\Scripts\python.exe manage.py telemetry_queue dead --limit 20
.\.venv\Scripts\python.exe manage.py send_telemetry --once --batch-size 20
.\.venv\Scripts\python.exe manage.py telemetry_queue cleanup --limit 100
# After restoring the original authorized binding and selecting an eligible event
$eventId = Read-Host 'Reviewed event UUID'
.\.venv\Scripts\python.exe manage.py telemetry_queue requeue $eventId
# After reviewing terminal retention and obtaining disposal approval
.\.venv\Scripts\python.exe manage.py telemetry_queue cleanup --dead --confirm --limit 100
```

## Verification and Task 009F

Run the disposable integration and timing workload from the repository root. It uses independently started loopback services, generated training fixtures and ignored database and log paths.

```powershell
.\.venv\Scripts\python.exe -m demo_apps.employee_portal.verify_telemetry
.\.venv\Scripts\python.exe -m pytest tests -q
```

For an interactive browser run, use the disposable three-process setup. Sign in, sign out and sign in again in the same context, then repeat in a separate private context. Compare the delivered `device_id` values for the same fictional account. Clear the recognition cookie for the test site and repeat to check reset behavior.

The portal suite passed 51 tests, up from the 34-test baseline. Django system checks, new-database migrations, `0001` to `0002` upgrade with three existing fixture accounts, and dependency checks passed. The backend default run passed 392 tests, skipped eight opt-in PostgreSQL cases, and emitted eight warnings from existing tests or dependencies. Task 009E changed only portal code and documentation. The HTTP run validated the v1 payload, successful and failed logins during a backend outage, pending delivery after restarting the worker, and browser recognition after restarting the portal. An eight-row cap preserved the existing backlog and emitted a sanitized saturation warning while a valid login continued.

Cookie behavior was verified in the portal suite and with independent loopback HTTP cookie jars. A headless Chrome run stalled in the browser environment. Interactive Chrome reached the disposable portal, and automatic approval review blocked submitting the fictional credentials. Interactive sign-in verification remains pending specific approval.

Sentinel scored the repeated recognized browser at 0 and a new browser at 20 after a prior successful observation. A five-failure burst scored 35. A subsequent unfamiliar successful login scored 55 and correlated to a HIGH incident at 55 with six evidence links and one HIGH alert. The relay dropped the 201 after backend acceptance. The worker scheduled a retry and received a confirmed duplicate, with the same stored event, result and incident evidence. A changed payload for that ID produced 409. A second producer and namespace gave the same employee UUID a separate account and no inherited novelty. In the delayed scenario the later success initially scored 0 and reconciled to 20 after an earlier event arrived. Both retained their authentication timestamps.

### Local performance

Measured on Windows 11 build 26100, Intel Core i5-13420H, Python 3.14.2, Django 5.2.20, local SQLite and a loopback relay. The harness warms one fictional Argon2id account and times eight sequential successful credential POSTs per condition, excluding the preceding CSRF GET. The disabled phase includes credential verification and normal session work. The enqueue-only phase times serialization and the local SQLite commit of eight independent events. The run is a localhost smoke benchmark.

| Condition | Min ms | Median ms | P90 ms | Max ms |
| --- | ---: | ---: | ---: | ---: |
| Sentinel available | 139.1 | 172.9 | 194.7 | 197.5 |
| Sentinel stopped | 142.5 | 159.2 | 198.6 | 205.1 |
| Worker stopped | 138.3 | 146.8 | 156.0 | 158.9 |
| Telemetry disabled | 101.9 | 108.8 | 112.7 | 116.6 |
| Enqueue only | 5.8 | 7.0 | 8.4 | 8.6 |

The outage queue peaked at eight active rows. From restarting Sentinel through final acknowledgement, all eight recovered in 16.80 seconds. Starting the worker and draining eight never-attempted rows took 15.00 seconds, or 0.53 events per second, including process startup, local HTTP relay and pacing. The small samples include scheduling and local database contention. They do not establish production capacity.

Task 009F should verify the authorized analyst view end to end, including pending versus evaluated results, event and incident explanations, same-identity namespace isolation and disposition history after reconciliation. Rehearse HTTPS and intended proxy handling with fictional accounts, check producer binding and rotation, and exercise runbooks for saturation, retention, snapshot restore and employee privacy notice before requesting a deployment decision.

## Files for review and staging

The starting branch was `feat/telemetry-integration` at `cfc9b38`, which contains Tasks 009C and 009D. The initial status showed the existing untracked `burst.json` only. Stage these Task 009E files after review. Disposable databases, logs, browser profiles and `burst.json` are outside this list.

```text
README.md
docs/AUTHENTICATION_TELEMETRY_ARCHITECTURE.md
docs/DEMO_APPLICATION_SPEC.md
docs/DEVELOPMENT_ROADMAP.md
docs/SECURITY.md
docs/009E_RELIABLE_TELEMETRY_HANDOVER.md
demo_apps/employee_portal/.env.example
demo_apps/employee_portal/README.md
demo_apps/employee_portal/portal/settings.py
demo_apps/employee_portal/employees/browser.py
demo_apps/employee_portal/employees/delivery_attempt.py
demo_apps/employee_portal/employees/delivery_worker.py
demo_apps/employee_portal/employees/management/commands/send_telemetry.py
demo_apps/employee_portal/employees/management/commands/telemetry_queue.py
demo_apps/employee_portal/employees/migrations/0002_telemetry_outbox.py
demo_apps/employee_portal/employees/models.py
demo_apps/employee_portal/employees/outbox.py
demo_apps/employee_portal/employees/outcomes.py
demo_apps/employee_portal/employees/telemetry.py
demo_apps/employee_portal/employees/telemetry_config.py
demo_apps/employee_portal/employees/tests_outbox.py
demo_apps/employee_portal/employees/tests_telemetry.py
demo_apps/employee_portal/employees/views.py
demo_apps/employee_portal/verify_telemetry.py
```
