# Authentication telemetry operations runbook

Run this rehearsal from the repository root with the pinned backend and portal environments installed. Use only fictional identities, a dedicated namespace, new database filenames, and loopback listeners. Keep the generated secrets in trusted shells. Use the [009F verification report](009F_AUTHENTICATION_INTEGRATION_VERIFICATION.md) for evidence and deployment gates.

## Start the three processes

In the Sentinel shell, create an ignored, disposable database. The backend key signs operator JWTs and is separate from the producer key and all portal secrets. Bootstrap prompts privately for a fictional administrator password. Record the public producer ID separately from its key.

```powershell
$lab = Join-Path (Resolve-Path .).Path ('sentinel-pytest\009f-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $lab | Out-Null
$env:DATABASE_URL = 'sqlite:///' + ((Join-Path $lab 'sentinel.sqlite3') -replace '\\','/')
$env:ENVIRONMENT = 'development'
$env:DEBUG = 'false'
$env:SECRET_KEY = .\.venv\Scripts\python.exe -c 'import secrets; print(secrets.token_urlsafe(64))'
.\.venv\Scripts\python.exe -m backend.migrate upgrade --database-url $env:DATABASE_URL
.\.venv\Scripts\python.exe -m backend.manage create-namespace --slug employee-portal-demo --name 'Employee portal demo'
.\.venv\Scripts\python.exe -m backend.manage add-source-alias --namespace employee-portal-demo --source employee-portal
.\.venv\Scripts\python.exe -m backend.manage provision-producer --namespace employee-portal-demo --source employee-portal --name portal-demo
.\.venv\Scripts\python.exe -m backend.manage bootstrap-admin --username admin.demo
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

In the portal shell, use a new database filename. Retain the application and recognition keys across planned restarts. A binding couples the origin, installation label, namespace slug, source alias and public producer ID. A restored queue must point to the same authorized destination. The v1 response does not attest to the locally supplied installation or namespace labels.

```powershell
Set-Location .\demo_apps\employee_portal
$env:PORTAL_SECRET_KEY = .\.venv\Scripts\python.exe -c 'import secrets; print(secrets.token_urlsafe(64))'
$env:PORTAL_RECOGNITION_KEY = .\.venv\Scripts\python.exe -c 'import secrets; print(secrets.token_urlsafe(64))'
$env:PORTAL_DEBUG = '1'
$env:PORTAL_ALLOWED_HOSTS = '127.0.0.1'
$env:PORTAL_DB_NAME = '009f-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
$env:PORTAL_SENTINEL_ENABLED = '1'
$env:PORTAL_SENTINEL_BASE_URL = 'http://127.0.0.1:8000'
$env:PORTAL_SENTINEL_SOURCE = 'employee-portal'
$env:PORTAL_SENTINEL_NAMESPACE = 'employee-portal-demo'
$env:PORTAL_SENTINEL_INSTALLATION = 'lab-' + [guid]::NewGuid().ToString('N')
$keyInput = Read-Host -AsSecureString 'Disposable Sentinel producer key'
$env:PORTAL_SENTINEL_API_KEY = [System.Net.NetworkCredential]::new('', $keyInput).Password
Remove-Variable keyInput
.\.venv\Scripts\python.exe manage.py check
.\.venv\Scripts\python.exe manage.py migrate --noinput
.\.venv\Scripts\python.exe manage.py provision_employee --username riley.demo --display-name 'Riley Demo'
Start-Process powershell.exe -WorkingDirectory (Get-Location).Path
# In the new worker shell, which inherits the portal settings
.\.venv\Scripts\python.exe manage.py send_telemetry --poll 1 --batch-size 20
# In the original portal shell
.\.venv\Scripts\python.exe manage.py runserver 127.0.0.1:8001 --noreload
```

Use one continuous worker for the portal database. The worker and portal must use the same binding, database name and queue policy. When changing configuration, stop and restart both and verify the queue before accepting a new binding. Use Ctrl+C in each process's own shell for controlled shutdown. Stop the portal first when preventing new records, give the worker time to drain or leave pending work durable, then stop the worker and Sentinel. An unclean worker stop can leave a claim for up to 60 seconds.

## Provision operator roles

Use the loopback API with fictional accounts. This version registers viewers through the public endpoint. Promote only the selected analyst account using the authenticated administrator endpoint. Do not print the token object. The operator credentials below never enter the portal.

```powershell
$api = 'http://127.0.0.1:8000/api/v1'
$adminInput = Read-Host -AsSecureString 'Disposable admin password'
$viewerInput = Read-Host -AsSecureString 'Disposable viewer password'
$analystInput = Read-Host -AsSecureString 'Disposable analyst password'
$adminToken = Invoke-RestMethod "$api/auth/login" -Method Post -ContentType 'application/json' -Body (
    @{username='admin.demo';password=[System.Net.NetworkCredential]::new('', $adminInput).Password} | ConvertTo-Json)
$viewer = Invoke-RestMethod "$api/auth/register" -Method Post -ContentType 'application/json' -Body (
    @{username='viewer.demo';password=[System.Net.NetworkCredential]::new('', $viewerInput).Password} | ConvertTo-Json)
$analyst = Invoke-RestMethod "$api/auth/register" -Method Post -ContentType 'application/json' -Body (
    @{username='analyst.demo';password=[System.Net.NetworkCredential]::new('', $analystInput).Password} | ConvertTo-Json)
$adminHeaders = @{Authorization="Bearer $($adminToken.access_token)"}
Invoke-RestMethod "$api/auth/users/$($analyst.id)/role" -Method Patch -Headers $adminHeaders `
    -ContentType 'application/json' -Body '{"role":"analyst"}'
Remove-Variable adminInput,viewerInput,analystInput,adminToken,adminHeaders
```

## Inspect, recover and rotate

From a configured portal shell, inspect state without displaying payload bodies. Use `--once` only when the continuous worker is stopped for this demo. When a worker disappears, restart it with the original settings and let the recorded lease expire. An eligible record is then claimed with a new token. Force-changing claim state can erase the distinction between an active send and an abandoned send.

```powershell
.\.venv\Scripts\python.exe manage.py telemetry_queue status
.\.venv\Scripts\python.exe manage.py telemetry_queue retries --limit 20
.\.venv\Scripts\python.exe manage.py telemetry_queue dead --limit 20
.\.venv\Scripts\python.exe manage.py send_telemetry --once --batch-size 20
```

For an invalid key, verify the public producer ID, actual server registration and original destination. With the same explicitly configured Sentinel database, rotate the producer secret. Enter the new key privately in the portal and worker shells, keeping the public ID and other binding fields fixed. Review individual dead letters and enforce the existing age, capacity and recoverable-reason checks. Leave conflicts for manual review. When a row was accepted but its reply was lost, an authorized identical replay can confirm it without creating duplicate evidence.

```powershell
# Sentinel admin shell
$producerId = Read-Host 'Reviewed public producer ID'
.\.venv\Scripts\python.exe -m backend.manage rotate-producer --id $producerId
# Configured portal shell, after restoring the original authorized binding
$eventId = Read-Host 'Reviewed dead-letter event UUID'
.\.venv\Scripts\python.exe manage.py telemetry_queue requeue $eventId
.\.venv\Scripts\python.exe manage.py send_telemetry --once --batch-size 20
# Approved cleanup only
.\.venv\Scripts\python.exe manage.py telemetry_queue cleanup --limit 100
.\.venv\Scripts\python.exe manage.py telemetry_queue cleanup --dead --confirm --limit 100
```

Queue saturation can drop new telemetry while login continues. Review `queue_full` and `persistence_error` operational diagnostics. Delivered cleanup leaves unresolved and in-flight rows intact. Dead-letter cleanup is separately confirmed and applies the configured age limit.

If Sentinel acknowledged storage but shows `pending` or `failed` for an eligible event, resolve the backend cause and reevaluate the scoped identity. Future events remain pending until eligible. Use the same Sentinel environment and database for the local command.

```powershell
# Sentinel shell
$identity = Read-Host 'External employee UUID from the authorized event detail'
.\.venv\Scripts\python.exe -m backend.manage reevaluate-due --namespace employee-portal-demo --identity $identity
```

## Backup and restoration

Take a consistent snapshot per database with the SQLite backup API. For a coordinated rehearsal, first stop both ingest paths and all delivery and login processes, record the last accepted and delivered event IDs, and take both snapshots. A backup can preserve accounts, pending and in-flight rows, terminal states and immutable binding. A pair of independent copies does not provide a shared transaction boundary. Store secrets and backups in separately approved restricted storage. [SQLite Backup API](https://www.sqlite.org/backup.html)

From the repository root, set these paths to **only the new disposable databases** created during the rehearsal. Use new snapshot names. The restore creates separate files and never overwrites the source or an existing destination.

```powershell
$sentinelSource = Read-Host 'Absolute disposable Sentinel SQLite path'
$portalName = Read-Host 'Disposable portal .sqlite3 filename'
$portalSource = Join-Path (Resolve-Path .\demo_apps\employee_portal\var).Path $portalName
$sentinelSnapshot = "$sentinelSource.snapshot"
$portalSnapshot = "$portalSource.snapshot"
$sqliteCopy = @'
from contextlib import closing
from pathlib import Path
import sqlite3, sys
source, target = map(Path, sys.argv[1:])
with target.open("xb"):
    pass
with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as original:
    with closing(sqlite3.connect(target)) as copy:
        original.backup(copy)
        assert copy.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
'@
.\.venv\Scripts\python.exe -c $sqliteCopy $sentinelSource $sentinelSnapshot
.\.venv\Scripts\python.exe -c $sqliteCopy $portalSource $portalSnapshot
$sentinelRestored = Join-Path (Split-Path -Parent $sentinelSource) ('restore-' + [guid]::NewGuid().ToString('N') + '.sqlite3')
$portalRestoredName = 'restore-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
$portalRestored = Join-Path (Split-Path -Parent $portalSource) $portalRestoredName
.\.venv\Scripts\python.exe -c $sqliteCopy $sentinelSnapshot $sentinelRestored
.\.venv\Scripts\python.exe -c $sqliteCopy $portalSnapshot $portalRestored
```

Before restarting, inspect restored revisions and queue counts. Point each process explicitly at its restored disposable database. Keep the original portal and recognition keys to retain session and recognition continuity, and verify the original producer binding against the intended installation. If the portal snapshot is older, existing Sentinel records can acknowledge authorized duplicates while retained. A stale Sentinel snapshot can omit events that the portal already marked delivered. Delivered rows do not resend automatically. Reconcile inventories and review any recovery action before reopening ingestion.

## Repeat the verification

```powershell
.\.venv\Scripts\python.exe -m demo_apps.employee_portal.verify_integration core
.\.venv\Scripts\python.exe -m demo_apps.employee_portal.verify_operations reliability
.\.venv\Scripts\python.exe -m demo_apps.employee_portal.verify_operations tls
.\.venv\Scripts\python.exe -m demo_apps.employee_portal.verify_performance
```

The scripts stop their temporary services and keep ignored artifacts for review until approved disposal. The HTTPS rehearsal uses OpenSSL, a one-run CA and direct TLS listeners. For the manual Chrome check, use the loopback login, sign out, retry the protected dashboard, and compare delivered events through a viewer or analyst session. Repeat with the same private context after the portal restarts. Close all test-only private windows and open a fresh private context before repeating. The isolated cookie reset test covers removal of just the recognition cookie.
