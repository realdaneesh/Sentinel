# Employee authentication portal

This Django application demonstrates real employee authentication on localhost. It has its own user model, Argon2id hashes, SQLite database, database sessions, administrator site, server, and tests. It runs independently of Sentinel's FastAPI backend and analyst dashboard.

The custom `Employee` model extends `AbstractUser`. Keeping identity with the account avoids coordinating a separate profile's lifecycle. Django generates a unique employee UUID at creation. Username and display-name edits leave it intact. Administrators can deactivate accounts and reset passwords. The admin UI disables account deletion and role promotion. Provision portal superusers from the trusted local shell.

## Run on Windows

From the repository root, use the project's Python 3.14 interpreter to create a separate environment. The tested stack uses Python 3.14.2, Django 5.2.20 and argon2-cffi 25.1.0.

```powershell
.\.venv\Scripts\python.exe -m venv .\demo_apps\employee_portal\.venv
Set-Location .\demo_apps\employee_portal
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
$env:PORTAL_SECRET_KEY = .\.venv\Scripts\python.exe -c 'import secrets; print(secrets.token_urlsafe(64))'
$env:PORTAL_DEBUG = '1'
$env:PORTAL_ALLOWED_HOSTS = '127.0.0.1,localhost'
$env:PORTAL_DB_NAME = 'employee-portal.sqlite3'
.\.venv\Scripts\python.exe manage.py check
.\.venv\Scripts\python.exe manage.py migrate --noinput
.\.venv\Scripts\python.exe manage.py createsuperuser --username portal-admin --display_name "Portal Administrator"
.\.venv\Scripts\python.exe manage.py provision_employee --username riley.demo --display-name "Riley Demo" --department Operations
.\.venv\Scripts\python.exe manage.py runserver 127.0.0.1:8001 --noreload
```

Django prompts for the administrator password. The employee command prompts privately twice and validates the password. A duplicate username produces an error and preserves the existing account. Use fictional employees for demos. Keep the portal signing key stable and private if sessions should survive a process restart.

Open `http://127.0.0.1:8001/login/` for employees and `http://127.0.0.1:8001/admin/` for administrators. The employee dashboard displays only the signed-in employee's account. **Sign out** submits a CSRF-protected POST that flushes the session.

## Configuration and tests

Set environment variables in the PowerShell process. `.env.example` lists the variables and development values.

| Variable | Behavior |
| --- | --- |
| `PORTAL_SECRET_KEY` | Required random signing key of at least 50 characters. Use a portal-specific value. |
| `PORTAL_DEBUG` | `1` for loopback HTTP development. Default `0` enables secure cookies, HTTPS redirects and HSTS. |
| `PORTAL_ALLOWED_HOSTS` | Comma-separated explicit hosts. Debug mode accepts loopback hosts only. Non-debug mode requires an explicit list. |
| `PORTAL_DB_NAME` | Plain `.sqlite3` filename within ignored `var/`. The portal rejects paths and database links and only configures SQLite. |
| `PORTAL_SESSION_AGE` | Session lifetime in seconds, default `3600`, with a browser-close cookie. |

```powershell
.\.venv\Scripts\python.exe manage.py makemigrations --check --dry-run
.\.venv\Scripts\python.exe manage.py test
```

Django uses an isolated SQLite test database. Run the existing Sentinel tests from the repository root with the root virtual environment and `python -m pytest tests`.

## Security and telemetry

Django handles credential verification, CSRF, safe redirects and session key rotation. The portal sets separate HTTP-only, SameSite=Lax session and CSRF cookies. Account deactivation rotates the account's session authentication version, so old sessions cannot return after reactivation. Use Django admin or the model save workflow for status changes.

Employee login uses an in-process limit of 30 POSTs per direct peer per 60 seconds, returning `429` with `Retry-After`. The bounded cache resets on process restart. Forwarding headers have no effect. Keep the demo on loopback for authorized tests. Deploying publicly requires a production server, HTTPS operations, and shared perimeter limits and monitoring for both employee and admin endpoints. Django admin login sits outside the employee throttle.

The employee login view publishes a local outcome per completed credential check and, when enabled, queues known-account events in SQLite. The portal handles sign-in locally. Start `manage.py send_telemetry` independently to deliver to Sentinel. `manage.py telemetry_queue status` displays local diagnostics. Telemetry and the first-party browser cookie are opt-in. The [009E handover](../../docs/009E_RELIABLE_TELEMETRY_HANDOVER.md) gives the three-process setup, binding requirements and safe recovery commands.

For a disposable operational rehearsal and the current release limitations, see the [authentication operations runbook](../../docs/AUTHENTICATION_OPERATIONS_RUNBOOK.md) and [009F verification](../../docs/009F_AUTHENTICATION_INTEGRATION_VERIFICATION.md).
