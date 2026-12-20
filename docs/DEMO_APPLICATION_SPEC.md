# Demonstration employee portal specification

Task 009C builds a separate authentication application for authorized test employees. It demonstrates real credential verification and provides a clean source of authentication telemetry for later tasks. The employee portal and Tanish's Sentinel analyst dashboard are different applications with different accounts, credentials and data stores.

## Required user journeys

- Provision accounts through a controlled operator workflow with a stable opaque employee ID. Keep self-registration optional and outside the first demo.
- An employee submits credentials to the portal over HTTPS. Use a maintained authentication library, salted Argon2id hashes, and generic failures. Use login throttling and CSRF protection appropriate to cookie-backed forms. Never log credentials. See [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
- Successful login creates a new server-side session and permits the protected employee dashboard. Logout invalidates the session and the caller can no longer use the dashboard. Use short-lived, HTTP-only, Secure, same-site session cookies. Test unauthenticated access and stale session reuse.
- The portal reports actual successful and failed outcomes for known accounts after verification. Unknown usernames receive the same user-facing error and a local count only. Logout and session activity stay outside the login event contract.
- Use the independent recognition cookie from 009E to populate the v1 device observation. Cookie resets and missing observations cannot change the authentication decision.
- Allocate one stable event ID per observed attempt. Preserve it in a bounded durable outbox and retry from a separate sender with an authenticated producer key. Remote delivery health cannot determine whether login succeeds.
- Store the producer key in a server-side secret store or protected environment. Restrict access to the sender, support rotation, and exclude it from browser code, logs and commits. Payloads never contain passwords, hashes, OTPs, session tokens, cookies or other secrets.

## Recommended structure and implementation sequence

Use Django with server-rendered templates and built-in authentication, sessions, CSRF controls and management commands. Familiar Python tooling and framework-provided authentication keep the demo small and let the team concentrate on correct telemetry. Configure Django's Argon2id hasher with app-local dependency pins. Use a separate SQLite database for a one-process loopback demonstration and move to app-owned PostgreSQL if multi-process deployment needs it. Use `demo_apps/employee_portal/` with its own configuration, migrations, tests and runtime. Co-locate during the demo so backend and portal contract changes can be verified in one checkout. A separate repository may suit independent deployment later. Never import Sentinel operator authentication models or share databases or signing secrets. A separate FastAPI portal is viable if team familiarity outweighs the work of assembling sessions, forms and CSRF handling.

| Task | Deliverable and acceptance |
| --- | --- |
| 009C | Portal account provisioning, auth and session lifecycle, protected dashboard, and a typed local outcome hook. Test real credentials, rejected credentials, duplicate names, logout, route authorization, and absence of secrets in hook data. |
| 009D | Map the portal hook to canonical v1 and validate both outcomes through a dedicated producer on a disposable Sentinel instance. Keep capture-time identity, source, timestamp and stable per-attempt ID. |
| 009E | Add recognition and the durable outbox/sender, bounded retention and failure telemetry. Verify restart, retry after acknowledgement loss, outage, saturation, cookie reset, and secret redaction. |
| 009F | Verify the entire portal-to-Sentinel-to-analyst flow on isolated data, including virtual host/proxy behavior, pending state and detection reasons. |

See [authentication telemetry architecture](AUTHENTICATION_TELEMETRY_ARCHITECTURE.md), [product requirements](PROJECT_SPEC.md), and the [roadmap](DEVELOPMENT_ROADMAP.md).

The implemented portal uses a custom Django account, separate SQLite sessions and a local employee outcome signal. See the [portal README](../demo_apps/employee_portal/README.md) and [handover](009C_PORTAL_HANDOVER.md).

Task 009E persists one canonical event per eligible known-account credential check when telemetry is enabled. The independent worker handles delivery, retries and terminal outcomes. Browser recognition has a separate opt-in key. See the [009E handover](009E_RELIABLE_TELEMETRY_HANDOVER.md) for configuration, queue behavior and controlled verification.
