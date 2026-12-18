# Authentication namespaces and revision 0004

A monitored account has a stable opaque account ID and a database-unique pair of namespace ID and exact external user ID. Sentinel operator users remain separate. A namespace identifies an authentication application or explicitly shared identity domain. IDs and slugs are stable. A source alias has one owner. Multiple producers can share an alias or use different aliases within a namespace when an operator provisions those bindings. No ingestion payload creates or changes a namespace.

## Register a producer

Use the trusted local administration shell with an explicitly configured Sentinel database and signing secret. Only operators with access to that shell and database can change registration. The HTTP API exposes read-only namespace metadata to viewers, analysts and admins. The synthetic simulator uses a reserved internal namespace.

```powershell
python -m backend.manage create-namespace --slug employee-portal --name "Employee portal"
python -m backend.manage add-source-alias --namespace employee-portal --source portal-web
python -m backend.manage provision-producer --namespace employee-portal --source portal-web --name portal-web-01
python -m backend.manage rotate-producer --id <producer-id>
python -m backend.manage set-namespace-status --namespace employee-portal --status disabled
```

Store the key at provisioning time. Rotation changes its digest while keeping producer ID, namespace, accounts and quota. Revocation disables the producer. A disabled namespace denies subsequent producer authentication across its aliases. Existing authorized reads and operator reevaluation remain available. An already authorized in-flight request may complete. Restore a namespace with `--status active`. Revoked keys remain revoked. Aliases are immutable through the supported CLI. Assign a new alias to a separate application rather than reusing an owned one.

## Upgrade and approval

For a fresh disposable SQLite database, configure the development signing settings and run:

```powershell
python -m backend.migrate upgrade --database-url sqlite:///./sentinel-demo-empty.db
```

Use the corresponding explicit PostgreSQL URL for a fresh PostgreSQL database, with the optional driver already installed. Keep real credentials in approved secret storage and shell procedures.

For an existing installation, stop all API workers and writers, inventory source aliases, producer records and existing telemetry, take a consistent backup, test restoring it, and rehearse the upgrade on a disposable copy. Obtain the owner’s **explicit approval** for the provenance mapping and cutover. A legacy source label alone does not prove origin. The mapping explicitly permits a legacy source to contribute history to one new application namespace. Producer IDs listed for that alias may keep their existing credential state. List an empty array to approve event history without retaining any old credential for the alias. An unmapped source is quarantined. Do not infer individual event producer attribution from an alias mapping. Use a backed-up database under the approved cutover procedure only after rehearsal.

The manifest keys are exact historical source labels. This example maps two labels to one application and explicitly keeps just one existing credential. Substitute a verified producer ID from the inventory.

```json
{
  "portal-primary": {
    "namespace": "employee-portal",
    "producer_ids": ["46363871c19e457ba2f4b29d4474ce92"]
  },
  "portal-secondary": {
    "namespace": "employee-portal",
    "producer_ids": []
  }
}
```

```powershell
python -m backend.migrate upgrade --database-url sqlite:///./sentinel-review-copy.db --approve-legacy --legacy-provenance .\approved-provenance.json
python -m backend.manage reevaluate-due --namespace employee-portal
```

Set `DATABASE_URL` to the intended copy before invoking `backend.manage`; it uses application configuration. With owner approval, omit `--legacy-provenance` to quarantine all legacy sources and revoke all legacy producer keys. An original unversioned database first needs the validated `adopt-original` path and the same approval and backup procedures. For populated databases use `backend.migrate` rather than invoking raw Alembic across older revisions. The application verifies revision `0004` at production/development startup.

## What the migration preserves

- Event IDs, exact external IDs, raw payloads, payload hashes and historical source labels survive. Legacy events have no verified individual producer attribution.
- Each unmapped source receives its own disabled legacy namespace without an authorized alias. Its records remain visible to existing authorized roles for investigation and are excluded from live detection, replay disclosure and CLI reevaluation. Roles still have installation-wide access.
- Existing incident and alert IDs, evidence links, history, progression, acknowledgement and audit records remain available. Every pre-scope incident and alert becomes historical because even apparently single-source findings could have used contaminated baselines. Mixed-account evidence receives `archive_reason: legacy_mixed_scope` and no single account or namespace. Other pre-scope incidents receive `legacy_unscoped` and may have a scoped evidence association. No analyst disposition is copied into new incidents.
- Approved events reset to pending for a scoped replay. Unmapped data retains historical detection outputs. Old cross-source lock versions and watermarks are discarded. Scoped reevaluation establishes a new watermark per processed account. Future events stay pending until eligible.
- Old incident and alert URLs still work. Historical lists require `include_historical=true`. Scope filters exclude mixed archives that have no single account.

Compare event, incident and audit counts, validate preserved IDs and archival reasons, verify producer enablement, and replay approved accounts before reconnecting live producers. If migration or replay must be reversed, stop writers and restore the pre-upgrade backup with the matching application version. Alembic downgrade is unsupported. The migration does not merge databases or infer identity links.

## Operational limits

The default maximum request is 16,384 bytes. This leaves room for a valid v1 event whose bounded string fields have multibyte characters or are JSON-escaped. The application checks request framing and actual bytes read. Adjust `INGESTION_MAX_BODY_BYTES` and the ingress limit together. Use ingress header/body timeouts, connection limits and unauthenticated source throttling separately.

The default producer quota is 300 requests per fixed 60-second UTC bucket, shared across routes and workers using the same database. Use `INGESTION_RATE_LIMIT` and `INGESTION_RATE_WINDOW_SECONDS` consistently across instances with synchronized clocks. A bucket may allow a burst on each side of a boundary. Failed validation and duplicate deliveries count as authenticated attempts. One database row per producer stores the counter, and SQLite still serializes database writers broadly. High-volume deployments need capacity measurements and perimeter protection. See [security operations](SECURITY.md) and the [frontend handover](009B_FRONTEND_HANDOVER.md).
