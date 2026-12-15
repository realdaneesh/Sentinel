"""Isolate monitored accounts and archive detections produced before source scoping."""
from datetime import datetime, timezone
import re
from uuid import uuid4

from alembic import context, op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def _plan(db):
    attributes = context.config.attributes
    plan = attributes.get("legacy_provenance", {})
    existing_sources = set(db.execute(sa.text(
        "SELECT source FROM login_events UNION SELECT source FROM event_producers"
    )).scalars())
    has_history = existing_sources or any(
        db.execute(sa.text(f"SELECT 1 FROM {name} LIMIT 1")).first()
        for name in ("users", "incidents", "audit_logs", "identity_processing_states")
    )
    if has_history and attributes.get("approve_legacy") is not True:
        raise RuntimeError("Revision 0004 requires explicit approval of the legacy telemetry migration")
    if not isinstance(plan, dict) or set(plan) - existing_sources:
        raise ValueError("Legacy provenance mapping must use exact existing source labels")
    for source, entry in plan.items():
        if (not isinstance(entry, dict) or set(entry) != {"namespace", "producer_ids"}
                or not isinstance(entry["namespace"], str)
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", entry["namespace"])
                or entry["namespace"].startswith(("internal-", "legacy-"))
                or not isinstance(entry["producer_ids"], list) or source == "*"
                or not source or len(source) > 64 or source != source.strip() or "\0" in source):
            raise ValueError("Invalid legacy provenance entry")
        ids = entry["producer_ids"]
        if not all(isinstance(value, str) for value in ids) or len(ids) != len(set(ids)):
            raise ValueError("Invalid approved producer IDs")
        known = set(db.execute(sa.text(
            "SELECT id FROM event_producers WHERE source = :source"
        ), {"source": source}).scalars())
        if set(ids) - known:
            raise ValueError("Approved producer IDs must match the exact legacy alias")
    return plan


def _create_tables():
    namespaces = op.create_table(
        "authentication_namespaces",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("slug", sa.String(64), nullable=False, unique=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("kind IN ('application', 'synthetic', 'legacy', 'test')", name="ck_namespace_kind"),
    )
    aliases = op.create_table(
        "authentication_source_aliases",
        sa.Column("source", sa.String(64), primary_key=True),
        sa.Column("namespace_id", sa.String(32), sa.ForeignKey("authentication_namespaces.id"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_authentication_source_aliases_namespace_id", "authentication_source_aliases", ["namespace_id"])
    accounts = op.create_table(
        "monitored_accounts",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("namespace_id", sa.String(32), sa.ForeignKey("authentication_namespaces.id"), nullable=False),
        sa.Column("external_user_id", sa.String(256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("namespace_id", "external_user_id", name="uq_monitored_account"),
    )
    op.create_table(
        "producer_ingestion_quotas",
        sa.Column("producer_id", sa.String(32), sa.ForeignKey("event_producers.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("window_start", sa.BigInteger(), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
    )
    return namespaces, aliases, accounts


def upgrade():
    if context.is_offline_mode():
        raise RuntimeError("Revision 0004 requires online legacy-provenance validation")
    db = op.get_bind()
    plan = _plan(db)
    # Ensure SQLite DDL following the read-only preflight is in the same transaction.
    if db.dialect.name == "sqlite" and not db.connection.driver_connection.in_transaction:
        db.exec_driver_sql("BEGIN IMMEDIATE")
    namespaces, aliases, accounts = _create_tables()
    # Inline nullable references work on both engines without recreating linked tables.
    op.execute("ALTER TABLE event_producers ADD COLUMN source_alias VARCHAR(64) REFERENCES authentication_source_aliases(source)")
    op.execute("ALTER TABLE login_events ADD COLUMN account_id VARCHAR(32) REFERENCES monitored_accounts(id)")
    op.execute("ALTER TABLE login_events ADD COLUMN producer_id VARCHAR(32) REFERENCES event_producers(id)")
    op.execute("ALTER TABLE incidents ADD COLUMN account_id VARCHAR(32) REFERENCES monitored_accounts(id)")
    op.add_column("incidents", sa.Column("archive_reason", sa.String(32)))
    op.create_index("ix_login_events_account_timestamp", "login_events", ["account_id", "timestamp"])
    op.drop_index("uq_current_incident_fingerprint", table_name="incidents")
    op.create_index("uq_current_incident_fingerprint", "incidents",
                    ["account_id", "incident_type", "evidence_fingerprint"], unique=True,
                    sqlite_where=sa.text("is_current = 1 AND evidence_fingerprint IS NOT NULL"),
                    postgresql_where=sa.text("is_current = true AND evidence_fingerprint IS NOT NULL"))

    now = datetime.now(timezone.utc)
    by_slug = {}
    sources = set(db.execute(sa.text("SELECT DISTINCT source FROM login_events")).scalars()) | set(plan)
    for source in sorted(sources):
        approved = plan.get(source)
        slug = approved["namespace"] if approved else f"legacy-{uuid4().hex}"
        if slug not in by_slug:
            namespace_id = by_slug[slug] = uuid4().hex
            db.execute(namespaces.insert().values(
                id=namespace_id, slug=slug, name=slug, kind="application" if approved else "legacy",
                is_active=bool(approved), created_at=now, updated_at=now,
            ))
        namespace_id = by_slug[slug]
        if approved:
            db.execute(aliases.insert().values(source=source, namespace_id=namespace_id, created_at=now))
            for producer_id in approved["producer_ids"]:
                db.execute(sa.text("UPDATE event_producers SET source_alias = :source WHERE id = :id"),
                           {"source": source, "id": producer_id})
        # Work in bounded batches and preserve the exact external ID.
        user_ids = db.execute(sa.text("SELECT DISTINCT user_id FROM login_events WHERE source = :source"),
                              {"source": source})
        for users in user_ids.scalars().partitions(500):
            existing = dict(db.execute(sa.select(accounts.c.external_user_id, accounts.c.id).where(
                accounts.c.namespace_id == namespace_id, accounts.c.external_user_id.in_(users),
            )).tuples().all())
            created = [{"id": uuid4().hex, "namespace_id": namespace_id, "external_user_id": user,
                        "created_at": now} for user in users if user not in existing]
            if created:
                db.execute(accounts.insert(), created)
            existing.update({row["external_user_id"]: row["id"] for row in created})
            db.execute(sa.text("UPDATE login_events SET account_id = :account "
                               "WHERE source = :source AND user_id = :user"),
                       [{"account": account, "source": source, "user": user} for user, account in existing.items()])
        if approved:
            db.execute(sa.text("UPDATE login_events SET detection_status = 'pending', detection_result = NULL "
                               "WHERE source = :source"), {"source": source})

    op.execute("UPDATE event_producers SET is_active = false, revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP) "
               "WHERE source_alias IS NULL AND is_active = true")
    # Even a one-account incident may have been influenced by another account's old baseline.
    op.execute("UPDATE incidents SET is_current = false, archive_reason = 'legacy_unscoped'")
    op.execute("UPDATE incidents SET archive_reason = 'legacy_mixed_scope' WHERE incident_id IN ("
               "SELECT ie.incident_id FROM incident_events ie JOIN login_events e ON e.event_id = ie.event_id "
               "GROUP BY ie.incident_id HAVING COUNT(DISTINCT e.account_id) > 1)")
    op.execute("UPDATE incidents SET account_id = (SELECT MIN(e.account_id) FROM incident_events ie "
               "JOIN login_events e ON e.event_id = ie.event_id WHERE ie.incident_id = incidents.incident_id) "
               "WHERE archive_reason = 'legacy_unscoped'")
    op.execute("UPDATE alerts SET is_current = false")
    # Do not assign old, cross-source watermarks to any scoped account.
    op.drop_table("identity_processing_states")
    op.create_table(
        "identity_processing_states",
        sa.Column("account_id", sa.String(32), sa.ForeignKey("monitored_accounts.id"), primary_key=True),
        sa.Column("evaluated_through", sa.DateTime(timezone=True)),
        sa.Column("lock_version", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade():
    raise RuntimeError("Restore the pre-upgrade backup to recover unscoped state")
