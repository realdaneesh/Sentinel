"""Local security administration commands; no HTTP routes are registered here."""

import argparse
import getpass
import sys
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from .database import SessionLocal, init_db  # init_db retained for legacy test overrides only
from .models.user import User
from .models.event import LoginEvent
from .models.identity import AuthenticationNamespace, MonitoredAccount
from .models.coordination import IdentityProcessingState
from .services.detection_adapter import reconcile_identity
from .services.audit_service import record_audit_log
from .services.auth_service import create_user
from .services.producer_service import provision_producer, revoke_producer, rotate_producer
from .services.coordination import lock_administrators
from .services.identity_service import add_alias, application_namespace, create_namespace, set_namespace_active


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local Sentinel security administration")
    commands = parser.add_subparsers(dest="command", required=True)
    bootstrap = commands.add_parser("bootstrap-admin", help="Create an admin only if none is active")
    bootstrap.add_argument("--username", required=True)
    create = commands.add_parser("create-namespace", help="Register an authentication application")
    create.add_argument("--slug", required=True)
    create.add_argument("--name", required=True)
    alias = commands.add_parser("add-source-alias", help="Register an exact source alias")
    alias.add_argument("--namespace", required=True)
    alias.add_argument("--source", required=True)
    lifecycle = commands.add_parser("set-namespace-status", help="Enable or disable ingestion")
    lifecycle.add_argument("--namespace", required=True)
    lifecycle.add_argument("--status", choices=["active", "disabled"], required=True)
    provision = commands.add_parser("provision-producer", help="Create a source-bound producer key")
    provision.add_argument("--name", required=True)
    provision.add_argument("--source", required=True)
    provision.add_argument("--namespace", required=True)
    revoke = commands.add_parser("revoke-producer", help="Disable a producer key")
    revoke.add_argument("--id", required=True)
    rotate = commands.add_parser("rotate-producer", help="Replace a producer key")
    rotate.add_argument("--id", required=True)
    reevaluate = commands.add_parser("reevaluate-due", help="Recompute eligible authentication history")
    reevaluate.add_argument("--at", help="UTC ISO timestamp; defaults to current UTC time")
    reevaluate.add_argument("--namespace", help="Filter by namespace slug")
    target = reevaluate.add_mutually_exclusive_group()
    target.add_argument("--identity", help="Exact external user ID (requires --namespace)")
    target.add_argument("--account-id", help="Target one internal monitored account ID")
    args = parser.parse_args(argv)

    with SessionLocal() as db:
        if args.command == "bootstrap-admin":
            lock_administrators(db)
            active_admins = db.scalar(select(func.count()).select_from(User).where(
                User.role == "admin", User.account_status == "active"
            ))
            if active_admins:
                parser.error("An active administrator already exists")
            password = getpass.getpass("New admin password: ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm or len(password) < 8 or len(password.encode("utf-8")) > 72:
                parser.error("Passwords must match and be 8 to 72 UTF-8 bytes")
            user = create_user(db, username=args.username, password=password, role="admin", commit=False)
            record_audit_log(db, actor="local/bootstrap", action="BOOTSTRAP_ADMIN",
                             resource_type="user", resource_id=user.id,
                             details={"username": user.username}, commit=False)
            db.commit()
            print(f"Created administrator {user.username} ({user.id})")
        elif args.command in {"create-namespace", "add-source-alias", "set-namespace-status", "provision-producer"}:
            try:
                if args.command == "create-namespace":
                    namespace = create_namespace(db, slug=args.slug, name=args.name)
                    print(f"Namespace {namespace.slug} ({namespace.id})")
                elif args.command == "add-source-alias":
                    add_alias(db, application_namespace(db, args.namespace), args.source)
                    print("Source alias registered")
                elif args.command == "set-namespace-status":
                    set_namespace_active(db, args.namespace, args.status == "active")
                    print("Namespace status updated")
                else:
                    producer, key = provision_producer(db, name=args.name, source=args.source,
                                                       namespace=args.namespace)
                    print(f"Producer ID: {producer.id}\nSource: {producer.source}\nKey (shown once): {key}")
            except ValueError as exc:
                db.rollback()
                parser.error(str(exc))
            except IntegrityError:
                db.rollback()
                parser.error("Namespace, source alias, or producer name is already registered")
        elif args.command == "revoke-producer":
            if revoke_producer(db, args.id) is None:
                parser.error("Producer not found")
            print("Producer revoked")
        elif args.command == "rotate-producer":
            rotated = rotate_producer(db, args.id)
            if rotated is None:
                parser.error("Active producer not found")
            print(f"Replacement key (shown once): {rotated[1]}")
        elif args.command == "reevaluate-due":
            try:
                evaluation_time = (datetime.fromisoformat(args.at.replace("Z", "+00:00"))
                                   if args.at else _utc_now())
                if evaluation_time.tzinfo is None or evaluation_time.utcoffset() is None:
                    raise ValueError("timestamp must include a UTC offset")
            except ValueError:
                parser.error("--at must be a timezone-aware ISO timestamp")
            evaluation_time = evaluation_time.astimezone(timezone.utc)
            if evaluation_time > _utc_now():
                parser.error("--at cannot be later than the current UTC time")
            if args.identity is not None and args.namespace is None:
                parser.error("--identity requires --namespace")
            selectable = (
                select(MonitoredAccount.id)
                .join(AuthenticationNamespace, MonitoredAccount.namespace_id == AuthenticationNamespace.id)
                .where(AuthenticationNamespace.kind != "legacy")
                .where(select(LoginEvent.event_id).where(LoginEvent.account_id == MonitoredAccount.id).exists())
                .order_by(AuthenticationNamespace.slug, MonitoredAccount.external_user_id)
            )
            if args.namespace is not None:
                selectable = selectable.where(AuthenticationNamespace.slug == args.namespace)
            if args.identity is not None:
                selectable = selectable.where(MonitoredAccount.external_user_id == args.identity)
            if args.account_id is not None:
                selectable = selectable.where(MonitoredAccount.id == args.account_id)
            identities = list(db.scalars(selectable))
            if (args.identity is not None or args.account_id is not None) and not identities:
                parser.error("No matching processable account")
            if identities:
                states = db.scalars(select(IdentityProcessingState).where(
                    IdentityProcessingState.account_id.in_(identities))).all()
                if any(state.evaluated_through is not None and
                       (state.evaluated_through.replace(tzinfo=timezone.utc)
                        if state.evaluated_through.tzinfo is None
                        else state.evaluated_through.astimezone(timezone.utc)) > evaluation_time
                       for state in states):
                    parser.error("--at precedes a persisted processing watermark; use offline analysis")
            db.rollback()  # End the read transaction before acquiring identity write guards.
            for identity in identities:
                reconcile_identity(db, identity, evaluation_time=evaluation_time)
            print(f"Reevaluated {len(identities)} identity/identities")
    return 0


if __name__ == "__main__":
    sys.exit(main())
