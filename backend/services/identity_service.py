"""Register trusted namespaces and resolve scoped account IDs transactionally."""
import re
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models.identity import AuthenticationNamespace, MonitoredAccount, SourceAlias
from .audit_service import record_audit_log
from .coordination import insert_for_dialect

SYNTHETIC_NAMESPACE_ID = "00000000000000000000000000000001"
TEST_NAMESPACE_ID = "00000000000000000000000000000002"
_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


def valid_slug(slug: str) -> bool:
    return bool(_SLUG.fullmatch(slug)) and not slug.startswith(("internal-", "legacy-"))


def create_namespace(db: Session, *, slug: str, name: str) -> AuthenticationNamespace:
    if not valid_slug(slug) or not name or name != name.strip() or len(name) > 128:
        raise ValueError("Provide a valid namespace slug and name")
    namespace = AuthenticationNamespace(
        id=uuid4().hex, slug=slug, name=name, kind="application", is_active=True,
    )
    db.add(namespace)
    db.flush()
    record_audit_log(db, actor="local/operator", action="CREATE_NAMESPACE",
                     resource_type="namespace", resource_id=namespace.id, details={"slug": slug}, commit=False)
    db.commit()
    return namespace


def application_namespace(db: Session, slug: str) -> AuthenticationNamespace:
    namespace = db.scalar(select(AuthenticationNamespace).where(
        AuthenticationNamespace.slug == slug, AuthenticationNamespace.kind == "application",
    ))
    if namespace is None:
        raise ValueError("Application namespace not found")
    return namespace


def set_namespace_active(db: Session, slug: str, active: bool) -> None:
    namespace = application_namespace(db, slug)
    namespace.is_active = active
    record_audit_log(db, actor="local/operator", action="SET_NAMESPACE_STATUS",
                     resource_type="namespace", resource_id=namespace.id,
                     details={"active": active}, commit=False)
    db.commit()


def add_alias(db: Session, namespace: AuthenticationNamespace, source: str) -> None:
    if not source or source != source.strip() or len(source) > 64 or source == "*" or "\0" in source:
        raise ValueError("Provide an exact v1 source alias")
    db.add(SourceAlias(source=source, namespace_id=namespace.id))
    db.flush()
    record_audit_log(db, actor="local/operator", action="ADD_SOURCE_ALIAS",
                     resource_type="namespace", resource_id=namespace.id,
                     details={"source": source}, commit=False)
    db.commit()


def internal_namespace(db: Session, *, testing: bool = False) -> str:
    namespace_id = TEST_NAMESPACE_ID if testing else SYNTHETIC_NAMESPACE_ID
    kind = "test" if testing else "synthetic"
    stmt = insert_for_dialect(db, AuthenticationNamespace).values(
        id=namespace_id, slug=f"internal-{kind}", name=f"Internal {kind}", kind=kind, is_active=True,
    )
    # ID and slug are both unique. Concurrent bootstrap may hit either index.
    created = db.execute(stmt.on_conflict_do_nothing()).rowcount == 1
    if not created:
        existing = db.get(AuthenticationNamespace, namespace_id)
        if existing is None or existing.slug != f"internal-{kind}" or existing.kind != kind:
            raise RuntimeError("Reserved namespace registry is inconsistent")
    return namespace_id


def get_or_create_account(db: Session, namespace_id: str, external_user_id: str) -> str:
    account_id = uuid4().hex
    stmt = insert_for_dialect(db, MonitoredAccount).values(
        id=account_id, namespace_id=namespace_id, external_user_id=external_user_id,
    )
    existing = db.scalar(select(MonitoredAccount.id).where(
        MonitoredAccount.namespace_id == namespace_id,
        MonitoredAccount.external_user_id == external_user_id,
    ))
    if existing is not None:
        return existing
    db.execute(stmt.on_conflict_do_nothing(index_elements=["namespace_id", "external_user_id"]))
    return db.execute(select(MonitoredAccount.id).where(
        MonitoredAccount.namespace_id == namespace_id,
        MonitoredAccount.external_user_id == external_user_id,
    )).scalar_one()
