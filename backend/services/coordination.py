"""Acquire database-backed locks before reading mutable security state."""

from sqlalchemy import update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from ..models.coordination import AdministratorGuard, IdentityProcessingState


def insert_for_dialect(db: Session, model):
    dialect = db.get_bind().dialect.name
    if dialect == "sqlite":
        return sqlite_insert(model)
    if dialect == "postgresql":
        return pg_insert(model)
    raise RuntimeError(f"Unsupported database dialect for coordination: {dialect}")


def _insert_if_absent(db: Session, model, values: dict, key: str) -> None:
    db.execute(insert_for_dialect(db, model).values(**values).on_conflict_do_nothing(index_elements=[key]))


def lock_identity(db: Session, account_id: str) -> IdentityProcessingState:
    """Serialize all reconciliation and analyst writes for an exact identity."""
    _insert_if_absent(db, IdentityProcessingState,
                      {"account_id": account_id, "lock_version": 0}, "account_id")
    db.execute(update(IdentityProcessingState)
               .where(IdentityProcessingState.account_id == account_id)
               .values(lock_version=IdentityProcessingState.lock_version + 1))
    return db.get(IdentityProcessingState, account_id, populate_existing=True)


def lock_administrators(db: Session) -> None:
    """Serialize bootstrap and role updates affecting the active-admin invariant."""
    _insert_if_absent(db, AdministratorGuard, {"id": 1, "lock_version": 0}, "id")
    db.execute(update(AdministratorGuard)
               .where(AdministratorGuard.id == 1)
               .values(lock_version=AdministratorGuard.lock_version + 1))
