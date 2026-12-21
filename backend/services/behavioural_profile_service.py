"""Read coherent scoped profile histories in one read-only SQL statement."""

from datetime import datetime

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from backend.models.event import LoginEvent
from backend.models.identity import AuthenticationNamespace, MonitoredAccount
from backend.services.feature_history import AUTHENTICATION_PROJECTION, project_authentication_event
from services.intelligence.history_context import HistoryContext, utc
from services.intelligence.profile_builder import ProfileHistory
from services.intelligence.profile_eligibility import AccountContext


def load_profile_history(
    db: Session,
    *,
    account: AccountContext,
    observed_through: datetime,
    history_start: datetime | None = None,
    receipt_cutoff: datetime | None = None,
) -> HistoryContext | None:
    """Read scope, eligibility for active profiling and rows in one statement snapshot.

    Read through a dedicated session to avoid using an enclosing write transaction.
    A trusted caller establishes a bounded observation period when supplying history_start.
    """
    stamp = utc(observed_through)
    start = utc(history_start) if history_start is not None else None
    cutoff = utc(receipt_cutoff) if receipt_cutoff is not None else None
    if start is not None and start > stamp:
        raise ValueError("History coverage starts after the snapshot boundary")
    filters = [
        LoginEvent.account_id == MonitoredAccount.id,
        LoginEvent.timestamp < stamp,
        LoginEvent.event_type.in_(("LOGIN_SUCCESS", "LOGIN_FAILURE")),
    ]
    if start is not None:
        filters.append(LoginEvent.timestamp >= start)
    if cutoff is not None:
        filters.append(LoginEvent.created_at <= cutoff)
    query = (
        select(*AUTHENTICATION_PROJECTION)
        .select_from(MonitoredAccount)
        .join(AuthenticationNamespace, AuthenticationNamespace.id == MonitoredAccount.namespace_id)
        .outerjoin(LoginEvent, and_(*filters))
        .where(MonitoredAccount.id == account.account_id, MonitoredAccount.namespace_id == account.namespace_id,
               AuthenticationNamespace.kind != "legacy")
    )
    with db.no_autoflush:
        rows = db.execute(query).mappings().all()
    if not rows:
        return None
    return HistoryContext(
        tuple(project_authentication_event(row, account.namespace_id, account.account_id)
              for row in rows if row["event_id"] is not None),
        start is None, start, cutoff,
    )


def load_profile_snapshot(
    db: Session,
    *,
    account: AccountContext,
    observed_through: datetime,
    history_start: datetime | None = None,
    receipt_cutoff: datetime | None = None,
) -> ProfileHistory | None:
    history = load_profile_history(
        db, account=account, observed_through=observed_through, history_start=history_start,
        receipt_cutoff=receipt_cutoff,
    )
    if history is None:
        return None
    return ProfileHistory(account, history, observed_through=observed_through)
