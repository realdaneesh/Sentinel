"""Read-only scoped history projection for on-demand feature extraction."""

from datetime import datetime, timezone
from typing import cast

from sqlalchemy import select
from sqlalchemy.engine import RowMapping
from sqlalchemy.orm import Session

from backend.models.event import LoginEvent
from backend.models.identity import AuthenticationNamespace, MonitoredAccount
from services.intelligence.history_context import AuthenticationEvent, EventType, HistoryContext, utc

_EVENT = LoginEvent.__table__.c
AUTHENTICATION_PROJECTION = (
    _EVENT.event_id, _EVENT.timestamp, _EVENT.event_type,
    _EVENT.device_id, _EVENT.ip_address, _EVENT.payload_hash,
)


def project_authentication_event(row: RowMapping, namespace_id: str, account_id: str) -> AuthenticationEvent:
    timestamp = row["timestamp"]
    # SQLite drops the offset from the canonical UTC timestamp on storage.
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return AuthenticationEvent(
        row["event_id"], namespace_id, account_id, timestamp, cast(EventType, row["event_type"]),
        row["device_id"], row["ip_address"], row["payload_hash"],
    )


def load_feature_history(
    db: Session,
    *,
    event_id: str,
    namespace_id: str,
    account_id: str,
    history_start: datetime | None = None,
    receipt_cutoff: datetime | None = None,
) -> tuple[AuthenticationEvent, HistoryContext] | None:
    """Load one target and its strictly earlier stored observations in two SELECTs.

    Scope must come from a trusted internal caller. A receipt cutoff, when supplied,
    limits prior rows by stored creation time. It is an approximation of availability.
    """
    start = utc(history_start) if history_start is not None else None
    cutoff = utc(receipt_cutoff) if receipt_cutoff is not None else None
    target_query = (
        select(*AUTHENTICATION_PROJECTION)
        .join(MonitoredAccount, _EVENT.account_id == MonitoredAccount.id)
        .join(AuthenticationNamespace, MonitoredAccount.namespace_id == AuthenticationNamespace.id)
        .where(
            _EVENT.event_id == event_id, _EVENT.account_id == account_id,
            MonitoredAccount.namespace_id == namespace_id, AuthenticationNamespace.kind != "legacy",
        )
    )
    with db.no_autoflush:
        row = db.execute(target_query).mappings().one_or_none()
        if row is None:
            return None
        target = project_authentication_event(row, namespace_id, account_id)
        if start is not None and start > target.timestamp:
            raise ValueError("History start is after target")
        query = select(*AUTHENTICATION_PROJECTION).where(
            _EVENT.account_id == account_id,
            _EVENT.timestamp < target.timestamp,
            _EVENT.event_type.in_(("LOGIN_SUCCESS", "LOGIN_FAILURE")),
        )
        if start is not None:
            query = query.where(_EVENT.timestamp >= start)
        if cutoff is not None:
            query = query.where(_EVENT.created_at <= cutoff)
        history = tuple(
            project_authentication_event(prior, namespace_id, account_id) for prior in db.execute(query).mappings()
        )
    return target, HistoryContext(history, start is None, start, cutoff)
