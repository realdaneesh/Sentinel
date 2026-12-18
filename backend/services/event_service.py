"""Service layer for authentication event ingestion, deduplication, detection, and querying."""

from datetime import datetime
from typing import Any
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from ..models.event import LoginEvent
from ..models.identity import MonitoredAccount
from .coordination import insert_for_dialect
from .identity_service import internal_namespace, get_or_create_account
from ..schemas.event import EventIngestPayload
from .detection_adapter import process_event_detection


class EventConflictError(Exception):
    """Raised when an existing event_id is submitted with different payload content."""
    def __init__(self, event_id: str):
        self.event_id = event_id
        super().__init__(f"event_id already exists with different content: {event_id}")


class StorageUnavailableError(Exception):
    """Event durability could not be confirmed; caller may retry the same ID."""


def ingest_event(
    db: Session,
    payload: EventIngestPayload,
    run_detection: bool = True,
    evaluation_time: datetime | None = None,
    namespace_id: str | None = None,
    producer_id: str | None = None,
) -> tuple[int, str, dict[str, Any] | None]:
    """Ingest a validated authentication event atomically and trigger detection orchestration.

    Returns:
        (201, "accepted", detection_result) if newly persisted.
        (200, "duplicate", detection_result) if an exact identical replay was received.
    Raises:
        EventConflictError (mapped to 409 Conflict) if event_id exists with different payload.
    """
    payload_hash = payload.canonical_hash()

    # A targeted conflict clause makes event_id the only replay discriminator.
    # Other integrity failures remain storage failures, never false duplicates.
    values = dict(event_id=payload.event_id, user_id=payload.user_id,
                  timestamp=payload.parsed_datetime(), event_type=payload.event_type,
                  source=payload.source, ip_address=payload.ip_address,
                  device_id=payload.device_id, failure_reason=payload.failure_reason,
                  payload_hash=payload_hash, raw_payload=payload.model_dump(), producer_id=producer_id,
                  detection_status="pending")
    try:
        if namespace_id is None:
            namespace_id = internal_namespace(db)
        values["account_id"] = get_or_create_account(db, namespace_id, payload.user_id)
        stmt = insert_for_dialect(db, LoginEvent).values(**values).on_conflict_do_nothing(
            index_elements=[LoginEvent.event_id],
        )
        inserted = db.execute(stmt).rowcount == 1
        if inserted:
            db.commit()  # Transaction A: accepted event is durable before detection.
        else:
            db.rollback()
    except SQLAlchemyError as exc:
        db.rollback()
        raise StorageUnavailableError("Event storage unavailable") from exc
    try:
        existing = db.get(LoginEvent, payload.event_id)
    except SQLAlchemyError as exc:
        db.rollback()
        raise StorageUnavailableError("Event storage unavailable") from exc
    if existing is None:
        raise StorageUnavailableError("Event storage unavailable")
    if not inserted:
        if existing.namespace_id == namespace_id and existing.payload_hash == payload_hash:
            return 200, "duplicate", existing.detection_result
        raise EventConflictError(payload.event_id)

    detection_result = None
    if run_detection:
        detection_result = process_event_detection(db, existing, evaluation_time=evaluation_time)

    return 201, "accepted", detection_result


def get_event_by_id(db: Session, event_id: str) -> LoginEvent | None:
    """Retrieve a single login event by ID."""
    return db.execute(
        select(LoginEvent).where(LoginEvent.event_id == event_id)
    ).scalar_one_or_none()


def list_events(
    db: Session,
    user_id: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    event_type: str | None = None,
    ip_address: str | None = None,
    source: str | None = None,
    limit: int = 50,
    offset: int = 0,
    namespace_id: str | None = None,
) -> tuple[int, list[LoginEvent]]:
    """List login events with optional filters and pagination."""
    query = select(LoginEvent)

    if namespace_id is not None:
        query = query.where(LoginEvent.account.has(MonitoredAccount.namespace_id == namespace_id))
    if user_id:
        query = query.where(LoginEvent.user_id == user_id)
    if start_time:
        query = query.where(LoginEvent.timestamp >= start_time)
    if end_time:
        query = query.where(LoginEvent.timestamp <= end_time)
    if event_type:
        query = query.where(LoginEvent.event_type == event_type)
    if ip_address:
        query = query.where(LoginEvent.ip_address == ip_address)
    if source:
        query = query.where(LoginEvent.source == source)

    count_query = select(func.count()).select_from(query.subquery())
    total = db.execute(count_query).scalar_one()

    ordered_query = query.order_by(LoginEvent.timestamp.desc(), LoginEvent.event_id).offset(offset).limit(limit)
    items = list(db.execute(ordered_query).scalars().all())

    return total, items
