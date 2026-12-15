"""Charge a shared fixed-window allowance under the logical producer ID."""
import time

from sqlalchemy import case, or_
from sqlalchemy.orm import Session

from ..config import settings
from ..models.identity import ProducerQuota
from .coordination import insert_for_dialect


def charge_producer(db: Session, producer_id: str) -> int | None:
    window = settings.INGESTION_RATE_WINDOW_SECONDS
    now = int(time.time())
    start = now - now % window
    table = ProducerQuota
    stmt = insert_for_dialect(db, table).values(producer_id=producer_id, window_start=start, count=1)
    accepted = db.execute(stmt.on_conflict_do_update(
        index_elements=["producer_id"],
        set_={
            "window_start": start,
            "count": case((table.window_start < start, 1), else_=table.count + 1),
        },
        where=or_(table.window_start < start,
                  (table.window_start == start) & (table.count < settings.INGESTION_RATE_LIMIT)),
    )).rowcount == 1
    retry = None
    if not accepted:
        bucket = db.get(table, producer_id, populate_existing=True)
        retry = max(1, bucket.window_start + window - now)
    db.commit()
    return retry
