"""SQLite persistence and conditional outbox state changes."""

from datetime import timedelta
import json
import logging
from uuid import uuid4

from django.db import connection
from django.db.models import Exists, Q
from django.db.models.functions import Coalesce

from .models import OutboxEvent

logger = logging.getLogger("employees.telemetry")
State = OutboxEvent.State
ACTIVE = (State.PENDING, State.RETRY, State.IN_FLIGHT)
LEASE_SECONDS = 60
RECOVERABLE = {"binding_mismatch", "invalid_producer", "forbidden_source", "certificate_error"}


def enqueue(payload, binding, created_at, policy):
    """One SQLite write statement serializes admission with all other writers."""
    data = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    timestamp = connection.ops.adapt_datetimefield_value(created_at)
    table = connection.ops.quote_name(OutboxEvent._meta.db_table)
    with connection.cursor() as cursor:
        cursor.execute(
            f"""INSERT INTO {table}
                (event_id, payload, binding, created_at, state, attempt_count,
                 next_attempt_at, last_failure, terminal_reason)
                SELECT %s, %s, %s, %s, %s, 0, %s, '', ''
                WHERE (SELECT COUNT(*) FROM {table}) < %s
                  AND (SELECT COUNT(*) FROM {table} WHERE state IN (%s, %s, %s)) < %s
                ON CONFLICT(event_id) DO NOTHING""",
            [payload["event_id"].replace("-", ""), data, binding, timestamp, State.PENDING,
             timestamp, policy.max_total, *ACTIVE, policy.max_active],
        )
        if cursor.rowcount:
            return "queued"
    existing = OutboxEvent.objects.filter(pk=payload["event_id"]).values_list("payload", "binding").first()
    if existing is None:
        return "queue_full"
    return "already_queued" if existing == (data, binding) else "local_event_conflict"


def eligible(now, policy):
    return (Q(state__in=[State.PENDING, State.RETRY], next_attempt_at__lte=now)
            | Q(state=State.IN_FLIGHT, lease_until__lte=now)
            | Q(state__in=[State.PENDING, State.RETRY],
                created_at__lte=now - timedelta(seconds=policy.max_age)))


def claim(now, config, policy):
    due = eligible(now, policy)
    event = OutboxEvent.objects.filter(due).order_by(
        Coalesce("next_attempt_at", "lease_until"), "created_at", "event_id",
    ).first()
    if event is None:
        return None, False
    current = OutboxEvent.objects.filter(due, pk=event.pk, state=event.state,
                                         attempt_count=event.attempt_count,
                                         lease_token=event.lease_token)
    failure = ""
    reason = ""
    if event.binding != config.binding:
        reason = failure = "binding_mismatch"
    elif event.created_at + timedelta(seconds=policy.max_age) <= now:
        reason = "event_expired"
    elif event.attempt_count >= policy.max_attempts:
        reason = "attempts_exhausted"
        if event.state == State.IN_FLIGHT:
            failure = "claim_expired"
    if reason:
        if current.update(**terminal(State.DEAD, now, reason, failure or event.last_failure)):
            logger.warning("outbox_dead_letter event_id=%s reason=%s", event.pk, reason)
        return None, True
    token = uuid4()
    updates = dict(state=State.IN_FLIGHT, lease_token=token, next_attempt_at=None,
                   lease_until=now + timedelta(seconds=LEASE_SECONDS),
                   attempt_count=event.attempt_count + 1, last_attempt_at=now)
    if not current.update(**updates):
        return None, True
    for name, value in updates.items():
        setattr(event, name, value)
    return event, True


def terminal(state, now, reason="", failure=""):
    return dict(state=state, finished_at=now, terminal_reason=reason, last_failure=failure,
                next_attempt_at=None, lease_token=None, lease_until=None)


def finish(event, now, **updates):
    return OutboxEvent.objects.filter(
        pk=event.pk, state=State.IN_FLIGHT, lease_token=event.lease_token, lease_until__gt=now,
    ).update(**updates) == 1


def prune(now, policy, limit, *, dead=False):
    state = State.DEAD if dead else State.DELIVERED
    age = policy.dead_retention if dead else policy.delivered_retention
    old = OutboxEvent.objects.filter(state=state, finished_at__lte=now - timedelta(seconds=age))
    ids = old.order_by("finished_at").values("pk")[:limit]
    count, _ = old.filter(pk__in=ids).delete()
    return count


def requeue(event_id, now, config, policy):
    # A single SQLite write statement serializes the capacity check with enqueue.
    available = OutboxEvent.objects.filter(state__in=ACTIVE).order_by().values("pk")
    overflow = available[policy.max_active - 1:policy.max_active]
    return OutboxEvent.objects.filter(
        ~Exists(overflow), pk=event_id, state=State.DEAD, terminal_reason__in=RECOVERABLE,
        binding=config.binding, created_at__gt=now - timedelta(seconds=policy.max_age),
    ).update(state=State.PENDING, attempt_count=0, next_attempt_at=now, finished_at=None,
             terminal_reason="", last_failure="")
