"""Prepare an attempt, send outside SQLite, and fence its acknowledgement."""

from datetime import timedelta
import json
import random

from django.db import connection
from django.utils import timezone

from .delivery_attempt import bounded_submit
from .outbox import State, claim, finish, logger, terminal


def retry_at(event, now, result, policy, uniform):
    ceiling = min(policy.retry_max, policy.retry_initial * 2 ** (event.attempt_count - 1))
    delay = uniform(ceiling / 2, ceiling)
    if result.retry_after_seconds is not None:
        minimum = min(policy.retry_max, result.retry_after_seconds)
        # Spread scheduled retries after a shared Retry-After boundary where room remains.
        delay = max(delay, uniform(minimum, min(policy.retry_max, minimum + ceiling / 2)))
    expires = event.created_at + timedelta(seconds=policy.max_age)
    return min(expires, now + timedelta(seconds=delay))


def deliver_one(config, policy, *, clock=timezone.now, uniform=random.uniform, send=bounded_submit):
    """Return whether work was found and whether an HTTP attempt was made."""
    if connection.in_atomic_block or not connection.get_autocommit():
        raise RuntimeError("Telemetry delivery requires an autocommit connection.")
    event, found = claim(clock(), config, policy)
    if event is None:
        return found, False
    result = send(config, json.loads(event.payload))
    now = clock()
    if result.delivered:
        updates = terminal(State.DELIVERED, now)
    elif not result.retryable:
        updates = terminal(State.DEAD, now, result.status, result.status)
    elif now >= event.created_at + timedelta(seconds=policy.max_age):
        updates = terminal(State.DEAD, now, "event_expired", result.status)
    elif event.attempt_count >= policy.max_attempts:
        updates = terminal(State.DEAD, now, "attempts_exhausted", result.status)
    else:
        updates = dict(state=State.RETRY, last_failure=result.status,
                       next_attempt_at=retry_at(event, now, result, policy, uniform),
                       lease_token=None, lease_until=None)
    if finish(event, now, **updates):
        level = logger.info if result.delivered else logger.warning
        level("outbox_delivery event_id=%s state=%s result=%s detection_available=%s",
              event.pk, updates["state"], result.status, result.detection_available)
    else:
        logger.warning("outbox_lease_lost event_id=%s", event.pk)
    return True, True
