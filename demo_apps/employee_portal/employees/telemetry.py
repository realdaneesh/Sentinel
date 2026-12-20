"""Map employee outcomes and persist a single local observation."""

from datetime import timezone
from ipaddress import ip_address
import logging
from threading import Lock
from time import monotonic

from django.db import DatabaseError

from .browser import DEVICE_ID
from .outbox import enqueue
from .outcomes import LoginOutcome
from .telemetry_config import QueuePolicy, SentinelConfig

logger = logging.getLogger("employees.telemetry")


class UnknownAttemptCounter:
    """One fixed one-minute bucket per process, with no per-user or per-IP keys."""

    def __init__(self):
        self._lock = Lock()
        self._window = None
        self._count = 0

    def _refresh(self):
        window = int(monotonic() // 60)
        if window != self._window:
            self._window = window
            self._count = 0

    def increment(self) -> int:
        with self._lock:
            self._refresh()
            self._count = min(self._count + 1, 2**63 - 1)
            return self._count

    def snapshot(self) -> int:
        with self._lock:
            self._refresh()
            return self._count


unknown_attempts = UnknownAttemptCounter()


def client_ip(peer: object) -> str | None:
    """Use only the direct peer supplied by the server."""
    if not isinstance(peer, str) or "%" in peer:
        return None
    try:
        return ip_address(peer).compressed
    except ValueError:
        return None


def canonical_event(outcome: LoginOutcome, *, source: str, peer: object,
                    device_id: str | None = None) -> dict[str, str] | None:
    if outcome.employee_id is None:
        return None
    payload = {
        "schema_version": "1.0",
        "event_id": str(outcome.event_id),
        "user_id": str(outcome.employee_id),
        "event_type": "LOGIN_SUCCESS" if outcome.succeeded else "LOGIN_FAILURE",
        "timestamp": outcome.timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": source,
    }
    address = client_ip(peer)
    if address is not None:
        payload["ip_address"] = address
    if device_id is not None and DEVICE_ID.fullmatch(device_id):
        payload["device_id"] = device_id
    if not outcome.succeeded:
        payload["failure_reason"] = "authentication_rejected"
    return payload


def handle_outcome(outcome: LoginOutcome, config: SentinelConfig | None, *, peer: object,
                   policy: QueuePolicy, device_id: str | None = None) -> None:
    if outcome.employee_id is None:
        if unknown_attempts.increment() == 1:
            logger.info("unknown_login_window_started")
        return None
    if config is None:
        return None

    payload = canonical_event(outcome, source=config.source, peer=peer, device_id=device_id)
    try:
        status = enqueue(payload, config.binding, outcome.timestamp, policy)
    except DatabaseError:
        status = "persistence_error"
    if status in {"queue_full", "persistence_error", "local_event_conflict"}:
        logger.warning("outbox_enqueue_failed event_id=%s reason=%s", outcome.event_id, status)
