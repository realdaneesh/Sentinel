"""Scoped projection of canonical v1 authentication events."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Iterable, Literal

EventType = Literal["LOGIN_SUCCESS", "LOGIN_FAILURE"]


def utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Feature event timestamps must be timezone-aware")
    return value.astimezone(timezone.utc)


def utc_text(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class AuthenticationEvent:
    """Canonical v1 fields projected onto trusted internal account scope."""

    event_id: str
    namespace_id: str
    account_id: str
    timestamp: datetime
    event_type: EventType
    device_id: str | None = None
    ip_address: str | None = None
    # Allows a canonical caller to carry an opaque payload equality token.
    payload_hash: str | None = None
    quarantined: bool = False

    def __post_init__(self) -> None:
        if not self.event_id or not self.namespace_id or not self.account_id:
            raise ValueError("Event and internal scope IDs are required")
        if self.event_type not in ("LOGIN_SUCCESS", "LOGIN_FAILURE"):
            raise ValueError("Unsupported canonical authentication outcome")
        object.__setattr__(self, "timestamp", utc(self.timestamp))
        if self.device_id is not None and (
            not self.device_id or self.device_id != self.device_id.strip()
            or len(self.device_id) > 256 or "\x00" in self.device_id
        ):
            raise ValueError("Invalid canonical device ID")
        if self.ip_address is not None:
            if "%" in self.ip_address or self.ip_address != self.ip_address.strip():
                raise ValueError("Invalid canonical IP address")
            # Matches existing novelty rules. IPv4-mapped IPv6 remains IPv6.
            object.__setattr__(self, "ip_address", ip_address(self.ip_address).compressed)

    @property
    def success(self) -> bool:
        return self.event_type == "LOGIN_SUCCESS"


def scoped_unique_events(
    events: Iterable[AuthenticationEvent],
    namespace_id: str,
    account_id: str,
    *,
    target: AuthenticationEvent | None = None,
) -> dict[str, AuthenticationEvent]:
    """Deduplicate canonical observations within one authorized scope."""
    seen = {target.event_id: target} if target is not None else {}
    for event in events:
        if (event.quarantined or event.account_id != account_id
                or event.namespace_id != namespace_id):
            continue
        previous = seen.setdefault(event.event_id, event)
        if previous != event:
            raise ValueError("Conflicting duplicate authentication event")
    return seen


@dataclass(frozen=True, slots=True)
class HistoryContext:
    """Reusable observation snapshot. Bounded coverage is contiguous to the target."""

    events: Iterable[AuthenticationEvent]
    complete_available_history: bool = False
    coverage_start: datetime | None = None
    receipt_cutoff: datetime | None = None

    def __post_init__(self) -> None:
        if type(self.complete_available_history) is not bool:
            raise TypeError("complete_available_history must be a bool")
        if self.coverage_start is not None:
            if self.complete_available_history:
                raise ValueError("Complete available history cannot have a lower bound")
            object.__setattr__(self, "coverage_start", utc(self.coverage_start))
        if self.receipt_cutoff is not None:
            object.__setattr__(self, "receipt_cutoff", utc(self.receipt_cutoff))
        # Freeze the supplied projection once so repeated consumers see the same rows.
        object.__setattr__(self, "events", tuple(self.events))

    @property
    def coverage(self) -> str:
        if self.complete_available_history:
            return "complete_available"
        return "bounded" if self.coverage_start is not None else "unknown"

    def covers(self, target: datetime, window: timedelta) -> bool:
        return self.complete_available_history or (
            self.coverage_start is not None and target - self.coverage_start >= window
        )

    def eligible(self, target: AuthenticationEvent) -> list[AuthenticationEvent]:
        if target.quarantined:
            raise ValueError("Quarantined events cannot be feature targets")
        if self.coverage_start is not None and self.coverage_start > target.timestamp:
            raise ValueError("History coverage starts after target")
        seen = scoped_unique_events(self.events, target.namespace_id, target.account_id, target=target)
        eligible = []
        for event in seen.values():
            if event.timestamp < target.timestamp and (
                self.coverage_start is None or event.timestamp >= self.coverage_start
            ):
                eligible.append(event)
        return sorted(eligible, key=lambda event: event.timestamp, reverse=True)
