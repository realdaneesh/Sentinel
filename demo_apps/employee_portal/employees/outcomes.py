"""Local observation of a completed employee credential check."""

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID, uuid4

from django.dispatch import Signal
from django.utils import timezone


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginOutcome:
    employee_id: UUID | None
    succeeded: bool
    event_id: UUID = field(default_factory=uuid4)
    timestamp: datetime = field(default_factory=timezone.now)


# Local subscribers receive only the immutable outcome. Delivery runs once in the login view.
employee_login_observed = Signal()
