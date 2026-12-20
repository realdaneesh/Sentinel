from uuid import uuid4

from django.contrib.auth.models import AbstractUser
from django.db import models
from django.utils.crypto import salted_hmac


class Employee(AbstractUser):
    employee_id = models.UUIDField(default=uuid4, unique=True, editable=False)
    display_name = models.CharField(max_length=120)
    department = models.CharField(max_length=100, blank=True)

    session_version = models.UUIDField(default=uuid4, editable=False)

    REQUIRED_FIELDS = ["display_name"]

    def save(self, *, force_insert=False, force_update=False, using=None, update_fields=None):
        if not self.is_active and (update_fields is None or "is_active" in update_fields):
            self.session_version = uuid4()
            if update_fields is not None:
                update_fields = {*update_fields, "session_version"}
        return super().save(force_insert=force_insert, force_update=force_update,
                            using=using, update_fields=update_fields)

    def _get_session_auth_hash(self, secret=None):
        # Extend Django's session authentication hash, including secret-key fallbacks.
        return salted_hmac(
            "employees.Employee.session_auth",
            f"{self.password}:{self.session_version}",
            secret=secret,
            algorithm="sha256",
        ).hexdigest()

    def get_full_name(self) -> str:
        return self.display_name


class OutboxEvent(models.Model):
    class State(models.TextChoices):
        PENDING = "pending"
        IN_FLIGHT = "in_flight"
        RETRY = "retry"
        DELIVERED = "delivered"
        DEAD = "dead_letter"

    event_id = models.UUIDField(primary_key=True, editable=False)
    payload = models.TextField(editable=False)
    binding = models.TextField(editable=False)
    created_at = models.DateTimeField(editable=False)
    state = models.CharField(max_length=16, choices=State.choices)
    attempt_count = models.PositiveSmallIntegerField(default=0)
    next_attempt_at = models.DateTimeField(null=True)
    last_attempt_at = models.DateTimeField(null=True)
    last_failure = models.CharField(max_length=32, blank=True, default="")
    terminal_reason = models.CharField(max_length=32, blank=True, default="")
    finished_at = models.DateTimeField(null=True)
    lease_token = models.UUIDField(null=True)
    lease_until = models.DateTimeField(null=True)

    class Meta:
        indexes = [
            models.Index(fields=["state", "next_attempt_at", "created_at"], name="outbox_due_idx"),
            models.Index(fields=["state", "lease_until"], name="outbox_lease_idx"),
            models.Index(fields=["state", "finished_at"], name="outbox_retention_idx"),
        ]
        constraints = [
            models.CheckConstraint(name="outbox_state_fields", condition=(
                models.Q(state__in=["pending", "retry"], next_attempt_at__isnull=False,
                         lease_token__isnull=True, lease_until__isnull=True, finished_at__isnull=True,
                         terminal_reason="")
                | models.Q(state="in_flight", next_attempt_at__isnull=True, lease_token__isnull=False,
                           lease_until__isnull=False, finished_at__isnull=True, terminal_reason="")
                | models.Q(state="delivered", next_attempt_at__isnull=True, lease_token__isnull=True,
                           lease_until__isnull=True, finished_at__isnull=False, terminal_reason="")
                | (models.Q(state="dead_letter", next_attempt_at__isnull=True, lease_token__isnull=True,
                            lease_until__isnull=True, finished_at__isnull=False)
                   & ~models.Q(terminal_reason=""))
            )),
        ]
