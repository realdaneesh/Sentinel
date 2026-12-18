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
