"""Portal-only Django suite. Run with manage.py test."""
from dataclasses import asdict
from datetime import timedelta
from io import StringIO
import os
import secrets
import subprocess
import sys
from unittest.mock import patch
from uuid import UUID

from django.conf import settings
from django.contrib.auth import SESSION_KEY
from django.contrib.auth.hashers import identify_hasher
from django.contrib.sessions.models import Session
from django.core.cache import cache
from django.core.management import call_command, CommandError
from django.db import IntegrityError, transaction
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from .models import Employee
from .outcomes import employee_login_observed


EMPLOYEE_PASSWORD = secrets.token_urlsafe(32)
ADMIN_PASSWORD = secrets.token_urlsafe(32)
INCORRECT_PASSWORD = "wrong-test-password"


class PortalTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.employee = Employee.objects.create_user(
            username="riley.demo", display_name="Riley Demo", department="Studio",
            password=EMPLOYEE_PASSWORD,
        )
        cls.other = Employee.objects.create_user(
            username="sky.demo", display_name="Sky Private", department="Private team",
            password=EMPLOYEE_PASSWORD,
        )
        cls.inactive = Employee.objects.create_user(
            username="inactive.demo", display_name="Inactive Demo", is_active=False,
            password=EMPLOYEE_PASSWORD,
        )
        cls.admin = Employee.objects.create_superuser(
            username="operator.demo", display_name="Demo Operator", password=ADMIN_PASSWORD,
        )

    def setUp(self):
        cache.clear()
        self.outcomes = []
        employee_login_observed.connect(self.record_outcome, weak=False)
        self.addCleanup(employee_login_observed.disconnect, self.record_outcome)

    def record_outcome(self, sender, outcome, **kwargs):
        self.outcomes.append(outcome)

    def submit(self, client=None, **fields):
        client = client or self.client
        return client.post(reverse("employees:login"), {
            "username": self.employee.username, "password": EMPLOYEE_PASSWORD, **fields,
        })

    def test_employee_identifier_and_password_storage(self):
        original = self.employee.employee_id
        self.assertIsInstance(original, UUID)
        self.assertTrue(self.employee.check_password(EMPLOYEE_PASSWORD))
        self.assertEqual(identify_hasher(self.employee.password).algorithm, "argon2")
        self.assertNotIn(EMPLOYEE_PASSWORD, self.employee.password)
        self.employee.username = "riley.renamed"
        self.employee.display_name = "Riley Renamed"
        self.employee.save()
        self.employee.refresh_from_db()
        self.assertEqual(self.employee.employee_id, original)
        with self.assertRaises(IntegrityError), transaction.atomic():
            Employee.objects.create(username="duplicate", employee_id=original)

    def test_provision_command_and_duplicate_safety(self):
        with patch("employees.management.commands.provision_employee.getpass",
                   side_effect=[EMPLOYEE_PASSWORD, EMPLOYEE_PASSWORD]):
            call_command("provision_employee", username="hollis.demo",
                         display_name="Hollis Demo", department="Support", stdout=StringIO())
        account = Employee.objects.get(username="hollis.demo")
        self.assertEqual(account.department, "Support")
        self.assertFalse(account.is_staff)
        self.assertTrue(account.check_password(EMPLOYEE_PASSWORD))
        with self.assertRaises(CommandError), patch(
            "employees.management.commands.provision_employee.getpass",
        ) as prompt:
            call_command("provision_employee", username=account.username, display_name="Overwrite")
        prompt.assert_not_called()
        account.refresh_from_db()
        self.assertEqual(account.display_name, "Hollis Demo")

    def test_provision_rejects_weak_password(self):
        with self.assertRaises(CommandError), patch(
            "employees.management.commands.provision_employee.getpass", side_effect=["123", "123"],
        ):
            call_command("provision_employee", username="weak.demo", display_name="Weak Demo")
        self.assertFalse(Employee.objects.filter(username="weak.demo").exists())

    def test_dashboard_requires_login_and_only_displays_own_data(self):
        dashboard = reverse("employees:dashboard")
        self.assertRedirects(self.client.get(dashboard), reverse("employees:login") + "?next=" + dashboard)
        self.assertRedirects(self.submit(), dashboard)
        self.assertEqual(self.client.session[SESSION_KEY], str(self.employee.pk))
        response = self.client.get(dashboard)
        for expected in (self.employee.display_name, self.employee.username,
                         self.employee.department, str(self.employee.employee_id)):
            self.assertContains(response, expected)
        self.assertNotContains(response, self.other.display_name)
        self.assertNotContains(response, str(self.other.employee_id))
        self.assertNotContains(response, self.employee.password)
        self.assertIn("no-store", response["Cache-Control"])

    def test_invalid_credentials_are_generic_and_leave_no_session(self):
        for username, password in (
            (self.employee.username, INCORRECT_PASSWORD),
            ("unknown.demo", EMPLOYEE_PASSWORD),
            (self.inactive.username, EMPLOYEE_PASSWORD),
            (self.admin.username, ADMIN_PASSWORD),
        ):
            with self.subTest(username=username):
                response = self.submit(username=username, password=password)
                self.assertContains(response, "The username or password is incorrect.")
                self.assertNotContains(response, password)
                self.assertNotIn(SESSION_KEY, self.client.session)
        self.assertEqual([event.employee_id for event in self.outcomes], [
            self.employee.employee_id, None, self.inactive.employee_id, None,
        ])

    def test_missing_credentials_do_not_start_a_session_or_observation(self):
        for fields in ({"username": ""}, {"password": ""}):
            self.assertContains(self.submit(**fields), "This field is required.")
        self.assertNotIn(SESSION_KEY, self.client.session)
        self.assertEqual(self.outcomes, [])

    def test_observation_is_server_derived_and_has_no_credential_fields(self):
        before = timezone.now()
        self.submit(succeeded="false", employee_id=str(self.other.employee_id))
        self.submit(Client(), password=INCORRECT_PASSWORD, succeeded="true")
        self.assertEqual(len(self.outcomes), 2)
        accepted, rejected = self.outcomes
        self.assertTrue(accepted.succeeded)
        self.assertFalse(rejected.succeeded)
        self.assertNotEqual(accepted.event_id, rejected.event_id)
        for outcome in self.outcomes:
            self.assertEqual(outcome.employee_id, self.employee.employee_id)
            self.assertIsInstance(outcome.event_id, UUID)
            self.assertLessEqual(before, outcome.timestamp)
            self.assertEqual(outcome.timestamp.utcoffset(), timedelta(0))
            self.assertEqual(set(asdict(outcome)), {"employee_id", "succeeded", "event_id", "timestamp"})

    def test_unknown_identifier_creates_no_employee_or_trusted_identity(self):
        count = Employee.objects.count()
        self.submit(username="other.unknown")
        self.assertEqual(Employee.objects.count(), count)
        self.assertEqual(len(self.outcomes), 1)
        self.assertIsNone(self.outcomes[0].employee_id)

    def test_external_redirect_is_rejected(self):
        for target in ("https://example.org/", "//example.org/"):
            with self.subTest(target=target):
                self.assertRedirects(self.submit(Client(), next=target), reverse("employees:dashboard"))

    def test_session_rotation_and_logout_invalidate_stale_cookie(self):
        guest = self.client.session
        guest["marker"] = "anonymous"
        guest.save()
        old = guest.session_key
        self.submit()
        current = self.client.cookies[settings.SESSION_COOKIE_NAME].value
        self.assertNotEqual(current, old)
        self.assertFalse(Session.objects.filter(session_key=old).exists())
        self.assertEqual(self.client.get(reverse("employees:logout")).status_code, 405)
        self.assertRedirects(self.client.post(reverse("employees:logout")), reverse("employees:login"))
        self.assertFalse(Session.objects.filter(session_key=current).exists())
        stale = Client()
        stale.cookies[settings.SESSION_COOKIE_NAME] = current
        self.assertEqual(stale.get(reverse("employees:dashboard")).status_code, 302)

    def test_login_and_logout_enforce_csrf(self):
        client = Client(enforce_csrf_checks=True)
        self.assertEqual(self.submit(client).status_code, 403)
        self.assertEqual(self.outcomes, [])
        client.get(reverse("employees:login"))
        token = client.cookies[settings.CSRF_COOKIE_NAME].value
        self.assertEqual(self.submit(client, csrfmiddlewaretoken=token).status_code, 302)
        rotated = client.cookies[settings.CSRF_COOKIE_NAME].value
        self.assertNotEqual(token, rotated)
        self.assertEqual(client.post(reverse("employees:logout")).status_code, 403)
        self.assertEqual(client.post(reverse("employees:logout"), {"csrfmiddlewaretoken": rotated}).status_code, 302)

    def test_deactivation_denies_existing_sessions_and_reactivation_requires_login(self):
        self.submit()
        existing = Client()
        existing.cookies[settings.SESSION_COOKIE_NAME] = self.client.cookies[settings.SESSION_COOKIE_NAME].value
        original_id = self.employee.employee_id
        self.employee.is_active = False
        self.employee.save(update_fields=["is_active"])
        self.assertEqual(self.client.get(reverse("employees:dashboard")).status_code, 302)
        self.employee.is_active = True
        self.employee.save(update_fields=["is_active"])
        self.assertEqual(existing.get(reverse("employees:dashboard")).status_code, 302)
        self.assertRedirects(self.submit(), reverse("employees:dashboard"))
        self.assertEqual(self.employee.employee_id, original_id)

    @override_settings(EMPLOYEE_LOGIN_LIMIT=2)
    def test_throttling_uses_direct_peer_and_does_not_emit_an_outcome(self):
        with patch("employees.views.time.time", return_value=120):
            for _ in range(2):
                self.submit(password=INCORRECT_PASSWORD)
            response = self.client.post(reverse("employees:login"), {
                "username": self.employee.username, "password": EMPLOYEE_PASSWORD,
            }, HTTP_X_FORWARDED_FOR="192.0.2.1")
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response["Retry-After"], "60")
        self.assertEqual(len(self.outcomes), 2)
        self.assertNotIn(SESSION_KEY, self.client.session)

    def test_admin_login_is_separate_and_employee_has_no_admin_access(self):
        self.submit()
        self.assertEqual(self.client.get(reverse("admin:index")).status_code, 302)
        ordinary = Client()
        self.assertEqual(ordinary.post(reverse("admin:login"), {
            "username": self.employee.username, "password": EMPLOYEE_PASSWORD,
        }).status_code, 200)
        self.assertNotIn(SESSION_KEY, ordinary.session)
        operator = Client()
        response = operator.post(reverse("admin:login"), {
            "username": self.admin.username, "password": ADMIN_PASSWORD,
        })
        self.assertRedirects(response, reverse("admin:index"))
        self.assertContains(operator.get(reverse("admin:index")), "Employee portal administration")
        self.assertEqual(operator.get(reverse("employees:dashboard")).status_code, 403)
        self.assertEqual(len(self.outcomes), 1)

    def test_admin_can_provision_edit_and_reset_employee_password(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("admin:employees_employee_add"), {
            "username": "casey.demo", "display_name": "Casey Demo", "department": "Design",
            "password1": EMPLOYEE_PASSWORD, "password2": EMPLOYEE_PASSWORD,
        })
        self.assertEqual(response.status_code, 302)
        employee = Employee.objects.get(username="casey.demo")
        change_url = reverse("admin:employees_employee_change", args=[employee.pk])
        self.assertNotContains(self.client.get(change_url), employee.password)
        response = self.client.post(change_url, {
            "username": employee.username, "display_name": "Casey Changed", "department": "Research",
        })
        self.assertEqual(response.status_code, 302)
        employee.refresh_from_db()
        self.assertFalse(employee.is_active)
        self.assertEqual(employee.display_name, "Casey Changed")
        response = self.client.post(reverse("admin:auth_user_password_change", args=[employee.pk]), {
            "password1": ADMIN_PASSWORD, "password2": ADMIN_PASSWORD, "usable_password": "true",
        })
        self.assertEqual(response.status_code, 302)
        employee.refresh_from_db()
        self.assertTrue(employee.check_password(ADMIN_PASSWORD))

    def test_login_requires_no_sentinel_connection(self):
        with patch("socket.create_connection", side_effect=AssertionError("No network expected")):
            self.assertRedirects(self.submit(), reverse("employees:dashboard"))


class ConfigurationTests(TestCase):
    def run_config(self, code, **environment):
        return subprocess.run(
            [sys.executable, "-c", code], cwd=settings.BASE_DIR,
            env={**os.environ, "PORTAL_DEBUG": "0", "PORTAL_ALLOWED_HOSTS": "demo.example",
                 "PORTAL_DB_NAME": "employee-portal-config.sqlite3", **environment},
            capture_output=True, text=True, timeout=20,
        )

    def test_production_defaults_and_backend_database_independence(self):
        result = self.run_config(
            "from portal import settings; "
            "assert settings.SESSION_COOKIE_SECURE and settings.CSRF_COOKIE_SECURE; "
            "assert settings.SECURE_SSL_REDIRECT; "
            "assert settings.DATABASES['default']['NAME'].name == 'employee-portal-config.sqlite3'",
            DATABASE_URL="sqlite:///sentinel.db",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unsafe_configuration_fails_closed(self):
        for environment, message in (
            ({"PORTAL_SECRET_KEY": ""}, "PORTAL_SECRET_KEY"),
            ({"PORTAL_ALLOWED_HOSTS": "*"}, "PORTAL_ALLOWED_HOSTS"),
            ({"PORTAL_DB_NAME": "../../sentinel.db"}, "PORTAL_DB_NAME"),
            ({"PORTAL_DEBUG": "1"}, "loopback hosts"),
        ):
            with self.subTest(environment=environment):
                result = self.run_config("from portal import settings", **environment)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
