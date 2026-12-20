"""Run with Django's portal-only test runner."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
import secrets
import ssl
from unittest.mock import Mock, patch
from uuid import uuid4

from django.contrib.auth import SESSION_KEY
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.db import OperationalError
from django.test import Client, SimpleTestCase, TestCase, override_settings
from django.urls import reverse

from .models import Employee, OutboxEvent
from .outcomes import LoginOutcome
from .telemetry import UnknownAttemptCounter, canonical_event, client_ip
from .telemetry_config import load_sentinel_config
from .telemetry_transport import DeliveryResult, _DeadlineReader, submit_event

ENV = {
    "PORTAL_SENTINEL_ENABLED": "1",
    "PORTAL_SENTINEL_BASE_URL": "http://127.0.0.1:8000/",
    "PORTAL_SENTINEL_API_KEY": f"spk_{uuid4().hex}.{secrets.token_urlsafe(32)}",
    "PORTAL_SENTINEL_SOURCE": "employee-portal",
    "PORTAL_SENTINEL_INSTALLATION": "test-installation",
    "PORTAL_SENTINEL_NAMESPACE": "test-namespace",
}
CONFIG = load_sentinel_config(ENV)


class ConfigurationTests(SimpleTestCase):
    def test_disabled_ignores_unused_settings_and_key_is_redacted(self):
        self.assertIsNone(load_sentinel_config({"PORTAL_SENTINEL_BASE_URL": "invalid"}))
        self.assertNotIn(CONFIG.api_key, repr(CONFIG))

    def test_only_explicit_origins_with_secure_remote_endpoints(self):
        for url in (
            "http://remote.example", "https://user:secret@remote.example", "https://remote.example/path",
            "https://remote.example?secret", "https://remote.example#fragment", "https://remote.example:0",
            "https://[::1]extra", "https://remote.example:", "https://remote.example\n",
            "https://remote.example\\misleading", "file:///tmp",
        ):
            with self.subTest(url=url), self.assertRaises(ImproperlyConfigured):
                load_sentinel_config({**ENV, "PORTAL_SENTINEL_BASE_URL": url})
        for url, scheme, host, port in (
            ("http://localhost", "http", "127.0.0.1", 80),
            ("http://[::1]:8000", "http", "::1", 8000),
            ("https://sentinel.example/", "https", "sentinel.example", 443),
        ):
            config = load_sentinel_config({**ENV, "PORTAL_SENTINEL_BASE_URL": url})
            self.assertEqual((config.scheme, config.host, config.port), (scheme, host, port))

    def test_invalid_enabled_configuration_has_no_secret_values_in_error(self):
        for name, value in (
            ("PORTAL_SENTINEL_API_KEY", "secret-fragment"),
            ("PORTAL_SENTINEL_SOURCE", " other "),
            ("PORTAL_SENTINEL_SOURCE", "*"),
            ("PORTAL_SENTINEL_CONNECT_TIMEOUT", "inf"),
            ("PORTAL_SENTINEL_READ_TIMEOUT", "nan"),
        ):
            with self.subTest(name=name), self.assertRaises(ImproperlyConfigured) as err:
                load_sentinel_config({**ENV, name: value})
            self.assertNotIn("secret-fragment", str(err.exception))
            self.assertNotIn(CONFIG.api_key, str(err.exception))


class MappingTests(SimpleTestCase):
    def test_mapping_is_an_allowlist_and_preserves_ids_and_timestamp(self):
        when = datetime(2026, 12, 18, 12, 1, 2, 12345, tzinfo=timezone(timedelta(hours=5, minutes=30)))
        outcome = LoginOutcome(employee_id=uuid4(), succeeded=True, timestamp=when)
        data = canonical_event(outcome, source=CONFIG.source, peer="2001:0DB8::01")
        self.assertEqual(data, {
            "schema_version": "1.0", "event_id": str(outcome.event_id),
            "user_id": str(outcome.employee_id), "timestamp": "2026-12-18T06:31:02.012345Z",
            "event_type": "LOGIN_SUCCESS", "source": CONFIG.source, "ip_address": "2001:db8::1",
        })
        rejected = replace(outcome, succeeded=False)
        payload = canonical_event(rejected, source=CONFIG.source, peer="invalid")
        self.assertEqual(payload, {
            **{key: value for key, value in data.items() if key != "ip_address"},
            "event_type": "LOGIN_FAILURE", "failure_reason": "authentication_rejected",
        })
        self.assertEqual(canonical_event(rejected, source=CONFIG.source, peer=None), payload)

    def test_unknown_does_not_map_and_ip_ignores_malformed_hosts(self):
        self.assertIsNone(canonical_event(LoginOutcome(employee_id=None, succeeded=False),
                                          source=CONFIG.source, peer="192.0.2.1"))
        self.assertEqual(client_ip("192.0.2.42"), "192.0.2.42")
        self.assertEqual(client_ip("0:0:0:0:0:0:0:1"), "::1")
        for peer in (None, 123, "", "fe80::1%eth0", "127.0.0.1:1234", " 127.0.0.1", "[::1]", "300.1.2.3"):
            with self.subTest(peer=peer):
                self.assertIsNone(client_ip(peer))

    def test_unknown_counter_is_thread_safe_and_resets_on_window_change(self):
        counter = UnknownAttemptCounter()
        with patch("employees.telemetry.monotonic", return_value=120):
            with ThreadPoolExecutor(max_workers=8) as pool:
                self.assertEqual(sorted(pool.map(lambda _: counter.increment(), range(200))),
                                 list(range(1, 201)))
            self.assertEqual(counter.snapshot(), 200)
        with patch("employees.telemetry.monotonic", return_value=180):
            self.assertEqual(counter.snapshot(), 0)
            self.assertEqual(counter.increment(), 1)


class TransportTests(SimpleTestCase):
    def setUp(self):
        self.payload = canonical_event(LoginOutcome(employee_id=uuid4(), succeeded=True),
                                       source=CONFIG.source, peer="127.0.0.1")
        self.connection = Mock()
        self.response = self.connection.getresponse.return_value
        self.response.length = None
        self.response.getheader.side_effect = lambda name, default=None: {
            "Content-Type": "application/json", "Retry-After": "17",
        }.get(name, default)
        self.factory = patch("employees.telemetry_transport.HTTPConnection", return_value=self.connection)
        self.mock_factory = self.factory.start()
        self.addCleanup(self.factory.stop)

    def envelope(self, status, **fields):
        result = {"schema_version": "1.0", "status": status, "event_id": self.payload["event_id"],
                  "detection_result": None, **fields}
        self.response.read.return_value = json.dumps(result).encode()

    def test_accepted_without_detection_and_request_headers(self):
        self.response.status = 201
        self.envelope("accepted")
        result = submit_event(CONFIG, self.payload)
        self.assertTrue(result.delivered)
        self.assertFalse(result.detection_available)
        self.assertEqual(result.event_id, self.payload["event_id"])
        self.mock_factory.assert_called_once_with("127.0.0.1", 8000, timeout=0.25)
        method, target = self.connection.request.call_args.args
        self.assertEqual((method, target), ("POST", "/api/v1/events"))
        options = self.connection.request.call_args.kwargs
        self.assertEqual(options["headers"]["X-Sentinel-Producer-Key"], CONFIG.api_key)
        self.assertEqual(options["headers"]["Content-Type"], "application/json")
        self.assertEqual(json.loads(options["body"]), self.payload)
        self.connection.close.assert_called_once()

    def test_duplicate_with_detection(self):
        self.response.status = 200
        self.envelope("duplicate", detection_result={"risk_score": 35})
        result = submit_event(CONFIG, self.payload)
        self.assertTrue(result.delivered)
        self.assertTrue(result.detection_available)
        self.assertEqual(result.status, "duplicate")

    def test_rejections_and_redirect_never_consume_body_or_repeat(self):
        for status, reason, retryable in (
            (302, "redirect_rejected", False), (400, "bad_request", False),
            (401, "invalid_producer", False), (403, "forbidden_source", False),
            (408, "request_timeout", True), (409, "event_id_conflict", False),
            (413, "payload_too_large", False), (415, "unsupported_media_type", False),
            (422, "validation_error", False), (429, "rate_limited", True),
            (503, "storage_unavailable", True), (500, "server_error", True),
        ):
            with self.subTest(status=status):
                self.connection.request.reset_mock()
                self.response.status = status
                result = submit_event(CONFIG, self.payload)
                self.assertFalse(result.delivered)
                self.assertEqual((result.status, result.retryable), (reason, retryable))
                self.assertEqual(result.retry_after_seconds, 17 if retryable else None)
                self.connection.request.assert_called_once()
        self.response.read.assert_not_called()

    def test_timeout_connection_failure_and_tls_validation(self):
        self.connection.connect.side_effect = TimeoutError
        result = submit_event(CONFIG, self.payload)
        self.assertEqual(result.status, "connect_or_write_timeout")
        self.assertTrue(result.retryable)
        self.connection.connect.side_effect = ConnectionRefusedError(CONFIG.api_key)
        result = submit_event(CONFIG, self.payload)
        self.assertEqual(result.status, "connection_error")
        self.assertNotIn(CONFIG.api_key, repr(result))
        self.connection.connect.side_effect = None
        self.connection.getresponse.side_effect = TimeoutError
        result = submit_event(CONFIG, self.payload)
        self.assertEqual(result.status, "read_timeout")
        self.assertFalse(result.delivered)
        self.assertEqual(result.event_id, self.payload["event_id"])
        with patch("employees.telemetry_transport.HTTPSConnection", return_value=self.connection) as tls:
            self.connection.connect.side_effect = ssl.SSLCertVerificationError
            result = submit_event(replace(CONFIG, scheme="https"), self.payload)
        context = tls.call_args.kwargs["context"]
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(result.status, "certificate_error")
        self.assertFalse(result.retryable)

    def test_malformed_ambiguous_truncated_and_oversize_acknowledgements(self):
        self.response.status = 201
        for body in (
            b"{", b'{"event_id":"one","event_id":"two"}', b"[]", b"x" * 32769,
        ):
            with self.subTest(size=len(body)):
                self.response.read.return_value = body
                self.assertFalse(submit_event(CONFIG, self.payload).delivered)
                self.response.read.assert_called_with(32769)
        self.envelope("accepted", event_id=str(uuid4()))
        self.assertFalse(submit_event(CONFIG, self.payload).delivered)
        self.envelope("duplicate")
        self.assertFalse(submit_event(CONFIG, self.payload).delivered)
        self.envelope("accepted")
        self.response.length = len(self.response.read.return_value) + 1
        self.assertFalse(submit_event(CONFIG, self.payload).delivered)

    def test_deadline_caps_multiple_socket_reads(self):
        sock = Mock()
        sock.makefile.return_value = BytesIO(b"ab")
        buffer = bytearray(1)
        with _DeadlineReader(sock, deadline=1.0) as reader:
            with patch("employees.telemetry_transport.monotonic", side_effect=[0.2, 0.9, 1.1]):
                self.assertEqual(reader.readinto(buffer), 1)
                self.assertEqual(reader.readinto(buffer), 1)
                with self.assertRaises(TimeoutError):
                    reader.readinto(buffer)
        self.assertEqual(sock.settimeout.call_count, 2)
        self.assertAlmostEqual(sock.settimeout.call_args.args[0], 0.1)


class PortalTelemetryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.password = secrets.token_urlsafe(32)
        cls.employee = Employee.objects.create_user(
            username="telemetry.demo", display_name="Privacy Fixture", department="Fixture Department",
            password=cls.password,
        )
        cls.inactive = Employee.objects.create_user(
            username="inactive.telemetry", display_name="Inactive Fixture", is_active=False,
            password=cls.password,
        )

    def setUp(self):
        cache.clear()
        self.post_url = reverse("employees:login")

    @override_settings(PORTAL_SENTINEL=CONFIG)
    def test_real_login_outcomes_once_with_no_forwarded_ip_or_account_details(self):
        with patch("employees.telemetry_transport.submit_event") as send, patch("employees.views.time.sleep"):
            outcomes = (
                (self.employee, self.password, "LOGIN_SUCCESS"),
                (self.employee, "wrong", "LOGIN_FAILURE"),
                (self.inactive, self.password, "LOGIN_FAILURE"),
            )
            for account, password, event_type in outcomes:
                client = Client()
                response = client.post(self.post_url, {
                    "username": account.username, "password": password, "event_type": "forged",
                }, REMOTE_ADDR="2001:0db8::1", HTTP_X_FORWARDED_FOR="198.51.100.20",
                    HTTP_FORWARDED="for=198.51.100.21", HTTP_X_REAL_IP="198.51.100.22")
                telemetry = json.loads(OutboxEvent.objects.order_by("-created_at").first().payload)
                self.assertEqual(telemetry["ip_address"], "2001:db8::1")
                self.assertEqual(telemetry["user_id"], str(account.employee_id))
                self.assertEqual(telemetry["event_type"], event_type)
                self.assertNotIn(account.password, str(telemetry))
                self.assertNotIn(self.password, str(telemetry))
                self.assertNotIn(account.username, str(telemetry))
                self.assertNotIn(account.display_name, str(telemetry))
                self.assertNotIn(account.department or "absent-field", str(telemetry))
                if event_type == "LOGIN_SUCCESS":
                    self.assertEqual(response.status_code, 302)
                    self.assertIn(SESSION_KEY, client.session)
                else:
                    self.assertContains(response, "The username or password is incorrect.")
                    self.assertNotIn(SESSION_KEY, client.session)
            send.assert_not_called()
            self.assertEqual(OutboxEvent.objects.count(), 3)

    @override_settings(PORTAL_SENTINEL=CONFIG)
    def test_unknown_incomplete_and_csrf_rejected_never_attempt_delivery(self):
        with (patch("employees.telemetry.unknown_attempts", UnknownAttemptCounter()) as counter,
              patch("employees.telemetry_transport.submit_event") as send, patch("employees.views.time.sleep")):
            unknown = self.client.post(self.post_url, {"username": "unknown", "password": self.password})
            self.assertContains(unknown, "The username or password is incorrect.")
            self.assertEqual(counter.snapshot(), 1)
            self.client.post(self.post_url, {"username": self.employee.username})
            request = {"username": self.employee.username, "password": self.password}
            self.assertEqual(Client(enforce_csrf_checks=True).post(self.post_url, request).status_code, 403)
            self.assertEqual(counter.snapshot(), 1)
            send.assert_not_called()
            self.assertFalse(OutboxEvent.objects.exists())

    @override_settings(PORTAL_SENTINEL=CONFIG)
    def test_local_persistence_failure_does_not_change_either_authentication_result(self):
        with (patch("employees.telemetry_transport.HTTPConnection") as connect,
              patch("employees.telemetry.enqueue", side_effect=OperationalError(CONFIG.api_key)),
              patch("employees.views.time.sleep"), self.assertLogs("employees.telemetry") as logs):
            response = self.client.post(self.post_url, {
                "username": self.employee.username, "password": self.password,
            })
            self.assertEqual(response.status_code, 302)
            self.assertIn(SESSION_KEY, self.client.session)
            anonymous = Client()
            failed = anonymous.post(self.post_url, {
                "username": self.employee.username, "password": "wrong",
            })
            self.assertContains(failed, "The username or password is incorrect.")
            self.assertNotContains(failed, "connection_error")
            self.assertNotContains(failed, CONFIG.api_key)
            self.assertNotIn(SESSION_KEY, anonymous.session)
        connect.assert_not_called()
        self.assertFalse(OutboxEvent.objects.exists())
        self.assertEqual(len(logs.output), 2)
        self.assertIn("reason=persistence_error", logs.output[0])
        self.assertNotIn(CONFIG.api_key, str(logs.output))

    @override_settings(PORTAL_SENTINEL=None)
    def test_disabled_uses_no_http(self):
        with patch("employees.telemetry_transport.submit_event") as send:
            self.assertEqual(self.client.post(self.post_url, {
                "username": self.employee.username, "password": self.password,
            }).status_code, 302)
            send.assert_not_called()
            self.assertFalse(OutboxEvent.objects.exists())
