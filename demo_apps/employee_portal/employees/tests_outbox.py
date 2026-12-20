from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from io import StringIO
import json
import secrets
from threading import Barrier
from time import sleep
from unittest.mock import Mock, patch
from uuid import uuid4

from django.contrib.auth import SESSION_KEY
from django.core.cache import cache
from django.core.management import CommandError, call_command
from django.db import IntegrityError, OperationalError, connection, connections, transaction
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from .browser import cookie_name
from .delivery_worker import deliver_one
from .models import Employee, OutboxEvent
from .outbox import LEASE_SECONDS, State, claim, enqueue, finish, prune, requeue, terminal
from .outcomes import LoginOutcome
from .telemetry import canonical_event
from .telemetry_config import QueuePolicy
from .telemetry_transport import DeliveryResult
from .tests_telemetry import CONFIG

POLICY = QueuePolicy(max_active=2, max_total=3, max_attempts=2, max_age=180)


def put(now, policy=POLICY, config=CONFIG):
    event = canonical_event(LoginOutcome(employee_id=uuid4(), succeeded=True, timestamp=now),
                            source=config.source, peer=None)
    return event, enqueue(event, config.binding, now, policy)


class OutboxTests(TransactionTestCase):
    def setUp(self):
        self.now = timezone.now()
        self.payload, status = put(self.now)
        self.assertEqual(status, "queued")
        self.pk = self.payload["event_id"]

    def row(self):
        return OutboxEvent.objects.get(pk=self.pk)

    def send_result(self, code, *, retry=False, hint=None, config=CONFIG, policy=POLICY):
        def send(actual, payload):
            self.assertFalse(connection.in_atomic_block)
            self.assertTrue(connection.get_autocommit())
            self.assertEqual(payload, self.payload)
            self.assertEqual(actual, config)
            return DeliveryResult(self.pk, code, retryable=retry, retry_after_seconds=hint)

        self.assertEqual(deliver_one(config, policy, clock=lambda: self.now,
                                     uniform=lambda _low, high: high, send=send), (True, True))

    def test_payload_identity_and_binding_are_immutable_at_database_level(self):
        self.assertEqual(enqueue(self.payload, CONFIG.binding, self.now, POLICY), "already_queued")
        self.assertEqual(enqueue({**self.payload, "source": "different"}, CONFIG.binding,
                                 self.now, POLICY), "local_event_conflict")
        for update in ({"payload": "{}"}, {"binding": "other"}, {"created_at": timezone.now()},
                       {"event_id": uuid4()}, {"state": State.DELIVERED}):
            with self.assertRaises(IntegrityError), transaction.atomic():
                OutboxEvent.objects.filter(pk=self.pk).update(**update)
        with self.assertRaises(IntegrityError):
            enqueue({**self.payload, "event_id": str(uuid4()), "source": "a" * 2048},
                    CONFIG.binding, self.now, POLICY)

    def test_ambiguous_ack_and_confirmed_duplicate(self):
        self.send_result("invalid_response", retry=True)
        self.assertEqual(self.row().state, State.RETRY)
        self.now = self.row().next_attempt_at
        self.send_result("duplicate")
        row = self.row()
        self.assertEqual((row.state, row.attempt_count), (State.DELIVERED, 2))
        self.assertEqual(json.loads(row.payload), self.payload)

    def test_rate_limit_with_hint_then_attempt_exhaustion(self):
        policy = replace(POLICY, retry_max=30)
        self.send_result("rate_limited", retry=True, hint=25, policy=policy)
        self.assertEqual(self.row().next_attempt_at, self.now + timedelta(seconds=26))
        self.now = self.row().next_attempt_at
        self.send_result("storage_unavailable", retry=True, policy=policy)
        self.assertEqual(self.row().terminal_reason, "attempts_exhausted")
        self.assertEqual(self.row().last_failure, "storage_unavailable")

    def test_retry_conditions_and_age_expiration(self):
        send = Mock()
        for result in ("connection_error", "read_timeout", "attempt_deadline", "server_error"):
            self.send_result(result, retry=True, policy=replace(POLICY, max_attempts=12))
            self.assertEqual(self.row().state, State.RETRY)
            self.now = self.row().next_attempt_at
        self.now += timedelta(seconds=180)
        self.assertEqual(deliver_one(CONFIG, POLICY, clock=lambda: self.now, send=send), (True, False))
        send.assert_not_called()
        self.assertEqual(self.row().terminal_reason, "event_expired")

    def test_conflict_is_terminal_and_not_requeueable(self):
        self.send_result("event_id_conflict")
        self.assertEqual(self.row().terminal_reason, "event_id_conflict")
        self.assertEqual(requeue(self.pk, self.now, CONFIG, POLICY), 0)

    def test_binding_mismatch_and_rotation_recovery(self):
        for config in (replace(CONFIG, host="localhost"), replace(CONFIG, namespace="different"),
                       replace(CONFIG, installation="different"), replace(CONFIG, source="different"),
                       replace(CONFIG, api_key=f"spk_{uuid4().hex}.{secrets.token_urlsafe(32)}")):
            send = Mock()
            self.assertEqual(deliver_one(config, POLICY, clock=lambda: self.now, send=send), (True, False))
            send.assert_not_called()
            self.assertEqual(self.row().terminal_reason, "binding_mismatch")
            self.assertEqual(requeue(self.pk, self.now, config, POLICY), 0)
            self.assertEqual(requeue(self.pk, self.now, CONFIG, POLICY), 1)
        self.send_result("invalid_producer")
        rotated = replace(CONFIG, api_key=CONFIG.api_key[:37] + secrets.token_urlsafe(32))
        self.assertEqual(requeue(self.pk, self.now, rotated, POLICY), 1)
        self.send_result("accepted", config=rotated)
        self.assertEqual(self.row().state, State.DELIVERED)

    def test_requeue_capacity_and_diagnostics(self):
        self.send_result("forbidden_source")
        put(self.now)
        put(self.now)
        stdout = StringIO()
        call_command("telemetry_queue", "status", stdout=stdout)
        self.assertEqual(json.loads(stdout.getvalue())["counts"]["dead_letter"], 1)
        stdout = StringIO()
        call_command("telemetry_queue", "dead", stdout=stdout)
        for secret in (CONFIG.api_key, self.payload["user_id"], self.payload["source"], "payload"):
            self.assertNotIn(secret, stdout.getvalue())
        with override_settings(PORTAL_SENTINEL=CONFIG, PORTAL_OUTBOX=POLICY):
            with self.assertRaises(CommandError):
                call_command("telemetry_queue", "requeue", self.pk)

    def test_capacity_and_retention(self):
        second, status = put(self.now + timedelta(microseconds=1))
        self.assertEqual(status, "queued")
        self.assertEqual(put(self.now)[1], "queue_full")
        self.send_result("accepted")
        third, status = put(self.now + timedelta(microseconds=2))
        self.assertEqual(status, "queued")
        event, _ = claim(self.now + timedelta(seconds=1), CONFIG, POLICY)
        self.assertEqual(str(event.pk), second["event_id"])
        finish(event, self.now + timedelta(seconds=1),
               **terminal(State.DEAD, self.now + timedelta(seconds=1), "validation_error"))
        self.assertEqual(put(self.now)[1], "queue_full")
        now = self.now + timedelta(seconds=POLICY.dead_retention + 2)
        self.assertEqual(prune(now, POLICY, 20), 1)
        self.assertTrue(OutboxEvent.objects.filter(pk=third["event_id"], state=State.PENDING).exists())
        with self.assertRaises(CommandError):
            call_command("telemetry_queue", "cleanup", "--dead")
        self.assertEqual(prune(now, POLICY, 20, dead=True), 1)

    def test_lease_expiry_and_fencing(self):
        first, _ = claim(self.now, CONFIG, POLICY)
        self.assertEqual(claim(self.now, CONFIG, POLICY), (None, False))
        later = self.now + timedelta(seconds=LEASE_SECONDS)
        newer, _ = claim(later, CONFIG, POLICY)
        self.assertNotEqual(first.lease_token, newer.lease_token)
        self.assertFalse(finish(first, later, **terminal(State.DELIVERED, later)))
        self.assertTrue(finish(newer, later, **terminal(State.DELIVERED, later)))

    def race(self, action):
        barrier = Barrier(4)

        def run(_):
            barrier.wait(timeout=10)
            try:
                for _ in range(50):
                    try:
                        return action()
                    except OperationalError as error:
                        if "locked" not in str(error):
                            raise
                        sleep(0.01)
                self.fail("SQLite remained locked")
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=4) as pool:
            return list(pool.map(run, range(4)))

    def test_concurrent_enqueue_and_claim(self):
        self.assertEqual(self.race(lambda: put(self.now)[1]).count("queued"), 1)
        claimed = self.race(lambda: claim(self.now, CONFIG, POLICY)[0])
        self.assertEqual({str(event.pk) for event in claimed if event},
                         {str(pk) for pk in OutboxEvent.objects.values_list("pk", flat=True)})
        self.assertEqual(sum(event is not None for event in claimed), 2)

    def test_worker_shutdown_finishes_current_pass_item_only(self):
        def stop_in_attempt(*args):
            import signal
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
            return True, True

        with (override_settings(PORTAL_SENTINEL=CONFIG, PORTAL_OUTBOX=POLICY),
              patch("employees.management.commands.send_telemetry.deliver_one",
                    side_effect=stop_in_attempt) as send):
            call_command("send_telemetry", "--batch-size", "2")
        send.assert_called_once()


@override_settings(PORTAL_SENTINEL=CONFIG, PORTAL_RECOGNITION_KEY=secrets.token_urlsafe(64),
                   PORTAL_OUTBOX=QueuePolicy(), PORTAL_FAILURE_RESPONSE_FLOOR=0)
class BrowserTests(TestCase):
    def setUp(self):
        cache.clear()
        self.password = secrets.token_urlsafe(24)
        self.employee = Employee.objects.create_user(username="fictional", password=self.password)
        self.login = reverse("employees:login")

    def post(self, client, user=None, password=None):
        return client.post(self.login, {"username": (user or self.employee).username,
                                       "password": password or self.password})

    def device(self):
        return json.loads(OutboxEvent.objects.latest("created_at").payload)["device_id"]

    def test_cookie_lifecycle_and_session_independence(self):
        client = self.client
        cookie = client.get(self.login).cookies[cookie_name()]
        self.assertTrue(cookie["httponly"])
        self.assertEqual((cookie["path"], cookie["samesite"], cookie["domain"]), ("/", "Lax", ""))
        session_before = client.session.session_key
        self.assertEqual(self.post(client).status_code, 302)
        self.assertNotEqual(client.session.session_key, session_before)
        first = self.device()
        self.assertNotIn(cookie.value, OutboxEvent.objects.latest("created_at").payload)
        self.assertNotIn(client.session.session_key, OutboxEvent.objects.latest("created_at").payload)
        client.post(reverse("employees:logout"))
        self.assertEqual(client.cookies[cookie_name()].value, cookie.value)
        self.assertEqual(self.post(client, password="incorrect").status_code, 200)
        self.assertNotIn(SESSION_KEY, client.session)
        self.assertEqual(self.device(), first)
        second_user = Employee.objects.create_user(username="second", password=self.password)
        self.post(client, user=second_user)
        self.assertEqual(self.device(), first)
        self.post(Client())
        self.assertNotEqual(self.device(), first)
        del client.cookies[cookie_name()]
        self.post(client)
        self.assertNotEqual(self.device(), first)

    def test_bad_and_expired_cookie_replacement(self):
        client = self.client
        original = client.get(self.login).cookies[cookie_name()].value
        for bad in ("*", original + "x"):
            client.cookies[cookie_name()] = bad
            self.assertNotEqual(client.get(self.login).cookies[cookie_name()].value, bad)
        client.cookies[cookie_name()] = original
        with patch("django.core.signing.time.time", return_value=timezone.now().timestamp() + 7776001):
            self.assertNotEqual(client.get(self.login).cookies[cookie_name()].value, original)

    @override_settings(DEBUG=True)
    def test_recognition_cookie_is_redacted_in_debug_error_response(self):
        client = Client(raise_request_exception=False)
        original = client.get(self.login).cookies[cookie_name()].value
        with (patch("employees.views.EmployeeLoginView.form_valid", side_effect=RuntimeError("fixture")),
              self.assertLogs("django.request", level="ERROR") as logs):
            response = self.post(client)
        self.assertNotContains(response, original, status_code=500)
        self.assertNotContains(response, self.password, status_code=500)
        self.assertNotIn(original, str(logs.output))

    @override_settings(PORTAL_RECOGNITION_SECURE=True)
    def test_https_cookie_and_key_rotation(self):
        old_key_cookie = self.client.get(self.login, secure=True).cookies[cookie_name()]
        self.assertTrue(cookie_name().startswith("__Host-"))
        self.assertTrue(old_key_cookie["secure"])
        with override_settings(PORTAL_RECOGNITION_KEY=secrets.token_urlsafe(64)):
            self.assertNotEqual(self.client.get(self.login, secure=True).cookies[cookie_name()].value,
                                old_key_cookie.value)

    @override_settings(PORTAL_RECOGNITION_KEY="")
    def test_disabled_recognition_omits_device(self):
        response = self.post(self.client)
        self.assertNotIn(cookie_name(), response.cookies)
        self.assertNotIn("device_id", json.loads(OutboxEvent.objects.latest("created_at").payload))

    @override_settings(PORTAL_OUTBOX=QueuePolicy(max_active=1, max_total=1))
    def test_saturation_preserves_authentication_and_queued_record(self):
        self.post(self.client, password="incorrect")
        original = OutboxEvent.objects.get().payload
        with self.assertLogs("employees.telemetry", level="WARNING") as logs:
            self.assertEqual(self.post(self.client).status_code, 302)
        self.assertIn(SESSION_KEY, self.client.session)
        self.assertIn("queue_full", logs.output[0])
        self.assertEqual(OutboxEvent.objects.get().payload, original)
