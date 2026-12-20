"""Disposable loopback HTTP verification and latency workload. Run from the repository root."""

from collections import Counter
from contextlib import closing
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import sqlite3
from statistics import median, quantiles
import subprocess
import sys
from threading import Thread
from time import monotonic, perf_counter, sleep
from uuid import uuid4

import httpx

from backend.schemas.event import EventIngestPayload

ROOT = Path(__file__).resolve().parents[2]
PORTAL = Path(__file__).resolve().parent
WINDOWS = os.name == "nt"
PORTAL_PYTHON = PORTAL / ".venv" / ("Scripts/python.exe" if WINDOWS else "bin/python")
PASSWORD = secrets.token_urlsafe(24)
N = 8


def run(args, cwd, env):
    completed = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True,
                               timeout=60, check=True)
    return completed.stdout


def port():
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait(predicate, timeout=35):
    until = monotonic() + timeout
    while monotonic() < until:
        value = predicate()
        if value:
            return value
        sleep(0.05)
    raise AssertionError("Timed out waiting for the disposable services")


def read(database, sql, args=()):
    with closing(sqlite3.connect(database, timeout=5)) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute(sql, args)]


class Lab:
    def __init__(self, prefix="009e"):
        tag = f"{prefix}-{uuid4().hex}"
        self.dir = ROOT / "sentinel-pytest" / tag
        self.dir.mkdir(parents=True)
        self.sentinel_db = self.dir / "sentinel.sqlite3"
        self.portal_db = PORTAL / "var" / f"{tag}.sqlite3"
        self.backend_port, self.portal_port = port(), port()
        self.base = f"http://127.0.0.1:{self.backend_port}"
        self.portal_url = f"http://127.0.0.1:{self.portal_port}"
        self.processes = {}
        self.backend_env = {
            **os.environ, "DATABASE_URL": "sqlite:///" + self.sentinel_db.as_posix(),
            "ENVIRONMENT": "development", "DEBUG": "false", "SECRET_KEY": secrets.token_urlsafe(64),
        }
        self.drop_next = False
        self.dropped = None
        lab = self

        class Relay(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                try:
                    response = httpx.post(
                        lab.base + self.path, content=body, timeout=3,
                        headers={"Content-Type": "application/json", "X-Sentinel-Producer-Key":
                                 self.headers["X-Sentinel-Producer-Key"]},
                    )
                except httpx.TransportError:
                    self.send_error(503)
                    return
                if lab.drop_next and response.status_code == 201:
                    lab.dropped = response.json()
                    lab.drop_next = False
                    self.close_connection = True
                    return
                self.send_response(response.status_code)
                self.send_header("Content-Type", response.headers["Content-Type"])
                self.send_header("Content-Length", str(len(response.content)))
                self.end_headers()
                self.wfile.write(response.content)

            def log_message(self, *_):
                pass

        self.relay = ThreadingHTTPServer(("127.0.0.1", 0), Relay)
        self.relay_thread = Thread(target=self.relay.serve_forever, daemon=True)
        self.relay_thread.start()
        self.portal_env = {
            **os.environ, "PORTAL_SECRET_KEY": secrets.token_urlsafe(64), "PORTAL_DEBUG": "1",
            "PORTAL_ALLOWED_HOSTS": "127.0.0.1", "PORTAL_DB_NAME": self.portal_db.name,
            "PORTAL_RECOGNITION_KEY": secrets.token_urlsafe(64), "PORTAL_SENTINEL_ENABLED": "1",
            "PORTAL_SENTINEL_BASE_URL": f"http://127.0.0.1:{self.relay.server_port}",
            "PORTAL_SENTINEL_SOURCE": "portal-lab", "PORTAL_SENTINEL_NAMESPACE": "portal-lab",
            "PORTAL_SENTINEL_INSTALLATION": tag, "PORTAL_SENTINEL_READ_TIMEOUT": "3",
            "PORTAL_OUTBOX_MAX_ACTIVE": str(N), "PORTAL_OUTBOX_RETRY_INITIAL": "3",
        }

    def manage(self, *args):
        return run([PORTAL_PYTHON, "manage.py", *args], PORTAL, self.portal_env)

    def backend(self, *args):
        return run([sys.executable, "-m", "backend.manage", *args], ROOT, self.backend_env)

    def producer(self, scope):
        self.backend("create-namespace", "--slug", scope, "--name", scope)
        self.backend("add-source-alias", "--namespace", scope, "--source", scope)
        result = self.backend("provision-producer", "--namespace", scope, "--source", scope, "--name", scope)
        return next(word for word in result.split() if word.startswith("spk_"))

    def start(self, name, args, cwd, env):
        with (self.dir / f"{name}.log").open("ab") as log:
            self.processes[name] = subprocess.Popen(
                args, cwd=cwd, env=env, stdout=log, stderr=log,
                creationflags=subprocess.CREATE_NO_WINDOW if WINDOWS else 0,
            )

    def stop(self, name):
        process = self.processes.pop(name, None)
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(5)

    def close(self):
        for name in list(self.processes):
            self.stop(name)
        self.relay.shutdown()
        self.relay.server_close()
        self.relay_thread.join(5)

    def start_backend(self):
        self.start("sentinel", [sys.executable, "-m", "uvicorn", "backend.main:app",
                                "--host", "127.0.0.1", "--port", str(self.backend_port)],
                   ROOT, self.backend_env)
        self.ready(self.base + "/openapi.json")

    def start_portal(self):
        self.start("portal", [PORTAL_PYTHON, "manage.py", "runserver",
                              f"127.0.0.1:{self.portal_port}", "--noreload"],
                   PORTAL, self.portal_env)
        self.ready(self.portal_url + "/login/")

    def start_worker(self):
        self.start("worker", [PORTAL_PYTHON, "manage.py", "send_telemetry", "--poll", "0.2"],
                   PORTAL, self.portal_env)

    @staticmethod
    def ready(url):
        def available():
            try:
                return httpx.get(url, timeout=0.5).is_success
            except httpx.TransportError:
                return False

        wait(available)

    def rows(self):
        return read(self.portal_db, "SELECT * FROM employees_outboxevent ORDER BY created_at")

    def payload(self):
        data = json.loads(self.rows()[-1]["payload"])
        EventIngestPayload.model_validate(data)
        return data

    def stored(self, payload):
        row, = read(self.sentinel_db, "SELECT * FROM login_events WHERE event_id=?", (payload["event_id"],))
        assert datetime.fromisoformat(row["timestamp"]) == datetime.fromisoformat(
            payload["timestamp"]).replace(tzinfo=None)
        assert row["device_id"] == payload["device_id"]
        return row

    def delivery(self, payload, state="delivered"):
        return wait(lambda: next(
            (row for row in self.rows() if row["event_id"] == payload["event_id"].replace("-", "")
             and row["state"] == state), None,
        ))

    def drain(self):
        return wait(lambda: all(row["state"] == "delivered" for row in self.rows()))

    def http_login(self, client, user, *, success=True):
        client.get("/login/").raise_for_status()
        start = perf_counter()
        response = client.post("/login/", data={
            "username": user, "password": PASSWORD if success else "incorrect-fixture-password",
        }, headers={"X-CSRFToken": client.cookies["sentinel_employee_csrf"]})
        elapsed = (perf_counter() - start) * 1000
        assert response.status_code == (302 if success else 200), response.status_code
        return elapsed

    def client(self):
        return httpx.Client(base_url=self.portal_url, timeout=8)

    def setup(self):
        run([sys.executable, "-m", "backend.migrate", "upgrade", "--database-url",
             self.backend_env["DATABASE_URL"]], ROOT, self.backend_env)
        self.portal_env["PORTAL_SENTINEL_API_KEY"] = self.producer("portal-lab")
        self.alt_key = self.producer("portal-alt")
        self.manage("check")
        self.manage("makemigrations", "--check", "--dry-run")
        self.manage("migrate", "employees", "0001", "--noinput")
        self.portal_env["VERIFY_FIXTURE_PASSWORD"] = PASSWORD
        self.manage("shell", "-c", """import os
from employees.models import Employee
for user in ('riley.demo', 'delay.demo', 'load.demo'):
    Employee.objects.create_user(username=user, display_name='Fictional Fixture',
                                 password=os.environ['VERIFY_FIXTURE_PASSWORD'])
""")
        del self.portal_env["VERIFY_FIXTURE_PASSWORD"]
        before = read(self.portal_db, "SELECT id, employee_id, password FROM employees_employee ORDER BY id")
        self.manage("migrate", "--noinput")
        after = read(self.portal_db, "SELECT id, employee_id, password FROM employees_employee ORDER BY id")
        assert before == after and len(after) == 3
        self.start_backend()
        self.start_portal()
        self.start_worker()

    def verify(self):
        results = {}
        with self.client() as a, self.client() as b, self.client() as c:
            self.http_login(a, "riley.demo")
            first = self.payload()
            self.delivery(first)
            self.http_login(a, "riley.demo")
            same = self.payload()
            self.delivery(same)
            self.http_login(b, "riley.demo")
            new = self.payload()
            self.delivery(new)
            assert first["device_id"] == same["device_id"] != new["device_id"]
            assert json.loads(self.stored(same)["detection_result"])["risk_score"] == 0
            novelty = json.loads(self.stored(new)["detection_result"])
            assert novelty["risk_score"] == 20 and "unfamiliar_device: +20 risk points." in novelty["reasons"]

            self.stop("sentinel")
            self.http_login(a, "riley.demo")
            offline_success = self.payload()
            self.http_login(a, "riley.demo", success=False)
            offline_failure = self.payload()
            self.delivery(offline_failure, "retry")
            self.stop("worker")
            self.stop("portal")
            self.start_portal()
            self.http_login(a, "riley.demo", success=False)
            pending = self.payload()
            assert pending["device_id"] == first["device_id"]
            self.delivery(pending, "pending")
            self.start_backend()
            self.start_worker()
            self.drain()
            for item in (offline_success, offline_failure, pending):
                self.stored(item)
            for _ in range(3):
                self.http_login(a, "riley.demo", success=False)
            self.drain()
            burst = json.loads(self.stored(self.payload())["detection_result"])
            assert burst["risk_score"] == 35

            self.drop_next = True
            self.http_login(c, "riley.demo")
            replay = self.payload()
            queued = self.delivery(replay, "retry")
            assert self.dropped["status"] == "accepted" and self.dropped["event_id"] == replay["event_id"]
            assert queued["last_failure"] == "invalid_response"
            evidence = self.evidence()
            accepted = self.stored(replay)
            self.delivery(replay)
            assert evidence == self.evidence()
            assert accepted == self.stored(replay)
            assert "result=duplicate" in (self.dir / "worker.log").read_text()
            incidents, count, links = evidence
            assert len(incidents) == count == 1 and incidents[0]["risk_score"] == 55
            event_score = json.loads(self.stored(replay)["detection_result"])["risk_score"]
            assert event_score == 55
            conflict = self.direct({**replay, "device_id": "different"})
            assert conflict.status_code == 409
            self.stored(replay)
            results["detection"] = {"same": 0, "new": novelty["risk_score"], "burst": burst["risk_score"],
                                    "combined_event": event_score, "incident": 55, "alerts": count,
                                    "incident_links": len(links), "lost_ack": queued["last_failure"]}

            self.stop("worker")
            self.http_login(a, "delay.demo")
            earlier = self.payload()
            self.http_login(b, "delay.demo")
            later = self.payload()
            assert earlier["timestamp"] < later["timestamp"]
            assert self.direct(later).status_code == 201
            assert json.loads(self.stored(later)["detection_result"])["risk_score"] == 0
            self.start_worker()
            self.drain()
            assert json.loads(self.stored(later)["detection_result"])["risk_score"] == 20
            self.stored(earlier)
            results["delayed_score_before_after"] = [0, 20]

            self.stop("worker")
            self.stop("portal")
            previous = self.portal_env.copy()
            self.portal_env.update(PORTAL_SENTINEL_NAMESPACE="portal-alt",
                                   PORTAL_SENTINEL_SOURCE="portal-alt", PORTAL_SENTINEL_API_KEY=self.alt_key)
            self.start_portal()
            self.start_worker()
            self.http_login(a, "riley.demo")
            alternate = self.payload()
            self.delivery(alternate)
            assert alternate["user_id"] == first["user_id"]
            assert self.stored(alternate)["account_id"] != self.stored(first)["account_id"]
            assert json.loads(self.stored(alternate)["detection_result"])["risk_score"] == 0
            self.stop("worker")
            self.stop("portal")
            self.portal_env = previous
        return results

    def evidence(self):
        incidents = read(self.sentinel_db, "SELECT * FROM incidents WHERE is_current=1")
        count = read(self.sentinel_db, "SELECT count(*) AS count FROM alerts WHERE is_current=1")[0]["count"]
        links = read(self.sentinel_db, "SELECT * FROM incident_events ORDER BY incident_id, event_id")
        return incidents, count, links

    def direct(self, payload):
        return httpx.post(self.base + "/api/v1/events", json=payload,
                          headers={"X-Sentinel-Producer-Key": self.portal_env["PORTAL_SENTINEL_API_KEY"]})

    def benchmark(self):
        self.start_portal()
        self.start_worker()
        with self.client() as client:
            self.http_login(client, "load.demo")
            self.drain()
            available = [self.http_login(client, "load.demo") for _ in range(N)]
            self.drain()
            self.stop("sentinel")
            offline = [self.http_login(client, "load.demo") for _ in range(N)]
            wait(lambda: all(row["attempt_count"] > 0 for row in self.rows()))
            peak = sum(row["state"] != "delivered" for row in self.rows())
            assert peak == N
            before = len(self.rows())
            self.http_login(client, "load.demo")
            assert len(self.rows()) == before and "reason=queue_full" in (self.dir / "portal.log").read_text()
            recovery_start = perf_counter()
            self.start_backend()
            self.drain()
            recovery = perf_counter() - recovery_start
            self.stop("worker")
            stopped = [self.http_login(client, "load.demo") for _ in range(N)]
            assert Counter(row["state"] for row in self.rows())["pending"] == N
            drain_start = perf_counter()
            self.start_worker()
            self.drain()
            drain = perf_counter() - drain_start
            self.stop("worker")
            self.stop("portal")
            self.portal_env["PORTAL_SENTINEL_ENABLED"] = "0"
            self.start_portal()
            self.http_login(client, "load.demo")
            disabled = [self.http_login(client, "load.demo") for _ in range(N)]
            self.stop("portal")
            self.portal_env["PORTAL_SENTINEL_ENABLED"] = "1"
        micro = self.manage("shell", "-c", """
import json, statistics, time
from django.conf import settings
from django.utils import timezone
from employees.outbox import enqueue
from employees.outcomes import LoginOutcome
from employees.telemetry import canonical_event
from employees.models import Employee
employee = Employee.objects.get(username='load.demo')
samples = []
for _ in range(8):
    outcome = LoginOutcome(employee_id=employee.employee_id, succeeded=True, timestamp=timezone.now())
    event = canonical_event(outcome, source=settings.PORTAL_SENTINEL.source, peer='127.0.0.1')
    start = time.perf_counter()
    assert enqueue(event, settings.PORTAL_SENTINEL.binding, outcome.timestamp, settings.PORTAL_OUTBOX) == 'queued'
    samples.append((time.perf_counter() - start) * 1000)
print(json.dumps(samples))
""")
        return {
            "samples_per_phase": N, "peak_active": peak, "outage_recovery_seconds": round(recovery, 3),
            "pending_drain_seconds": round(drain, 3), "pending_drain_events_per_second": round(N / drain, 2),
            "latency_ms": {name: distribution(sample) for name, sample in
                           (("available", available), ("unavailable", offline), ("worker_stopped", stopped),
                            ("disabled", disabled), ("enqueue_only", json.loads(micro.splitlines()[-1])))},
        }

def distribution(samples):
    return {key: round(value, 3) for key, value in
            zip(("min", "p50", "p90", "max"),
                (min(samples), median(samples), quantiles(samples, n=10, method="inclusive")[8], max(samples)))}


if __name__ == "__main__":
    lab = Lab()
    print(f"Disposable files: {lab.dir} and {lab.portal_db}", flush=True)
    try:
        lab.setup()
        print(json.dumps({"integration": lab.verify()}), flush=True)
        print(json.dumps({"performance": lab.benchmark(), "platform": platform.platform(),
                          "python": platform.python_version()}), flush=True)
    finally:
        lab.close()
