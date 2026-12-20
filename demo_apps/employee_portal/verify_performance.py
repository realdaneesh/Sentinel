"""Measure the existing delivery path on disposable SQLite, without runtime changes."""

from collections import defaultdict
import json
from statistics import median, quantiles
from time import monotonic, perf_counter

from . import verify_telemetry as fixture
from .verify_integration import IntegrationLab
from .verify_telemetry import PORTAL, PORTAL_PYTHON, ROOT, read, wait
import sys

BACKEND_INSTRUMENTATION = """
import os, time, uvicorn
from backend.main import app
from backend.services import event_service
original = event_service.process_event_detection

def timed(*args, **kwargs):
    start = time.perf_counter()
    try:
        return original(*args, **kwargs)
    finally:
        print("VERIFY detection", (time.perf_counter() - start) * 1000, flush=True)

event_service.process_event_detection = timed

async def measured(scope, receive, send):
    if scope["type"] != "http" or scope["method"] != "POST" or scope["path"] != "/api/v1/events":
        return await app(scope, receive, send)
    start = time.perf_counter()
    try:
        await app(scope, receive, send)
    finally:
        print("VERIFY backend", (time.perf_counter() - start) * 1000, flush=True)

uvicorn.run(measured, host="127.0.0.1", port=int(os.environ["VERIFY_PORT"]))
"""

WORKER_INSTRUMENTATION = """
import time
import django
django.setup()
from django.core.management import call_command
from employees import delivery_worker
from employees.delivery_attempt import bounded_submit
from employees.management.commands import send_telemetry

def timed(label, original):
    def measure(*args, **kwargs):
        start = time.perf_counter()
        result = original(*args, **kwargs)
        print("VERIFY", label, (time.perf_counter() - start) * 1000, flush=True)
        return result
    return measure

delivery_worker.claim = timed("claim", delivery_worker.claim)
delivery_worker.finish = timed("finish", delivery_worker.finish)
delivery = delivery_worker.deliver_one
send = timed("isolated_transport", bounded_submit)
send_telemetry.deliver_one = lambda config, policy: delivery(config, policy, send=send)
print("VERIFY ready", time.monotonic(), flush=True)
call_command("send_telemetry", once=True, batch_size=100)
"""

ISOLATION_PROBE = """
import json, os, subprocess, sys, time
from django.conf import settings
from employees.telemetry_transport import submit_event
payload = json.loads(os.environ["VERIFY_EXISTING_EVENT"])
output = {"child_startup": [], "direct_transport_duplicate": []}
for _ in range(12):
    before = time.perf_counter()
    subprocess.run([sys.executable, "-c", "from employees.delivery_attempt import main"],
                   check=True, timeout=10)
    output["child_startup"].append((time.perf_counter() - before) * 1000)
    before = time.perf_counter()
    result = submit_event(settings.PORTAL_SENTINEL, payload)
    assert result.status == "duplicate"
    output["direct_transport_duplicate"].append((time.perf_counter() - before) * 1000)
print(json.dumps(output))
"""


def stats(values):
    percentiles = quantiles(values, n=20, method="inclusive") if len(values) > 1 else values * 19
    metrics = dict(n=len(values), minimum=min(values), median=median(values), p90=percentiles[17],
                   maximum=max(values), total=sum(values))
    if len(values) >= 20:
        metrics["p95"] = percentiles[18]
    return {key: round(value, 3) for key, value in metrics.items()}


def marks(text):
    result = defaultdict(list)
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "VERIFY":
            result[parts[1]].append(float(parts[2]))
    return result


def profile(lab):
    lab.stop("worker")
    lab.stop("portal")
    lab.stop("sentinel")
    lab.backend_env["VERIFY_PORT"] = str(lab.backend_port)
    lab.portal_env.update(PORTAL_OUTBOX_MAX_ACTIVE="64", PORTAL_SENTINEL_BASE_URL=lab.base,
                          DJANGO_SETTINGS_MODULE="portal.settings")
    lab.start("sentinel-profile", [sys.executable, "-c", BACKEND_INSTRUMENTATION], ROOT, lab.backend_env)
    lab.ready(lab.base + "/openapi.json")
    lab.portal_env["VERIFY_PASSWORD"] = fixture.PASSWORD
    lab.manage("shell", "-c", """
import os
from employees.models import Employee
for index in range(6):
    Employee.objects.create_user(username=f"distributed-{index}", password=os.environ["VERIFY_PASSWORD"])
""")
    del lab.portal_env["VERIFY_PASSWORD"]
    results = {}
    backend_log = lab.dir / "sentinel-profile.log"
    for label, targets in (("one_identity", ["load.demo"] * 24),
                           ("six_identities", [f"distributed-{index % 6}" for index in range(24)])):
        lab.start_portal()
        history_count = len(lab.rows())
        start_backend_log = backend_log.stat().st_size
        with lab.client() as client:
            queued = [lab.http_login(client, user) for user in targets[:20]]
            started = monotonic()
            lab.start(label, [PORTAL_PYTHON, "-c", WORKER_INSTRUMENTATION], PORTAL, lab.portal_env)
            active = [lab.http_login(client, user) for user in targets[20:]]
            log = lab.dir / f"{label}.log"
            wait(lambda: len(lab.rows()) == history_count + len(targets) and
                 all(row["state"] == "delivered" for row in lab.rows()), timeout=120)
            elapsed = monotonic() - started
            assert lab.processes[label].wait(timeout=10) == 0
        timings = marks(log.read_text())
        with backend_log.open("rb") as source:
            source.seek(start_backend_log)
            backend = marks(source.read().decode())
        assert len(timings["isolated_transport"]) == len(targets) == len(backend["backend"])
        assert len(backend["detection"]) == len(targets)
        per_event = {
            name: stats(samples[:len(targets)]) for name, samples in (timings | backend).items()
            if name != "ready"
        }
        size = max(1, len(backend["detection"]) // 3)
        history = {"first_eight": stats(backend["detection"][:size]),
                   "last_eight": stats(backend["detection"][-size:])}
        rows = read(lab.sentinel_db, "SELECT count(*) AS events FROM login_events GROUP BY account_id ORDER BY events")
        results[label] = {"events": len(targets), "elapsed_s": round(elapsed, 3),
                          "events_s": round(len(targets) / elapsed, 3),
                          "active_send_events_s": round(len(targets) / (elapsed - (timings["ready"][0] - started)), 3),
                          "startup_ms": round(1000 * (timings["ready"][0] - started), 3),
                          "pacing_ms": 250, "portal_baseline": stats(queued), "portal_while_draining": stats(active),
                          "distributions_ms": per_event, "history": history,
                          "cumulative_histories": [row["events"] for row in rows]}
        lab.stop("portal")
    lab.portal_env["VERIFY_EXISTING_EVENT"] = json.dumps(lab.payload())
    probe = lab.manage("shell", "-c", ISOLATION_PROBE)
    results["isolation_probes"] = {name: stats(values) for name, values in json.loads(probe.splitlines()[-1]).items()}
    return results


if __name__ == "__main__":
    lab = IntegrationLab()
    print(f"Artifacts: {lab.dir}; portal: {lab.portal_db}", flush=True)
    try:
        lab.setup()
        print(json.dumps(profile(lab)), flush=True)
    finally:
        lab.close()
