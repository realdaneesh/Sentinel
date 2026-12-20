"""Task 009F's disposable Windows/loopback HTTP verification.

Run from the root backend environment. No existing databases are opened for writes.
"""

import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
import secrets
import sqlite3
import subprocess
import sys
from time import sleep
from uuid import uuid4

import httpx
import jwt

from . import verify_telemetry as fixture
from .verify_telemetry import Lab, PORTAL, PORTAL_PYTHON, ROOT, read, wait

API = "/api/v1"


def require(response, status):
    assert response.status_code == status, (response.request.method, response.request.url.path,
                                            response.status_code, status)
    return response.json() if response.content and "json" in response.headers.get("content-type", "") else None


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def snapshot(source, destination):
    with closing(sqlite3.connect(f"{source.as_uri()}?mode=ro", uri=True)) as original:
        with closing(sqlite3.connect(destination)) as copy:
            original.backup(copy)
            assert copy.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


class IntegrationLab(Lab):
    def __init__(self):
        super().__init__("009f")

    def setup(self):
        super().setup()
        self.portal_env["VERIFY_FIXTURE_PASSWORD"] = fixture.PASSWORD
        try:
            self.manage("shell", "-c", """
import os
from employees.models import Employee
Employee.objects.create_user(username="inactive.demo", is_active=False,
                             password=os.environ["VERIFY_FIXTURE_PASSWORD"])
""")
        finally:
            del self.portal_env["VERIFY_FIXTURE_PASSWORD"]

    def operators(self):
        password = secrets.token_urlsafe(24)
        env = {**self.backend_env, "VERIFY_OPERATOR_PASSWORD": password}
        subprocess.run([sys.executable, "-c", """
import os
from unittest.mock import patch
from backend.manage import main
with patch("getpass.getpass", return_value=os.environ["VERIFY_OPERATOR_PASSWORD"]):
    main(["bootstrap-admin", "--username", "admin.demo"])
"""], cwd=ROOT, env=env, check=True, capture_output=True, timeout=30)
        with httpx.Client(base_url=self.base + API, timeout=8) as client:
            def login(name):
                issued = require(client.post("/auth/login", json={"username": name, "password": password}), 200)
                profile = require(client.get("/auth/me", headers=bearer(issued["access_token"])), 200)
                assert profile["id"] == issued["user_id"] and profile["role"] == issued["role"]
                return issued

            admin = login("admin.demo")
            admin_headers = bearer(admin["access_token"])
            for name in ("viewer.demo", "analyst.demo"):
                created = require(client.post("/auth/register", json={"username": name, "password": password}), 201)
                assert created["role"] == "viewer"
                if name == "analyst.demo":
                    require(client.patch(f"/auth/users/{created['id']}/role",
                                         json={"role": "analyst"}, headers=admin_headers), 200)
            viewer, analyst = login("viewer.demo"), login("analyst.demo")
            for operator in (admin, viewer, analyst):
                assert operator["role"] == operator["username"].split(".")[0]
            require(client.get("/auth/users", headers=admin_headers), 200)
            require(client.get("/auth/users", headers=bearer(analyst["access_token"])), 403)
            require(client.patch(f"/auth/users/{viewer['user_id']}/role", json={"role": "admin"},
                                 headers=bearer(analyst["access_token"])), 403)
            require(client.get("/events"), 401)
            require(client.get("/events", headers=bearer("invalid-fixture-token")), 401)
            expired = jwt.encode({"sub": viewer["username"], "uid": viewer["user_id"], "role": "viewer",
                                  "exp": datetime.now(timezone.utc) - timedelta(seconds=10)},
                                 self.backend_env["SECRET_KEY"], algorithm="HS256")
            require(client.get("/events", headers=bearer(expired)), 401)
            require(client.get("/events", headers={"X-Sentinel-Producer-Key":
                                                   self.portal_env["PORTAL_SENTINEL_API_KEY"]}), 401)
            require(client.post("/events", headers=admin_headers, json={}), 401)
            require(client.post("/auth/login", json={"username": "viewer.demo", "password": "incorrect"}), 401)
        return bearer(viewer["access_token"]), bearer(analyst["access_token"])

    def post_form(self, client, username, password, *, csrf=True, extra=None):
        require(client.get("/login/"), 200)
        cookie = client.cookies["sentinel_employee_csrf"]
        headers = {"X-CSRFToken": cookie} if csrf else {}
        return client.post("/login/", data={"username": username, "password": password},
                           headers={**headers, **(extra or {})})

    def event(self, client, event, headers, status="evaluated"):
        observed = require(client.get(f"/events/{event['event_id']}", headers=headers), 200)
        assert observed["detection_status"] == status
        for field in ("event_id", "user_id", "event_type", "source", "device_id", "ip_address", "failure_reason"):
            assert observed.get(field) == event.get(field), field
        assert datetime.fromisoformat(observed["timestamp"]) == datetime.fromisoformat(event["timestamp"])
        return observed

    def run_core(self):
        viewer, analyst = self.operators()
        api = httpx.Client(base_url=self.base + API, timeout=8)
        results = {}
        with api, self.client() as a, self.client() as b:
            spoof = {"X-Forwarded-For": "203.0.113.20", "Forwarded": "for=203.0.113.21;proto=https",
                     "X-Real-IP": "203.0.113.22", "X-Forwarded-Proto": "https"}
            response = self.post_form(a, "riley.demo", fixture.PASSWORD, extra=spoof)
            require(response, 302)
            assert "secure" not in response.headers["set-cookie"].lower()
            assert require(a.get("/dashboard/"), 200) is None
            initial = self.payload()
            assert initial["ip_address"] == "127.0.0.1"
            assert a.cookies["sentinel_employee_browser"] not in json.dumps(initial)
            self.delivery(initial)
            first = self.event(api, initial, viewer)
            ns = first["namespace_id"]
            assert first["detection_result"]["risk_score"] == 0
            require(a.post("/logout/", headers={"X-CSRFToken": a.cookies["sentinel_employee_csrf"]}), 302)
            require(a.get("/dashboard/"), 302)
            self.http_login(a, "riley.demo")
            same = self.payload()
            self.delivery(same)
            assert same["device_id"] == initial["device_id"]
            assert self.event(api, same, viewer)["detection_result"]["risk_score"] == 0
            self.http_login(b, "riley.demo")
            novel = self.payload()
            self.delivery(novel)
            assert novel["device_id"] != same["device_id"]
            assert self.event(api, novel, viewer)["detection_result"]["risk_score"] == 20
            assert require(api.get("/incidents", headers=viewer), 200)["total"] == 0
            results.update(A={"events": 2, "risk": 0}, B={"events": 1, "risk": 20},
                           F={"events": 1, "risk": 0})

            self.http_login(a, "delay.demo")
            other = self.payload()
            self.delivery(other)
            other_result = self.event(api, other, viewer)
            assert other["device_id"] == initial["device_id"] and other_result["account_id"] != first["account_id"]
            assert other_result["detection_result"]["risk_score"] == 0
            results["G"] = {"events": 2, "risk": 0}

            self.verify_ip(a, api, viewer, initial, results)
            for _ in range(5):
                self.http_login(a, "riley.demo", success=False)
            burst = self.payload()
            self.drain()
            assert self.event(api, burst, viewer)["detection_result"]["risk_score"] == 35
            results["D"] = {"events": 5, "risk": 35}

            self.drop_next = True
            with self.client() as third:
                self.http_login(third, "riley.demo")
                combined = self.payload()
            self.delivery(combined, "retry")
            initial_evidence = self.evidence()
            self.delivery(combined)
            assert initial_evidence == self.evidence()
            assert self.dropped["event_id"] == combined["event_id"]
            assert "result=duplicate" in (self.dir / "worker.log").read_text()
            combined_result = self.event(api, combined, viewer)
            assert combined_result["detection_result"]["risk_score"] == 55
            results["E"] = self.investigation(api, viewer, analyst, combined, ns)

            self.exclusions(a, results)
            results["H"] = self.namespace(api, viewer, initial, combined)
            results["I"] = self.delayed(api, viewer)
            results["J"] = self.processing(api, viewer)
            results["failed_detection"] = self.failed_detection(api, viewer)
        return results

    def verify_ip(self, browser, api, viewer, initial, results):
        self.portal_env["PORTAL_ALLOWED_HOSTS"] = "127.0.0.1,[::1]"
        try:
            self.start("portal-ipv6", [PORTAL_PYTHON, "manage.py", "runserver",
                                      f"[::1]:{self.portal_port}", "--noreload"], PORTAL, self.portal_env)
            with httpx.Client(base_url=f"http://[::1]:{self.portal_port}", timeout=8, trust_env=False) as v6:
                def ready():
                    try:
                        return v6.get("/login/").is_success
                    except httpx.TransportError:
                        return False

                wait(ready, timeout=12)
                v6.cookies.clear()
                v6.cookies.set("sentinel_employee_browser", browser.cookies["sentinel_employee_browser"])
                self.http_login(v6, "riley.demo")
                payload = self.payload()
                self.delivery(payload)
                event = self.event(api, payload, viewer)
                assert payload["ip_address"] == "::1" and payload["device_id"] == initial["device_id"]
                assert event["detection_result"]["risk_score"] == 20
                assert "unfamiliar_ip: +20 risk points." in event["detection_result"]["reasons"]
                results["C"] = {"events": 1, "risk": 20, "peers": ["127.0.0.1", "::1"]}
        finally:
            self.stop("portal-ipv6")

    def investigation(self, api, viewer, analyst, combined, namespace):
        incidents = require(api.get("/incidents", headers=viewer, params={"namespace_id": namespace}), 200)
        incident, = incidents["items"]
        incident_path = f"/incidents/{incident['incident_id']}"
        alert, = require(api.get("/alerts", headers=analyst, params={"namespace_id": namespace}), 200)["items"]
        alert_path = f"/alerts/{alert['alert_id']}"
        require(api.patch(incident_path, headers=viewer, json={"status": "investigating"}), 403)
        require(api.patch(alert_path, headers=viewer, json={"is_acknowledged": True}), 403)
        detail = require(api.get(incident_path, headers=analyst), 200)
        assert detail["risk_score"] == 55 and detail["severity"] == alert["severity"] == "HIGH"
        assert len(detail["events"]) == 6 and len({row["event_id"] for row in detail["events"]}) == 6
        assert detail["explanations"]
        acknowledged = require(api.patch(alert_path, headers=analyst, json={"is_acknowledged": True}), 200)
        require(api.patch(incident_path, headers=analyst, json={"status": "investigating"}), 200)
        assert acknowledged["acknowledged_by"] == "analyst.demo"
        assert require(self.direct(combined), 200)["status"] == "duplicate"
        require(self.direct({**combined, "device_id": "other-fixture"}), 409)
        prior = datetime.fromisoformat(combined["timestamp"]) - timedelta(minutes=2)
        delayed = {**combined, "event_id": str(uuid4()), "event_type": "LOGIN_FAILURE",
                   "failure_reason": "authentication_rejected", "timestamp": prior.isoformat()}
        require(self.direct(delayed), 201)
        refreshed = require(api.get(incident_path, headers=analyst), 200)
        alert_after = require(api.get(alert_path, headers=analyst), 200)
        assert refreshed["status"] == "investigating" and alert_after["is_acknowledged"]
        assert refreshed["is_current"] and alert_after["is_current"] and len(refreshed["events"]) == 7
        audit = read(self.sentinel_db, "SELECT actor, action FROM audit_logs WHERE resource_id IN (?, ?) ORDER BY id",
                     (incident["incident_id"], alert["alert_id"]))
        assert {(row["actor"], row["action"]) for row in audit} == {
            ("analyst.demo", "ACKNOWLEDGE_ALERT"), ("analyst.demo", "UPDATE_INCIDENT_STATUS"),
        }
        page = require(api.get("/events", headers=viewer, params={"namespace_id": namespace, "limit": 1,
                                                                "event_type": "LOGIN_FAILURE"}), 200)
        assert page["limit"] == 1 and page["total"] >= 6 and len(page["items"]) == 1
        return {"events": 6, "risk": 55, "incident": 55, "alerts": 1, "evidence": [6, 7],
                "retained_disposition": refreshed["status"], "retained_acknowledgement": True,
                "audit_actions": [row["action"] for row in audit]}

    def exclusions(self, client, results):
        before = len(self.rows())
        require(self.post_form(client, "inactive.demo", fixture.PASSWORD), 200)
        inactive = self.payload()
        assert inactive["event_type"] == "LOGIN_FAILURE"
        self.delivery(inactive)
        require(self.post_form(client, "unregistered.demo", fixture.PASSWORD), 200)
        require(self.post_form(client, "riley.demo", ""), 200)
        require(self.post_form(client, "riley.demo", fixture.PASSWORD, csrf=False), 403)
        require(client.get("/login/", headers={"Host": "unapproved.invalid"}), 400)
        assert len(self.rows()) == before + 1
        self.stop("portal")
        self.portal_env["PORTAL_SENTINEL_ENABLED"] = "0"
        self.start_portal()
        self.http_login(client, "load.demo")
        # A fast incomplete submission exercises the same per-peer throttle without extra expensive hashes.
        code = None
        for _ in range(62):
            response = self.post_form(client, "load.demo", "")
            code = response.status_code
            if code == 429:
                assert int(response.headers["Retry-After"]) > 0
                break
        assert code == 429 and len(self.rows()) == before + 1
        self.stop("portal")
        self.portal_env["PORTAL_SENTINEL_ENABLED"] = "1"
        self.start_portal()
        results["exclusions"] = {"inactive": "LOGIN_FAILURE", "excluded":
                                 ["unknown", "incomplete", "csrf", "throttled", "disabled"],
                                 "invalid_host": 400}

    def namespace(self, api, viewer, original, combined):
        headers = {"X-Sentinel-Producer-Key": self.alt_key}
        cross = {**combined, "source": "portal-alt"}
        require(api.post("/events", headers=headers, json=cross), 409)
        require(api.post("/events", headers=headers, json=combined), 403)
        alternate = {**cross, "event_id": str(uuid4()), "timestamp": datetime.now(timezone.utc).isoformat()}
        require(api.post("/events", headers=headers, json=alternate), 201)
        event = self.event(api, alternate, viewer)
        original_result = self.event(api, original, viewer)
        assert event["account_id"] != original_result["account_id"]
        assert event["namespace_id"] != original_result["namespace_id"]
        assert event["detection_result"]["risk_score"] == 0
        namespace = event["namespace_id"]
        namespaces = require(api.get("/authentication-namespaces", headers=viewer), 200)
        assert any(row["id"] == namespace and row["slug"] == "portal-alt" for row in namespaces)
        assert require(api.get("/incidents", headers=viewer, params={"namespace_id": namespace}), 200)["total"] == 0
        return {"events": 1, "risk": 0, "cross_conflict": 409, "wrong_source": 403}

    def delayed(self, api, viewer):
        self.stop("worker")
        with self.client() as a, self.client() as b:
            self.http_login(a, "load.demo")
            earlier = self.payload()
            self.http_login(b, "load.demo")
            later = self.payload()
        require(self.direct(later), 201)
        assert self.event(api, later, viewer)["detection_result"]["risk_score"] == 0
        self.start_worker()
        self.drain()
        assert self.event(api, later, viewer)["detection_result"]["risk_score"] == 20
        self.event(api, earlier, viewer)
        return {"events": 2, "risk_before_after": [0, 20]}

    def processing(self, api, viewer):
        original = self.payload()
        future = {**original, "event_id": str(uuid4()),
                  "timestamp": (datetime.now(timezone.utc) + timedelta(seconds=3)).isoformat()}
        accepted = require(self.direct(future), 201)
        assert accepted["detection_result"] is None
        assert self.event(api, future, viewer, "pending")["detection_result"] is None
        sleep(3.1)
        self.backend("reevaluate-due", "--namespace", "portal-lab", "--identity", future["user_id"])
        event = self.event(api, future, viewer)
        return {"events": 1, "pending_then_evaluated": True, "risk_after": event["detection_result"]["risk_score"]}

    def failed_detection(self, api, viewer):
        self.stop("sentinel")
        command = """
import os
from unittest.mock import patch
import uvicorn
from backend.main import app
with patch("backend.services.detection_adapter.reconcile_identity",
           side_effect=RuntimeError("009F disposable detector fault")):
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ["VERIFY_FAULT_PORT"]))
"""
        self.start("fault-sentinel", [sys.executable, "-c", command], ROOT,
                   {**self.backend_env, "VERIFY_FAULT_PORT": str(self.backend_port)})
        self.ready(self.base + "/openapi.json")
        with self.client() as browser:
            self.http_login(browser, "riley.demo")
        payload = self.payload()
        assert self.delivery(payload)["state"] == "delivered"
        assert self.event(api, payload, viewer, "failed")["detection_result"] is None
        self.stop("fault-sentinel")
        self.start_backend()
        self.backend("reevaluate-due", "--namespace", "portal-lab", "--identity", payload["user_id"])
        assert self.event(api, payload, viewer)["detection_result"] is not None
        return {"outbox": "delivered", "before": "failed", "after": "evaluated"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=("core", "baseline"))
    args = parser.parse_args()
    lab = IntegrationLab()
    print(f"Artifacts: {lab.dir}; portal: {lab.portal_db}", flush=True)
    try:
        lab.setup()
        result = lab.run_core() if args.suite == "core" else lab.verify()
        print(json.dumps(result), flush=True)
    finally:
        lab.close()


if __name__ == "__main__":
    main()
