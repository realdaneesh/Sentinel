"""Task 009F operational and transport verification on disposable databases."""

import argparse
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
from threading import Thread
from time import monotonic
from uuid import uuid4

import httpx

from .verify_integration import IntegrationLab, require, snapshot
from .verify_telemetry import PORTAL, PORTAL_PYTHON, ROOT, read, run, wait
from . import verify_telemetry as fixture


def certificates(directory):
    openssl = shutil.which("openssl")
    if openssl is None:
        openssl = Path("C:/Program Files/Git/usr/bin/openssl.exe")
    if not Path(openssl).is_file():
        raise RuntimeError("Install OpenSSL or make it available on PATH for the disposable TLS rehearsal.")
    ca, ca_key = directory / "ca.pem", directory / "ca.key"
    cert, key, csr = directory / "leaf.pem", directory / "leaf.key", directory / "leaf.csr"
    extensions = directory / "leaf.cnf"
    extensions.write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
                          "keyUsage=critical,digitalSignature,keyEncipherment\n"
                          "basicConstraints=critical,CA:FALSE\n", encoding="ascii")
    common = [openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes"]
    run([*common, "-x509", "-days", "2", "-subj", "/CN=Sentinel 009F disposable CA",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
         "-keyout", ca_key, "-out", ca], ROOT, os.environ)
    run([*common, "-subj", "/CN=127.0.0.1", "-keyout", key, "-out", csr], ROOT, os.environ)
    run([openssl, "x509", "-req", "-in", csr, "-days", "2", "-CA", ca, "-CAkey", ca_key,
         "-CAcreateserial", "-extfile", extensions, "-out", cert], ROOT, os.environ)
    expired = directory / "expired.pem"
    run([openssl, "x509", "-req", "-in", csr, "-not_before", "20000101000000Z",
         "-not_after", "20000102000000Z", "-CA", ca, "-CAkey", ca_key, "-CAserial", directory / "ca.srl",
         "-extfile", extensions, "-out", expired], ROOT, os.environ)
    return ca, cert, key, expired


@contextmanager
def tls_server(handler, cert, key):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def tls(lab):
    lab.stop("worker")
    lab.stop("portal")
    lab.stop("sentinel")
    ca, cert, key, expired = certificates(lab.dir)
    lab.base = f"https://127.0.0.1:{lab.backend_port}"
    lab.portal_url = f"https://127.0.0.1:{lab.portal_port}"
    lab.start("sentinel", [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1",
                           "--port", str(lab.backend_port), "--ssl-certfile", cert, "--ssl-keyfile", key],
              ROOT, lab.backend_env)
    config = lab.portal_env
    config.update(PORTAL_DEBUG="0", PORTAL_SENTINEL_BASE_URL=lab.base, SSL_CERT_FILE=str(ca),
                  VERIFY_TLS_PORT=str(lab.portal_port), VERIFY_TLS_CERT=str(cert), VERIFY_TLS_KEY=str(key),
                  DJANGO_SETTINGS_MODULE="portal.settings")
    lab.start("portal", [PORTAL_PYTHON, "-c", """
import os, ssl
from wsgiref.simple_server import make_server
from portal.wsgi import application

def serve_request(environ, start_response):
    environ["HTTPS"] = "on"
    environ["wsgi.url_scheme"] = "https"
    return application(environ, start_response)

with make_server("127.0.0.1", int(os.environ["VERIFY_TLS_PORT"]), serve_request) as server:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.environ["VERIFY_TLS_CERT"], os.environ["VERIFY_TLS_KEY"])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
"""], PORTAL, config)
    trust = ssl.create_default_context(cafile=str(ca))

    def ready(url, client):
        def up():
            try:
                return client.get(url).is_success
            except httpx.TransportError:
                return False

        wait(up)

    with httpx.Client(verify=trust, timeout=3, trust_env=False) as secure:
        ready(lab.base + "/openapi.json", secure)
        ready(lab.portal_url + "/login/", secure)
        secure.cookies.clear()
        response = secure.get(lab.portal_url + "/login/")
        browser_cookie = "__Host-sentinel_employee_browser"
        assert browser_cookie in secure.cookies
        recognition = next(value for value in response.headers.get_list("set-cookie") if browser_cookie in value)
        for attribute in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/"):
            assert attribute in recognition
        assert "Domain=" not in recognition
        login = {"username": "riley.demo", "password": fixture.PASSWORD}
        require(secure.post(lab.portal_url + "/login/", data=login), 403)
        csrf = secure.cookies["sentinel_employee_csrf"]
        require(secure.post(lab.portal_url + "/login/", data=login,
                            headers={"X-CSRFToken": csrf, "Origin": "https://unapproved.invalid"}), 403)
        valid = secure.post(lab.portal_url + "/login/", data=login,
                            headers={"X-CSRFToken": csrf, "Origin": lab.portal_url})
        require(valid, 302)
        session = next(value for value in valid.headers.get_list("set-cookie")
                       if value.startswith("sentinel_employee_session="))
        assert "Secure" in session and "HttpOnly" in session and "SameSite=Lax" in session
        require(secure.get(lab.portal_url + "/dashboard/"), 200)
    lab.start_worker()
    payload = lab.payload()
    lab.delivery(payload)
    assert lab.stored(payload)["detection_status"] == "evaluated"
    lab.stop("worker")

    requests = Counter()

    class Sink(BaseHTTPRequestHandler):
        def do_POST(self):
            requests["sink_requests"] += 1
            self.send_error(500)

        def log_message(self, *_):
            pass

    def probe(origin, *, trust_ca=True):
        env = {**config, "PORTAL_SENTINEL_BASE_URL": origin}
        if not trust_ca:
            env.pop("SSL_CERT_FILE", None)
            env.pop("SSL_CERT_DIR", None)
        # Use a separate canonical ID so any accidental delivery is distinguishable.
        env["VERIFY_PROBE"] = json.dumps({**payload, "event_id": str(uuid4())})
        return json.loads(run([PORTAL_PYTHON, "-c", """
from dataclasses import asdict
import json, os
from employees.delivery_attempt import bounded_submit
from employees.telemetry_config import load_sentinel_config
result = bounded_submit(load_sentinel_config(os.environ), json.loads(os.environ["VERIFY_PROBE"]))
print(json.dumps({"status": result.status, "retryable": result.retryable}))
"""], PORTAL, env))

    untrusted = probe(lab.base, trust_ca=False)
    mismatch = probe(f"https://localhost:{lab.backend_port}")
    assert untrusted == mismatch == {"status": "certificate_error", "retryable": False}
    with tls_server(Sink, expired, key) as expired_port:
        expired_result = probe(f"https://127.0.0.1:{expired_port}")
    assert expired_result == untrusted
    with tls_server(Sink, cert, key) as sink_port:
        class Redirect(BaseHTTPRequestHandler):
            def do_POST(self):
                requests["redirect_requests"] += 1
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(307)
                self.send_header("Location", f"https://127.0.0.1:{sink_port}/api/v1/events")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_):
                pass

        with tls_server(Redirect, cert, key) as redirect_port:
            rejected = probe(f"https://127.0.0.1:{redirect_port}")
    assert rejected == {"status": "redirect_rejected", "retryable": False}
    assert requests == {"redirect_requests": 1}
    assert len(read(lab.sentinel_db, "SELECT event_id FROM login_events")) == 1
    return {"trusted_delivery": "evaluated", "untrusted": untrusted["status"], "mismatch": mismatch["status"],
            "expired": expired_result["status"],
            "redirect": rejected["status"], "redirect_target_requests": 0,
            "secure_cookie_and_https_csrf": True}


def reliability(lab):
    results = {}
    lab.stop("worker")
    old_key = lab.portal_env["PORTAL_SENTINEL_API_KEY"]
    with lab.client() as client:
        lab.http_login(client, "riley.demo")
        rotate = lab.payload()
        public_id = old_key.split(".")[0][4:]
        minted = lab.backend("rotate-producer", "--id", public_id)
        new_key = next(word for word in minted.split() if word.startswith("spk_"))
        assert new_key.split(".")[0] == old_key.split(".")[0] and new_key != old_key
        lab.manage("send_telemetry", "--once")
        rejected = lab.delivery(rotate, "dead_letter")
        assert rejected["terminal_reason"] == "invalid_producer"
        lab.portal_env["PORTAL_SENTINEL_API_KEY"] = new_key
        lab.manage("telemetry_queue", "requeue", rotate["event_id"])
        lab.manage("send_telemetry", "--once")
        recovered = lab.delivery(rotate)
        assert json.loads(recovered["payload"]) == rotate
        lab.http_login(client, "delay.demo", success=False)
        dead = lab.payload()
        # Persist a realistic permanent disposition using the worker with a deliberately changed local label.
        label = lab.portal_env["PORTAL_SENTINEL_INSTALLATION"]
        lab.portal_env["PORTAL_SENTINEL_INSTALLATION"] = "unrelated-installation"
        lab.manage("send_telemetry", "--once")
        assert lab.delivery(dead, "dead_letter")["terminal_reason"] == "binding_mismatch"
        lab.portal_env["PORTAL_SENTINEL_INSTALLATION"] = label
        results["binding"] = {"rotation": True, "invalid_key": 401, "binding_mismatch": True}
        lab.http_login(client, "load.demo")
        pending = lab.payload()
        queued = lab.delivery(pending, "pending")
        lab.stop("sentinel")
        lab.start_worker()
        abandoned = lab.delivery(pending, "in_flight")
        lab.stop("worker")
        lab.stop("portal")
        lab.start_portal()
        assert lab.delivery(pending, "in_flight")["lease_token"] == abandoned["lease_token"]
        lab.http_login(client, "riley.demo")
        after_restart = lab.payload()
        assert after_restart["device_id"] == rotate["device_id"]
        assert lab.delivery(after_restart, "pending")["attempt_count"] == 0
        portal_copy = PORTAL / "var" / ("009f-restore-" + uuid4().hex + ".sqlite3")
        sentinel_copy = lab.dir / "sentinel-snapshot.sqlite3"
        snapshot(lab.portal_db, portal_copy)
        snapshot(lab.sentinel_db, sentinel_copy)
        assert read(lab.portal_db, "SELECT * FROM employees_employee") == read(portal_copy, "SELECT * FROM employees_employee")
        assert lab.rows() == read(portal_copy, "SELECT * FROM employees_outboxevent ORDER BY created_at")
        states = sorted({row["state"] for row in lab.rows()})
        assert states == ["dead_letter", "delivered", "in_flight", "pending"]
        lab.start_backend()
        lab.start_worker()
        start = monotonic()
        confirmed = next(row for row in wait(
            lambda: [item for item in lab.rows() if item["event_id"] == abandoned["event_id"] and
                     item["state"] == "delivered"], timeout=75,
        ))
        expiry = datetime.fromisoformat(abandoned["lease_until"]).replace(tzinfo=timezone.utc)
        completed = datetime.fromisoformat(confirmed["finished_at"]).replace(tzinfo=timezone.utc)
        assert completed >= expiry and confirmed["attempt_count"] == 2
        assert queued["payload"] == confirmed["payload"]
        lab.delivery(after_restart)
        lab.stop("worker")
        lab.stop("portal")
        lab.portal_env["PORTAL_DB_NAME"] = portal_copy.name
        lab.manage("check")
        lab.manage("migrate", "--check")
        saved_db = lab.portal_db
        lab.portal_db = portal_copy
        lab.manage("send_telemetry", "--once")
        assert lab.delivery(pending)["attempt_count"] == 2
        lab.delivery(after_restart)
        original_events = read(lab.sentinel_db, "SELECT event_id FROM login_events ORDER BY event_id")
        assert len(original_events) == len({row["event_id"] for row in original_events}) == 3
        assert len(read(sentinel_copy, "SELECT event_id FROM login_events")) == 1
        lab.portal_db = saved_db
        results["lease"] = {"configured_seconds": 60, "remaining_wait_seconds": round(monotonic() - start, 2),
                            "attempt_count": confirmed["attempt_count"]}
        results["restore"] = {"snapshot_states": states, "server_events_after_replay": len(original_events),
                              "older_server_snapshot_events": 1}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=("tls", "reliability"))
    suite = parser.parse_args().suite
    lab = IntegrationLab()
    print(f"Artifacts: {lab.dir}; portal: {lab.portal_db}", flush=True)
    try:
        lab.setup()
        print(json.dumps(tls(lab) if suite == "tls" else reliability(lab)), flush=True)
    finally:
        lab.close()
        if suite == "tls":
            for filename in ("ca.key", "leaf.key"):
                (lab.dir / filename).unlink(missing_ok=True)


if __name__ == "__main__":
    main()
