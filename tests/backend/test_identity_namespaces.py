"""Cross-source integration, legacy migration, and shared ingestion safeguards."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import os
from threading import Barrier

from alembic import command
from alembic.runtime.migration import MigrationContext
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from backend.config import settings
from backend.database import Base, get_db
from backend.main import app
from backend.migrate import config_for
from backend.models import Alert, Incident, LoginEvent
from backend.models.coordination import IdentityProcessingState
from backend.models.identity import AuthenticationNamespace, MonitoredAccount, ProducerQuota
from backend.services.auth_service import create_user
from backend.services.detection_adapter import reconcile_identity
from backend.services.identity_service import add_alias, create_namespace, set_namespace_active
from backend.services.producer_service import provision_producer, revoke_producer, rotate_producer

NOW = datetime(2026, 11, 1, 12, tzinfo=timezone.utc)
CANONICAL = "/api/v1/events"


def payload(event_id, source, *, user="EMP001", minute=0, result="LOGIN_SUCCESS", **metadata):
    return {"event_id": event_id, "source": source, "user_id": user, "event_type": result,
            "timestamp": (NOW + timedelta(minutes=minute)).isoformat(), "schema_version": "1.0",
            **metadata}


def post(client, body, key, route=CANONICAL):
    return client.post(route, json=body, headers={"X-Sentinel-Producer-Key": key})


def provision(db, slug, aliases):
    scope = create_namespace(db, slug=slug, name=slug)
    bindings = []
    for source in aliases:
        add_alias(db, scope, source)
        producer, key = provision_producer(db, name=source, source=source, namespace=slug)
        bindings.append((producer.id, key))
    return scope.id, bindings


@pytest.fixture
def telemetry(tmp_path):
    pg_url = os.getenv("SENTINEL_POSTGRES_TEST_URL")
    if pg_url:
        validate_pg_url(pg_url, "sentinel_task008e_test")
    engine = create_engine(pg_url or f"sqlite:///{(tmp_path / 'namespace.db').as_posix()}")

    @event.listens_for(engine, "connect")
    def foreign_keys(connection, _):
        if not pg_url:
            connection.execute("PRAGMA foreign_keys=ON")

    if pg_url:
        from backend.database import require_current_schema
        require_current_schema(engine)
        with engine.begin() as connection:
            tables = ", ".join(f'"{table.name}"' for table in Base.metadata.sorted_tables)
            connection.execute(text(f"TRUNCATE TABLE {tables} RESTART IDENTITY CASCADE"))
    else:
        Base.metadata.create_all(engine)
    sessions = sessionmaker(engine, expire_on_commit=False)
    with sessions() as db:
        scope_a, (a, a2) = provision(db, "app-a", ["app-a", "app-a-secondary"])
        scope_b, (b,) = provision(db, "app-b", ["app-b"])
        create_user(db, username="scope_viewer", password="SyntheticPassword123!", role="viewer")

    def override():
        with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = override
    try:
        with TestClient(app) as client:
            response = client.post("/api/v1/auth/login", json={
                "username": "scope_viewer", "password": "SyntheticPassword123!",
            })
            assert response.status_code == 200, response.text
            jwt = {"Authorization": f"Bearer {response.json()['access_token']}"}
            yield client, sessions, (scope_a, scope_b), (a, a2, b), jwt
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_shared_namespace_and_distinct_scope_history(telemetry):
    client, sessions, (scope_a, scope_b), (a, a2, b), jwt = telemetry
    assert post(client, payload("a-baseline", "app-a", minute=-120, device_id="alpha", ip_address="192.0.2.1"), a[1]).status_code == 201
    for index in range(4):
        assert post(client, payload(f"a-fail-{index}", "app-a-secondary", minute=index,
                                   result="LOGIN_FAILURE"), a2[1]).status_code == 201
    other = post(client, payload("b-success", "app-b", minute=5, device_id="beta", ip_address="192.0.2.2"), b[1])
    assert other.json()["detection_result"]["risk_score"] == 0
    other_user = post(client, payload("another-employee", "app-a", user="emp001",
                                    minute=5, device_id="beta", ip_address="192.0.2.2"), a[1])
    assert other_user.json()["detection_result"]["risk_score"] == 0
    # The same application's alternate producer sees both failures and novelty history.
    success = payload("a-success", "app-a-secondary", minute=6, device_id="beta", ip_address="192.0.2.2")
    result = post(client, success, a2[1]).json()["detection_result"]
    assert result["risk_score"] == 40
    post(client, payload("a-late", "app-a", minute=2, result="LOGIN_FAILURE"), a[1])
    assert post(client, success, a2[1]).json()["detection_result"]["risk_score"] == 75
    assert post(client, payload("b-repeat", "app-b", minute=7, device_id="beta", ip_address="192.0.2.2"),
                b[1]).json()["detection_result"]["risk_score"] == 0
    with sessions() as db:
        row_a = db.get(LoginEvent, "a-success")
        row_b = db.get(LoginEvent, "b-success")
        assert row_a.account_id != row_b.account_id
        assert row_a.account_id == db.get(LoginEvent, "a-baseline").account_id
        assert row_a.producer_id == a2[0] and row_b.producer_id == b[0]
        assert db.get(IdentityProcessingState, row_a.account_id).lock_version == 7
        assert db.get(IdentityProcessingState, row_b.account_id).lock_version == 2
        incident = db.scalar(select(Incident))
        assert incident.account_id == row_a.account_id
        assert {row.namespace_id for row in incident.events} == {scope_a}
        assert db.scalar(select(Alert)).namespace_id == scope_a
    for path in ("incidents", "alerts"):
        assert client.get(f"/api/v1/{path}", params={"namespace_id": scope_b}, headers=jwt).json()["total"] == 0
        items = client.get(f"/api/v1/{path}", params={"namespace_id": scope_a}, headers=jwt).json()["items"]
        assert len(items) == 1 and items[0]["namespace_id"] == scope_a
    summary = client.get(CANONICAL, params={"user_id": "EMP001", "namespace_id": scope_b}, headers=jwt).json()
    assert summary["total"] == 2
    assert summary["items"][0]["account_id"] == row_b.account_id


def test_future_watermark_is_scoped(telemetry, monkeypatch):
    client, sessions, _, (a, _, b), _ = telemetry
    from backend.services import detection_adapter

    actual_reconcile = detection_adapter.reconcile_identity
    def fixed_time(db, account_id, *, evaluation_time):
        return actual_reconcile(db, account_id, evaluation_time=NOW)

    monkeypatch.setattr(detection_adapter, "reconcile_identity", fixed_time)
    for key, source in ((a[1], "app-a"), (b[1], "app-b")):
        assert post(client, payload(f"{source}-future", source, minute=20), key).json()["detection_result"] is None
    with sessions() as db:
        row_a, row_b = [db.get(LoginEvent, f"{source}-future") for source in ("app-a", "app-b")]
        reconcile_identity(db, row_a.account_id, evaluation_time=NOW + timedelta(minutes=20))
        assert row_a.detection_status == "evaluated"
        assert row_b.detection_status == "pending"
        watermark = db.get(IdentityProcessingState, row_b.account_id).evaluated_through
        assert (watermark if watermark.tzinfo else watermark.replace(tzinfo=timezone.utc)) == NOW


def test_producer_lifecycle_and_conflict(telemetry):
    client, sessions, (scope_a, _), (a, a2, b), jwt = telemetry
    original = payload("global-id", "app-a")
    assert post(client, original, a[1], "/events").status_code == 201
    for route in ("/events", CANONICAL, "/events/login", f"{CANONICAL}/login"):
        assert post(client, original, b[1], route).status_code == 403
        assert post(client, original, a2[1], route).status_code == 403
        conflict = post(client, payload("global-id", "app-b"), b[1], route)
        assert conflict.status_code == 409
        assert conflict.json()["error"]["code"] == "EVENT_ID_CONFLICT"
        assert "detection_result" not in conflict.json()
    with sessions() as db:
        with pytest.raises(IntegrityError):
            add_alias(db, db.get(AuthenticationNamespace, scope_a), "app-b")
        db.rollback()
        with pytest.raises(ValueError):
            provision_producer(db, name="unbound", source="unregistered", namespace="app-a")
        _, key = rotate_producer(db, a[0])
    assert post(client, original, a[1]).status_code == 401
    assert post(client, original, key).json()["status"] == "duplicate"
    with sessions() as db:
        set_namespace_active(db, "app-a", False)
    assert post(client, original, key).status_code == 401
    assert client.get(f"{CANONICAL}/global-id", headers=jwt).json()["namespace_id"] == scope_a
    with sessions() as db:
        set_namespace_active(db, "app-a", True)
        revoke_producer(db, a[0])
    assert post(client, original, key).status_code == 401
    assert client.post("/api/v1/authentication-namespaces", json={"slug": "viewer"}, headers=jwt).status_code == 405
    assert client.get("/api/v1/authentication-namespaces", headers=jwt).status_code == 200


@pytest.mark.parametrize("route", ["/events", CANONICAL, "/events/login", f"{CANONICAL}/login"])
def test_request_size_and_framing(telemetry, monkeypatch, route):
    client, _, _, (a, _, _), _ = telemetry
    body = json.dumps(payload("max", "app-a"), separators=(",", ":")).encode()
    limit = len(body)
    monkeypatch.setattr(settings, "INGESTION_MAX_BODY_BYTES", limit)
    headers = {"X-Sentinel-Producer-Key": a[1], "Content-Type": "application/json"}
    assert client.post(route, content=body, headers=headers).status_code == 201
    assert client.post(route, content=body + b" ", headers=headers).status_code == 413
    assert client.post(route, content=iter([body[:20], body[20:]]), headers=headers).status_code == 200
    assert client.post(route, content=iter([body, b" "]), headers=headers).status_code == 413
    assert client.post(route, content=body, headers={**headers, "Content-Length": "oops"}).status_code == 400
    assert client.post(route, content=body, headers={**headers, "Content-Length": str(limit - 1)}).status_code == 400
    assert client.post(route, content=body, headers={**headers, "Content-Encoding": "gzip"}).status_code == 415
    assert client.post(route, content=b"{", headers=headers).status_code == 400


def test_rate_and_account_creation_concurrency(telemetry, monkeypatch):
    client, sessions, _, (a, _, b), _ = telemetry
    from backend.services import producer_quota

    class Clock:
        now = 600

        @classmethod
        def time(cls):
            return cls.now

    monkeypatch.setattr(producer_quota, "time", Clock)
    monkeypatch.setattr(settings, "INGESTION_RATE_LIMIT", 4)
    barrier = Barrier(8)

    def submit(index):
        barrier.wait(timeout=15)
        return post(client, payload(f"quota-{index}", "app-a"), a[1], [CANONICAL, "/events/login"][index % 2])

    with ThreadPoolExecutor(max_workers=8) as pool:
        responses = list(pool.map(submit, range(8)))
    assert sorted(response.status_code for response in responses) == [201] * 4 + [429] * 4
    assert all(response.headers["Retry-After"] == "60" for response in responses if response.status_code == 429)
    assert post(client, payload("independent", "app-b"), b[1]).status_code == 201
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(MonitoredAccount)) == 2
        assert db.get(ProducerQuota, a[0]).count == 4
        _, rotated = rotate_producer(db, a[0])
    rejected = next(index for index, response in enumerate(responses) if response.status_code == 429)
    assert post(client, payload(f"quota-{rejected}", "app-a"), rotated).status_code == 429
    Clock.now = 660
    assert post(client, payload(f"quota-{rejected}", "app-a"), rotated).status_code == 201


def test_independent_locks_and_namespace_replay(telemetry):
    client, sessions, _, (a, _, b), _ = telemetry
    from backend.services.event_service import ingest_event
    from backend.schemas.event import EventIngestPayload

    # An internal event can share the wire payload with a producer event even when its scope differs.
    shared = payload("internal-reservation", "app-a")
    with sessions() as db:
        assert ingest_event(db, EventIngestPayload.model_validate(shared))[0] == 201
    assert post(client, shared, a[1]).status_code == 409

    # Concurrent reconciliation creates two independent guards for an identical external ID.
    barrier = Barrier(2)
    def submit(item):
        key, source = item
        barrier.wait(timeout=15)
        return post(client, payload(f"{source}-independent", source), key).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(submit, [(a[1], "app-a"), (b[1], "app-b")])) == [201, 201]
    with sessions() as db:
        first = db.get(LoginEvent, "app-a-independent")
        second = db.get(LoginEvent, "app-b-independent")
        assert first.account_id != second.account_id
        assert db.get(IdentityProcessingState, first.account_id).lock_version == 1
        assert db.get(IdentityProcessingState, second.account_id).lock_version == 1
        _, additional_key = provision_producer(db, name="app-a-authorized-peer", source="app-a", namespace="app-a")
    assert post(client, payload("app-a-independent", "app-a"), additional_key).json()["status"] == "duplicate"


def test_validation_parity(telemetry):
    client, _, _, (a, _, _), _ = telemetry
    for route in (CANONICAL, f"{CANONICAL}/login"):
        valid = payload(f"good-{route}", "app-a", failure_reason="é" * 256)
        assert post(client, valid, a[1], route).status_code == 201
        assert post(client, {**valid, "failure_reason": "a" * 257}, a[1], route).status_code == 422
        assert post(client, {**valid, "failure_reason": "abc\0"}, a[1], route).status_code == 422
    body = payload("bad-status", "app-a")
    del body["event_type"]
    for invalid in ("unknown", 1, None):
        assert post(client, {**body, "status": invalid}, a[1], f"{CANONICAL}/login").status_code == 422
    assert post(client, {**body, "status": "failed"}, a[1], f"{CANONICAL}/login").status_code == 201


def seed_003(url):
    config = config_for(url)
    command.upgrade(config, "0003")
    engine = create_engine(url)
    stamp = NOW.isoformat()
    with engine.begin() as db:
        for source in ("approved-app", "ambiguous-app"):
            db.execute(text("INSERT INTO login_events(event_id,user_id,timestamp,event_type,source,payload_hash,"
                            "detection_status,created_at) VALUES (:source,'EMP001',:stamp,'LOGIN_SUCCESS',:source,"
                            "'old-hash','evaluated',:stamp)"), {"source": source, "stamp": stamp})
        db.execute(text("INSERT INTO identity_processing_states VALUES ('EMP001',:stamp,3)"), {"stamp": stamp})
        db.execute(text("INSERT INTO incidents(incident_id,title,user_id,incident_type,risk_score,severity,"
                        "status,start_time,end_time,signals,explanations,created_at,updated_at) VALUES "
                        "('mixed','Legacy','EMP001','test',75,'CRITICAL','investigating',:stamp,:stamp,"
                        "'[]','[]',:stamp,:stamp)"), {"stamp": stamp})
        db.execute(text("INSERT INTO incident_events VALUES ('mixed','approved-app'),('mixed','ambiguous-app')"))
        db.execute(text("INSERT INTO alerts(alert_id,incident_id,alert_type,severity,message,is_acknowledged,"
                        "acknowledged_by,created_at,updated_at) VALUES "
                        "('old-alert','mixed','THREAT','CRITICAL','Historical',true,'analyst',:stamp,:stamp)"), {"stamp": stamp})
        db.execute(text("INSERT INTO audit_logs(actor,action,resource_type,resource_id,timestamp) VALUES "
                        "('analyst','UPDATE_INCIDENT_STATUS','incident','mixed',:stamp)"), {"stamp": stamp})
        db.execute(text("INSERT INTO event_producers(id,name,source,key_hash,is_active,created_at) VALUES "
                        "('approved','Approved','approved-app','test-hash',true,:stamp),"
                        "('unapproved','Unapproved','approved-app','test-hash',true,:stamp)"), {"stamp": stamp})
    return config, engine


def verify_003_upgrade(config, engine):
    with pytest.raises(RuntimeError, match="explicit approval"):
        command.upgrade(config, "head")
    config.attributes["approve_legacy"] = True
    config.attributes["legacy_provenance"] = {
        "approved-app": {"namespace": "application", "producer_ids": ["unapproved-typo"]},
    }
    with pytest.raises(ValueError, match="producer IDs"):
        command.upgrade(config, "head")
    config.attributes["legacy_provenance"]["approved-app"]["producer_ids"] = ["approved"]
    command.upgrade(config, "head")
    with engine.connect() as db:
        if engine.dialect.name == "sqlite":
            db.exec_driver_sql("PRAGMA foreign_keys=ON")
        assert MigrationContext.configure(db).get_current_revision() == "0004"
        assert dict(db.execute(text("SELECT id, source_alias FROM event_producers")).tuples().all()) == {
            "approved": "approved-app", "unapproved": None,
        }
        assert not db.scalar(text("SELECT is_active FROM event_producers WHERE id = 'unapproved'"))
        assert db.scalar(text("SELECT COUNT(*) FROM audit_logs WHERE resource_id = 'mixed'")) == 1
        with pytest.raises(IntegrityError), db.begin_nested():
            db.execute(text("INSERT INTO identity_processing_states (account_id,lock_version) VALUES ('missing',0)"))
        with pytest.raises(IntegrityError), db.begin_nested():
            db.execute(text("INSERT INTO monitored_accounts(id,namespace_id,external_user_id,created_at) "
                            "SELECT 'duplicate',namespace_id,external_user_id,created_at FROM monitored_accounts"))
    with sessionmaker(engine)() as db:
        approved = db.get(LoginEvent, "approved-app")
        ambiguous = db.get(LoginEvent, "ambiguous-app")
        assert approved.namespace_id != ambiguous.namespace_id
        assert approved.account.namespace.slug == "application" and approved.detection_status == "pending"
        assert ambiguous.account.namespace.kind == "legacy" and ambiguous.detection_status == "evaluated"
        incident = db.get(Incident, "mixed")
        assert not incident.is_current and incident.status == "investigating"
        assert incident.archive_reason == "legacy_mixed_scope" and incident.account_id is None
        assert {event.event_id for event in incident.events} == {"approved-app", "ambiguous-app"}
        alert = db.get(Alert, "old-alert")
        assert not alert.is_current and alert.is_acknowledged and alert.acknowledged_by == "analyst"
        assert db.scalar(select(func.count()).select_from(IdentityProcessingState)) == 0
        reconcile_identity(db, approved.account_id, evaluation_time=NOW)
        assert db.get(IdentityProcessingState, approved.account_id).lock_version == 1
        assert db.get(IdentityProcessingState, ambiguous.account_id) is None


def test_sqlite_revision_003_provenance(tmp_path):
    config, engine = seed_003(f"sqlite:///{(tmp_path / 'legacy.db').as_posix()}")
    try:
        verify_003_upgrade(config, engine)
    finally:
        engine.dispose()


def validate_pg_url(url, database):
    target = make_url(url)
    if (target.get_backend_name() != "postgresql" or target.host not in {"127.0.0.1", "localhost"}
            or target.port != 55439 or target.database != database or target.query):
        pytest.fail("Refusing an unguarded PostgreSQL namespace test database")


def test_postgres_revision_003_provenance():
    url = os.getenv("SENTINEL_POSTGRES_MIGRATION_TEST_URL")
    if not url:
        pytest.skip("Dedicated disposable PostgreSQL migration database is not configured")
    validate_pg_url(url, "sentinel_task009b_migration_test")
    # Open only a fresh dedicated database and never clear a pre-existing schema.
    from sqlalchemy import inspect
    preflight = create_engine(url)
    try:
        assert not inspect(preflight).get_table_names(), "PostgreSQL migration test requires an empty database"
    finally:
        preflight.dispose()
    config, engine = seed_003(url)
    try:
        verify_003_upgrade(config, engine)
    finally:
        engine.dispose()
