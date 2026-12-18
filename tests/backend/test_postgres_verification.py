"""Explicit PostgreSQL-only correctness checks for Task 008E-PG.

Run only against the disposable local database named sentinel_task008e_test.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
from threading import Barrier

import pytest
from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from backend.database import Base, require_current_schema
from backend.models import Incident, LoginEvent, User
from backend.models.identity import MonitoredAccount
from backend.models.coordination import IdentityProcessingState
from backend.schemas.event import EventIngestPayload
from backend.services.event_service import EventConflictError, StorageUnavailableError, ingest_event


@pytest.fixture(scope="module")
def pg_engine():
    url = os.environ.get("SENTINEL_POSTGRES_TEST_URL")
    if not url:
        pytest.skip("SENTINEL_POSTGRES_TEST_URL is not set")
    parsed = make_url(url)
    if (parsed.get_backend_name() != "postgresql" or parsed.host not in {"127.0.0.1", "localhost"}
            or parsed.port != 55439 or parsed.database != "sentinel_task008e_test"):
        pytest.fail("Refusing PostgreSQL test URL outside the dedicated local sentinel_task008e_test database")
    engine = create_engine(url, pool_size=12, max_overflow=4, future=True)
    yield engine
    engine.dispose()


@pytest.fixture(autouse=True)
def clear_pg_rows(pg_engine):
    # Preserve the Alembic-created schema under test; clear only application
    # rows from this explicitly guarded disposable database.
    tables = ", ".join(f'"{table.name}"' for table in Base.metadata.sorted_tables)
    with pg_engine.begin() as connection:
        connection.execute(text(f"TRUNCATE TABLE {tables} RESTART IDENTITY CASCADE"))


def _payload(event_id, identity="pg-user", *, kind="LOGIN_SUCCESS", minute=0, device="known"):
    stamp = datetime(2026, 11, 14, 12, tzinfo=timezone.utc) + timedelta(minutes=minute)
    return EventIngestPayload.model_validate({
        "schema_version": "1.0", "event_id": event_id, "user_id": identity,
        "event_type": kind, "timestamp": stamp.isoformat().replace("+00:00", "Z"),
        "source": "synthetic-pg-test", "device_id": device,
        "ip_address": "192.0.2.10",
    })


def test_postgres_schema_drift_indexes_foreign_keys_and_roundtrip(pg_engine):
    require_current_schema(pg_engine)
    inspector = inspect(pg_engine)
    assert {"uq_current_incident_fingerprint", "ix_incidents_incident_id"}.issubset(
        {item["name"] for item in inspector.get_indexes("incidents")})
    assert "uq_current_alert_type_per_incident" in {
        item["name"] for item in inspector.get_indexes("alerts")}
    assert {fk["referred_table"] for fk in inspector.get_foreign_keys("incident_events")} == {
        "incidents", "login_events"}
    sessions = sessionmaker(bind=pg_engine, expire_on_commit=False)
    payload = _payload("pg-roundtrip")
    with sessions() as db:
        user = User(username="pg-uuid-roundtrip", password_hash="synthetic-hash",
                    role="viewer", account_status="active")
        db.add(user)
        db.commit()
        user_id = user.id
        assert user_id.startswith("usr-") and len(user_id) == 20
    with sessions() as db:
        assert db.get(User, user_id).id == user_id
    with sessions() as db:
        assert ingest_event(db, payload, run_detection=False)[0] == 201
    with sessions() as db:
        saved = db.get(LoginEvent, "pg-roundtrip")
        assert saved.raw_payload["source"] == "synthetic-pg-test"
        assert saved.timestamp.tzinfo is not None
        assert saved.timestamp == payload.parsed_datetime()
        saved.detection_result = {"risk_score": 35, "flags": ["synthetic"]}
        db.commit()
    with sessions() as db:
        assert db.get(LoginEvent, "pg-roundtrip").detection_result["flags"] == ["synthetic"]


def test_postgres_identical_and_conflicting_replay(pg_engine):
    sessions = sessionmaker(bind=pg_engine, expire_on_commit=False)
    first = _payload("pg-replay")
    with sessions() as db:
        assert ingest_event(db, first, run_detection=False)[:2] == (201, "accepted")
    with sessions() as db:
        assert ingest_event(db, first, run_detection=False)[:2] == (200, "duplicate")
    with sessions() as db, pytest.raises(EventConflictError):
        ingest_event(db, _payload("pg-replay", kind="LOGIN_FAILURE"), run_detection=False)
    with sessions() as db:
        assert db.scalar(select(LoginEvent).where(LoginEvent.event_id == "pg-replay")).event_type == "LOGIN_SUCCESS"


@pytest.mark.parametrize("conflicting", [False, True], ids=["identical", "conflicting"])
def test_postgres_concurrent_event_replays(pg_engine, conflicting):
    sessions = sessionmaker(bind=pg_engine, expire_on_commit=False)
    barrier = Barrier(2)

    def submit(payload):
        barrier.wait()
        with sessions() as db:
            try:
                return ingest_event(db, payload, run_detection=False)[:2]
            except EventConflictError:
                return "conflict"

    event_id = "pg-concurrent-conflicting" if conflicting else "pg-concurrent-identical"
    left = _payload(event_id, device="left")
    right = _payload(event_id, device="right") if conflicting else left
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, (left, right)))
    if conflicting:
        assert results.count("conflict") == 1
        assert sum(isinstance(value, tuple) and value[0] == 201 for value in results) == 1, results
    else:
        assert sorted(value[0] for value in results) == [200, 201]
    with sessions() as db:
        assert db.scalar(select(LoginEvent).where(LoginEvent.event_id == event_id)) is not None


def test_postgres_same_and_unrelated_identity_concurrency_and_watermarks(pg_engine):
    sessions = sessionmaker(bind=pg_engine, expire_on_commit=False)
    evaluation_time = datetime(2026, 11, 15, 12, tzinfo=timezone.utc)
    work = [("same", f"same-{i}") for i in range(4)] + [(f"other-{i}", f"other-{i}") for i in range(4)]
    barrier = Barrier(len(work))

    def submit(item):
        identity, event_id = item
        barrier.wait()
        with sessions() as db:
            return ingest_event(db, _payload(event_id, identity, minute=int(event_id[-1])),
                                evaluation_time=evaluation_time)[0]

    with ThreadPoolExecutor(max_workers=len(work)) as pool:
        assert list(pool.map(submit, work)) == [201] * len(work)
    with sessions() as db:
        rows = list(db.scalars(select(IdentityProcessingState)).all())
        by_id = {db.get(MonitoredAccount, row.account_id).external_user_id: row for row in rows}
        assert by_id["same"].lock_version == 4
        assert all(by_id[f"other-{i}"].lock_version == 1 for i in range(4))
        assert all(row.evaluated_through >= evaluation_time for row in rows)
        event_ids = [event_id for _, event_id in work]
        assert db.scalar(select(func.count()).select_from(LoginEvent).where(
            LoginEvent.event_id.in_(event_ids), LoginEvent.detection_status != "evaluated")) == 0


def test_postgres_administrator_bootstrap_race_and_last_admin_protection(pg_engine):
    from fastapi import HTTPException
    from backend.api.v1.auth import update_user_role
    from backend.schemas.auth import UserRoleUpdate
    from backend.services.auth_service import create_user
    from backend.services.coordination import lock_administrators

    sessions = sessionmaker(bind=pg_engine, expire_on_commit=False)
    barrier = Barrier(2)

    def bootstrap(index):
        barrier.wait()
        with sessions() as db:
            lock_administrators(db)
            active = db.scalar(select(func.count()).select_from(User).where(
                User.role == "admin", User.account_status == "active"))
            if active:
                db.rollback()
                return "exists"
            create_user(db, f"pg-admin-{index}", "SyntheticPass123!", role="admin", commit=False)
            db.commit()
            return "created"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(bootstrap, (1, 2))) == ["created", "exists"]
    with sessions() as db:
        admin = db.scalar(select(User).where(User.role == "admin", User.account_status == "active"))
        with pytest.raises(HTTPException) as error:
            update_user_role(admin.id, UserRoleUpdate(role="viewer"), current_user=admin, db=db)
        assert error.value.status_code == 409
        db.rollback()
        assert db.get(User, admin.id).role == "admin"


def test_postgres_ingestion_and_reconciliation_failure_watermarks(pg_engine, monkeypatch):
    from backend.services import detection_adapter
    from backend.services import event_service

    sessions = sessionmaker(bind=pg_engine, expire_on_commit=False)
    # A real PostgreSQL constraint failure must roll the ingestion transaction back.
    with pg_engine.begin() as connection:
        connection.execute(text("ALTER TABLE login_events ADD CONSTRAINT ck_pg_test_reject CHECK (event_id <> 'pg-insert-fail')"))
    with sessions() as db, pytest.raises(StorageUnavailableError):
        ingest_event(db, _payload("pg-insert-fail"), run_detection=False)
    with pg_engine.begin() as connection:
        connection.execute(text("ALTER TABLE login_events DROP CONSTRAINT ck_pg_test_reject"))
    with sessions() as db:
        assert db.get(LoginEvent, "pg-insert-fail") is None

    original_reconcile = detection_adapter._reconcile_incidents

    def fail_after_reconciliation_writes(*args, **kwargs):
        original_reconcile(*args, **kwargs)
        raise RuntimeError("synthetic reconciliation failure")

    monkeypatch.setattr(detection_adapter, "_reconcile_incidents", fail_after_reconciliation_writes)
    with sessions() as db:
        assert event_service.ingest_event(db, _payload("pg-reconcile-fail", "failed-identity"),
                                          evaluation_time=datetime(2026, 11, 15, tzinfo=timezone.utc))[0] == 201
    with sessions() as db:
        event = db.get(LoginEvent, "pg-reconcile-fail")
        state = db.get(IdentityProcessingState, event.account_id)
        assert event.detection_status == "failed"
        assert state is None or state.evaluated_through is None
        assert db.scalar(select(func.count()).select_from(Incident)) == 0
