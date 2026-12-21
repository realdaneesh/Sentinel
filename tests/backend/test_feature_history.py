"""Canonical ingestion and read-only behavioural history on SQLite and opt-in PostgreSQL."""

from datetime import datetime, timedelta, timezone
import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event, select, update
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from backend.database import Base, require_current_schema
from backend.models.event import LoginEvent
from backend.models.identity import AuthenticationNamespace
from backend.schemas.event import EventIngestPayload
from backend.services.event_service import ingest_event
from backend.services.feature_history import load_feature_history
from backend.services.identity_service import add_alias, create_namespace
from backend.services.producer_service import provision_producer, rotate_producer, verify_producer_key
from services.intelligence import extract_features

TARGET = datetime(2026, 11, 16, 12, tzinfo=timezone.utc)
EXTERNAL_ID = "018e0000-0000-7000-8000-000000000010"


@pytest.fixture
def database(tmp_path):
    postgres = os.getenv("SENTINEL_POSTGRES_TEST_URL")
    if postgres:
        url = make_url(postgres)
        if (url.get_backend_name() != "postgresql" or url.host not in ("127.0.0.1", "localhost")
                or url.port != 55439 or url.database != "sentinel_task008e_test" or url.query):
            pytest.fail("PostgreSQL requires the dedicated disposable test database")
    engine = create_engine(postgres or f"sqlite:///{(tmp_path / 'features.db').as_posix()}")
    try:
        if postgres:
            require_current_schema(engine)
        else:
            with engine.connect() as connection:
                connection.exec_driver_sql("PRAGMA foreign_keys=ON")
            Base.metadata.create_all(engine)
        with Session(engine, expire_on_commit=False) as session:
            yield session, engine
    finally:
        engine.dispose()


def test_scoped_feature_history_from_canonical_ingestion(database):
    db, engine = database
    prefix = "features-" + uuid4().hex[:12]
    scope = create_namespace(db, slug=prefix + "-a", name="Fictional A")
    other_scope = create_namespace(db, slug=prefix + "-b", name="Fictional B")
    producers = []
    for index, owner in enumerate((scope, scope, other_scope)):
        source = f"{prefix}-{index}"
        add_alias(db, owner, source)
        producers.append(provision_producer(db, name=source, source=source, namespace=owner.slug))

    def ingest(name, seconds, *, producer=0, key=None, employee=EXTERNAL_ID,
               kind="LOGIN_SUCCESS", ip="2001:db8::1", receipt=TARGET, expect="accepted"):
        _, original_key = producers[producer]
        verified = verify_producer_key(db, key or original_key)
        body = EventIngestPayload.model_validate({
            "schema_version": "1.0", "event_id": prefix + name, "user_id": employee,
            "event_type": kind, "timestamp": (TARGET + timedelta(seconds=seconds)).isoformat(),
            "source": verified.source, "ip_address": ip, "device_id": "shared-browser",
        })
        assert ingest_event(db, body, run_detection=False, namespace_id=verified.binding.namespace_id,
                            producer_id=verified.id)[1] == expect
        if expect == "accepted":
            db.execute(update(LoginEvent).where(LoginEvent.event_id == body.event_id).values(created_at=receipt))
            db.commit()
        return body

    ingest("initial", -900, ip="2001:0db8:0:0:0:0:0:1")
    ingest("secondary", -300, producer=1)
    primary, old_key = producers[0]
    rotated, new_key = rotate_producer(db, primary.id)
    assert rotated.id == primary.id and verify_producer_key(db, old_key) is None
    target_payload = ingest("target", 0, key=new_key)
    ingest("other-employee", -5, key=new_key, employee="different-fictional-employee", kind="LOGIN_FAILURE")
    ingest("other-scope-history", -75, producer=2, kind="LOGIN_FAILURE")
    other_target = ingest("other-scope-target", 0, producer=2)
    ingest("tie", 0, key=new_key, kind="LOGIN_FAILURE")

    def scope_args(payload, namespace):
        account = db.scalar(select(LoginEvent.account_id).where(LoginEvent.event_id == payload.event_id))
        return {"event_id": payload.event_id, "namespace_id": namespace.id, "account_id": account}

    args = scope_args(target_payload, scope)
    other_args = scope_args(other_target, other_scope)

    def vector(**options):
        target, history = load_feature_history(db, **args, **options)
        return extract_features(target, history)

    statements = []

    def capture(_, __, statement, *unused):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", capture)
    pending = AuthenticationNamespace(id=prefix, slug=prefix, name="Pending", kind="test", is_active=True)
    db.add(pending)
    try:
        baseline = vector()
        assert pending in db.new
    finally:
        db.expunge(pending)
        event.remove(engine, "before_cursor_execute", capture)
    assert len(statements) == 2 and all(statement.lstrip().upper().startswith("SELECT") for statement in statements)
    assert all("detection_result" not in statement and "raw_payload" not in statement for statement in statements)
    assert baseline.features["auth_attempts_prev_5m"] == 1
    assert baseline.features["auth_attempts_prev_15m"] == 2
    assert baseline.features["prior_authentication_count"] == 2
    assert baseline.features["device_success_frequency_prev_30d"] == 1.0
    assert baseline.features["ip_success_frequency_prev_30d"] == 1.0
    assert baseline.to_json() == vector().to_json()
    ingest("initial", -900, key=new_key, ip="2001:0db8:0:0:0:0:0:1", expect="duplicate")
    assert baseline.to_json() == vector().to_json()
    assert load_feature_history(db, **{**args, "namespace_id": other_scope.id}) is None
    assert load_feature_history(db, **{**args, "account_id": other_args["account_id"]}) is None

    ingest("late", -30, key=new_key, kind="LOGIN_FAILURE", receipt=TARGET + timedelta(minutes=5))
    corrected = vector()
    assert corrected.features["prior_authentication_count"] == 3
    assert corrected.features["failure_ratio_prev_15m"] == 1 / 3
    assert corrected.features["seconds_since_previous_failure"] == 30
    cutoff = vector(receipt_cutoff=TARGET)
    assert cutoff.features == baseline.features
    assert cutoff.history.receipt_cutoff_utc == "2026-11-16T12:00:00Z"
    ingest("future", 1, key=new_key, kind="LOGIN_FAILURE")
    assert corrected.to_json() == vector().to_json()
    bounded = vector(history_start=TARGET - timedelta(minutes=5))
    assert bounded.features["auth_attempts_prev_5m"] == 2
    assert bounded.features["auth_attempts_prev_15m"] is None
    assert bounded.features["prior_authentication_count"] is None
    assert bounded.history.coverage == "bounded"
    other = extract_features(*load_feature_history(db, **other_args))
    assert other.features["prior_authentication_count"] == 1
    assert other.features["failure_ratio_prev_15m"] == 1
    assert other.features["device_is_novel"] is None and other.features["ip_is_novel"] is None
    assert args["account_id"] != other_args["account_id"]

    # Match the namespace kind used by migration 0004 for quarantined accounts.
    other_scope.kind, other_scope.is_active = "legacy", False
    db.commit()
    assert load_feature_history(db, **other_args) is None
    assert corrected.to_json() == vector().to_json()
