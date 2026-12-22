"""Read-only profile snapshots verified on SQLite and opt-in PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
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
from backend.services.behavioural_profile_service import load_profile_history, load_profile_snapshot
from backend.services.event_service import ingest_event
from backend.services.identity_service import add_alias, create_namespace, get_or_create_account
from backend.services.producer_service import provision_producer, rotate_producer, verify_producer_key
from services.intelligence import AccountContext
from services.intelligence.profile_demo import STAMP


@pytest.fixture
def profile_engine(tmp_path):
    postgres = os.getenv("SENTINEL_POSTGRES_TEST_URL")
    if postgres:
        url = make_url(postgres)
        if (url.get_backend_name() != "postgresql" or url.host not in ("127.0.0.1", "localhost")
                or url.port != 55439 or url.database != "sentinel_task008e_test" or url.query):
            pytest.fail("PostgreSQL requires the dedicated disposable test database")
    engine = create_engine(postgres or f"sqlite:///{(tmp_path / 'profile-fixture.db').as_posix()}")
    try:
        if postgres:
            require_current_schema(engine)
        else:
            with engine.connect() as connection:
                assert connection.exec_driver_sql("PRAGMA journal_mode=WAL").scalar_one() == "wal"
            Base.metadata.create_all(engine)
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def fictional_accounts(profile_engine):
    prefix = "profile-" + uuid4().hex[:12]
    with Session(profile_engine, expire_on_commit=False) as db:
        primary = create_namespace(db, slug=prefix + "-a", name="Fictional scope A")
        secondary = create_namespace(db, slug=prefix + "-b", name="Fictional scope B")
        bindings = []
        for index, namespace in enumerate((primary, primary, secondary)):
            label = f"{prefix}-{index}"
            add_alias(db, namespace, label)
            producer, key = provision_producer(db, name=label, source=label, namespace=namespace.slug)
            bindings.append((producer.id, key))
        employee = "018e0000-0000-7000-8000-000000000010"
        accounts = tuple(
            AccountContext(scope, get_or_create_account(db, scope, subject))
            for scope, subject in ((primary.id, employee), (secondary.id, employee),
                                   (primary.id, "other-fictional-employee"))
        )
        db.commit()
    return prefix, employee, accounts, bindings


def ingest(db, fixture, suffix, offset, *, producer=0, key=None, success=True,
           external_id=None, receipt=STAMP, expected="accepted"):
    prefix, employee, _, bindings = fixture
    authenticated = verify_producer_key(db, key or bindings[producer][1])
    assert authenticated is not None
    payload = EventIngestPayload.model_validate({
        "schema_version": "1.0", "event_id": f"{prefix}-{suffix}", "user_id": external_id or employee,
        "event_type": "LOGIN_SUCCESS" if success else "LOGIN_FAILURE",
        "timestamp": (STAMP + offset).isoformat(), "source": authenticated.source,
        "device_id": "fictional-shared-browser", "ip_address": "2001:0db8:0:0:0:0:0:1",
    })
    assert ingest_event(
        db, payload, run_detection=False, namespace_id=authenticated.binding.namespace_id,
        producer_id=authenticated.id,
    )[1] == expected
    if expected == "accepted":
        db.execute(update(LoginEvent).where(LoginEvent.event_id == payload.event_id).values(created_at=receipt))
        db.commit()
    return payload


def test_profile_reads_canonical_history_and_keeps_namespace_account_and_producer_boundaries(
    profile_engine, fictional_accounts,
):
    _, _, (first, second, empty), bindings = fictional_accounts
    with Session(profile_engine) as db:
        assert load_profile_snapshot(db, account=empty, observed_through=STAMP).evaluate(
            STAMP,
        ).eligibility.observed_attempts == 0
        ingest(db, fictional_accounts, "initial", timedelta(hours=-3))
        ingest(db, fictional_accounts, "secondary-producer", timedelta(hours=-2), producer=1)
        producer, new_key = rotate_producer(db, bindings[0][0])
        assert producer.id == bindings[0][0] and verify_producer_key(db, bindings[0][1]) is None
        ingest(db, fictional_accounts, "rotated", timedelta(hours=-1), key=new_key)
        ingest(db, fictional_accounts, "same-external-id", timedelta(hours=-1), producer=2)
        ingest(db, fictional_accounts, "different-account", timedelta(hours=-1), key=new_key,
               external_id="other-fictional-employee")
        ingest(db, fictional_accounts, "boundary", timedelta(0), key=new_key, success=False)
        ingest(db, fictional_accounts, "future", timedelta(seconds=1), key=new_key, success=False)

        def capture(_, __, statement, *unused):
            statements.append(statement)

        statements = []
        event.listen(profile_engine, "before_cursor_execute", capture)
        pending = AuthenticationNamespace(id="fixture-pending", slug="fixture-pending",
                                          name="Pending", kind="test", is_active=True)
        db.add(pending)
        try:
            source = load_profile_snapshot(db, account=first, observed_through=STAMP)
            assert pending in db.new
        finally:
            db.expunge(pending)
            event.remove(profile_engine, "before_cursor_execute", capture)
        assert len(statements) == 1 and statements[0].lstrip().upper().startswith("SELECT")
        assert "raw_payload" not in statements[0] and "detection_result" not in statements[0]
        initial = source.evaluate(STAMP)
        assert initial.eligibility.candidate_successes == 3
        assert initial.browsers.observed_distinct_identifiers == initial.ips.observed_distinct_identifiers == 1
        assert initial.ips.most_frequent_identifier == "2001:db8::1"
        assert load_profile_history(
            db, account=AccountContext(second.namespace_id, first.account_id), observed_through=STAMP,
        ) is None
        for account in (second, empty):
            isolated = load_profile_snapshot(db, account=account, observed_through=STAMP).evaluate(STAMP)
            assert isolated.eligibility.candidate_successes == 1

        late = ingest(db, fictional_accounts, "late", timedelta(minutes=-5), key=new_key, success=False,
                      receipt=STAMP + timedelta(seconds=30))
        corrected = load_profile_snapshot(db, account=first, observed_through=STAMP).evaluate(STAMP)
        assert corrected.eligibility.observed_attempts == 4 and corrected.eligibility.observed_failures == 1
        assert corrected.browsers == initial.browsers
        assert corrected.lineage.source_history_fingerprint != initial.lineage.source_history_fingerprint
        ingest(db, fictional_accounts, "late", timedelta(minutes=-5), key=new_key, success=False, expected="duplicate")
        assert load_profile_snapshot(db, account=first, observed_through=STAMP).evaluate(STAMP) == corrected
        as_received = load_profile_snapshot(db, account=first, observed_through=STAMP, receipt_cutoff=STAMP)
        assert as_received.evaluate(STAMP).eligibility.observed_attempts == 3
        assert as_received.evaluate(STAMP).lineage.receipt_cutoff_utc == "2026-11-16T12:00:00Z"
        assert db.scalar(select(LoginEvent.event_id).where(LoginEvent.event_id == late.event_id)) == late.event_id
        bounded = load_profile_snapshot(
            db, account=first, observed_through=STAMP, history_start=STAMP - timedelta(hours=1),
        ).evaluate(STAMP)
        assert bounded.eligibility.observed_attempts == 2
        assert bounded.coverage.complete_available_observation_count is None
        assert bounded.observed_rolling_attempts.previous_24h is None
        db.execute(update(AuthenticationNamespace).where(AuthenticationNamespace.id == second.namespace_id)
                   .values(kind="legacy", is_active=False))
        db.commit()
        assert load_profile_snapshot(db, account=second, observed_through=STAMP) is None


def test_statement_snapshot_excludes_midread_commit_and_concurrent_reads_agree(profile_engine, fictional_accounts):
    _, _, (account, other, _), _ = fictional_accounts
    with Session(profile_engine) as db:
        persisted = ingest(db, fictional_accounts, "initial", timedelta(hours=-2))

    def concurrent_commit(connection, cursor, statement, *args):
        if not statement.lstrip().upper().startswith("SELECT") or "LEFT OUTER JOIN login_events" not in statement:
            return
        with Session(profile_engine) as writer:
            ingest(writer, fictional_accounts, "midread", timedelta(minutes=-15))

    with Session(profile_engine) as db:
        armed = True

        @event.listens_for(db.connection(), "after_cursor_execute")
        def inject(*args):
            nonlocal armed
            if armed:
                armed = False
                concurrent_commit(*args)

        before = load_profile_snapshot(db, account=account, observed_through=STAMP).evaluate(STAMP)
    assert not armed and before.eligibility.observed_attempts == 1

    def read(scope):
        with Session(profile_engine) as db:
            return load_profile_snapshot(db, account=scope, observed_through=STAMP).evaluate(STAMP)

    with ThreadPoolExecutor(max_workers=3) as pool:
        after, again, independent = tuple(pool.map(read, (account, account, other)))
    assert after.eligibility.observed_attempts == 2
    assert after.to_json() == again.to_json()
    assert independent.eligibility.observed_attempts == 0
    with Session(profile_engine) as writer:
        writer.execute(update(LoginEvent).where(LoginEvent.event_id == persisted.event_id)
                       .values(timestamp=STAMP + timedelta(seconds=1)))
        writer.rollback()
    assert read(account).to_json() == after.to_json()
