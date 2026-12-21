"""Single-statement statistical reads against SQLite and opt-in PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from sqlalchemy import event, update
from sqlalchemy.orm import Session

from backend.models.identity import AuthenticationNamespace
from backend.services.producer_service import rotate_producer
from backend.services.statistical_anomaly_service import evaluate_stored_authentication, load_statistical_history
from services.intelligence import AccountContext, evaluate_statistical_anomalies
from services.intelligence.profile_demo import STAMP
from test_behavioural_profile_service import fictional_accounts, ingest, profile_engine


def test_statistical_adapter_canonical_scope_replay_cutoff_and_read_only(profile_engine, fictional_accounts):
    _, _, (primary, secondary, third), bindings = fictional_accounts
    with Session(profile_engine) as db:
        ingest(db, fictional_accounts, "first", timedelta(minutes=-55), producer=0)
        ingest(db, fictional_accounts, "another-producer", timedelta(days=-2), producer=1)
        _, rotated = rotate_producer(db, bindings[0][0])
        target = ingest(db, fictional_accounts, "target", timedelta(), key=rotated)
        alternative = ingest(db, fictional_accounts, "other-target", timedelta(), producer=2)
        ingest(db, fictional_accounts, "other-history", timedelta(minutes=-10), producer=2, success=False)
        ingest(db, fictional_accounts, "other-employee", timedelta(minutes=-5), key=rotated,
               external_id="other-fictional-employee")
        ingest(db, fictional_accounts, "simultaneous", timedelta(), key=rotated)
        ingest(db, fictional_accounts, "later", timedelta(seconds=1), key=rotated)
        options = {"account": primary, "event_id": target.event_id,
                   "history_start": STAMP - timedelta(days=5), "receipt_cutoff": STAMP}
        commands = []

        def trace(_, __, statement, *args):
            commands.append(statement)

        event.listen(profile_engine, "before_cursor_execute", trace)
        pending = AuthenticationNamespace(id="fixture-pending", slug="fixture-pending",
                                          name="Pending", kind="test", is_active=True)
        db.add(pending)
        try:
            baseline = evaluate_stored_authentication(db, **options)
            assert pending in db.new
        finally:
            db.expunge(pending)
            event.remove(profile_engine, "before_cursor_execute", trace)
        assert len(commands) == 1 and commands[0].lstrip().upper().startswith("SELECT")
        assert "raw_payload" not in commands[0] and "detection_result" not in commands[0]
        assert baseline.findings[1].comparison.evidence.observed_attempts == 1
        assert baseline.findings[0].comparison.evidence.eligible_successes == 2
        assert baseline == evaluate_statistical_anomalies(*load_statistical_history(db, **options))
        assert evaluate_stored_authentication(db, **{**options, "account": third}) is None
        assert evaluate_stored_authentication(
            db, **{**options, "account": AccountContext(secondary.namespace_id, primary.account_id)},
        ) is None

        alternate = evaluate_stored_authentication(db, account=secondary, event_id=alternative.event_id)
        assert alternate.coverage.complete_available_observation_count == 1
        assert alternate.findings[0].comparison.evidence.eligible_successes == 0
        ingest(db, fictional_accounts, "delayed", timedelta(minutes=-10), key=rotated,
               receipt=STAMP + timedelta(minutes=1), success=False)
        assert evaluate_stored_authentication(db, **options) == baseline
        corrected = evaluate_stored_authentication(db, **{**options, "receipt_cutoff": None})
        assert corrected.findings[1].comparison.evidence.observed_attempts == 2
        assert corrected.findings[1].comparison.evidence.observed_failures == 1
        ingest(db, fictional_accounts, "delayed", timedelta(minutes=-10), key=rotated,
               success=False, expected="duplicate")
        assert evaluate_stored_authentication(db, **{**options, "receipt_cutoff": None}) == corrected
        with db.begin_nested():
            db.execute(update(AuthenticationNamespace).where(AuthenticationNamespace.id == secondary.namespace_id)
                       .values(kind="legacy", is_active=False))
        db.commit()
        assert evaluate_stored_authentication(db, account=secondary, event_id=alternative.event_id) is None


def test_read_snapshot_excludes_mid_statement_commit_and_parallel_reads_agree(profile_engine, fictional_accounts):
    _, _, (account, _, _), _ = fictional_accounts
    with Session(profile_engine) as db:
        ingest(db, fictional_accounts, "initial", timedelta(minutes=-45))
        saved_target = ingest(db, fictional_accounts, "target", timedelta())
    inputs = {"event_id": saved_target.event_id, "account": account, "history_start": STAMP - timedelta(days=4)}

    with Session(profile_engine) as db:
        armed = True

        @event.listens_for(db.connection(), "after_cursor_execute")
        def commit_late_event(_, __, statement, *args):
            nonlocal armed
            if armed and "statistical_target" in statement:
                armed = False
                with Session(profile_engine) as writer:
                    ingest(writer, fictional_accounts, "mid-statement", timedelta(minutes=-15))

        old_snapshot = evaluate_stored_authentication(db, **inputs)

    def reader(_):
        with Session(profile_engine) as db:
            return evaluate_stored_authentication(db, **inputs)

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = tuple(pool.map(reader, range(2)))
    assert not armed and old_snapshot.findings[1].comparison.evidence.observed_attempts == 1
    assert first.findings[1].comparison.evidence.observed_attempts == 2
    assert first.to_json() == second.to_json()
