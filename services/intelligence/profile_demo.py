"""Fictional profile verification, benchmarking, and a disposable portal lab."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from math import ceil
import os
import platform
from statistics import median
from time import perf_counter_ns
import tracemalloc

from .history_context import AuthenticationEvent, HistoryContext
from .profile_builder import ProfileHistory, build_profile
from .profile_eligibility import AccountContext, EligibilityDecision, EligibilityPolicy

STAMP = datetime(2026, 11, 16, 12, tzinfo=timezone.utc)
ACCOUNT = AccountContext("fictional-namespace", "fictional-account")
OTHER = AccountContext(ACCOUNT.namespace_id, "other-fictional-account")
ISOLATED = AccountContext("other-fictional-namespace", ACCOUNT.account_id)


def observation(
    suffix: str, age: timedelta, *, account: AccountContext = ACCOUNT, browser: str | None = "browser-a",
    ip: str | None = "192.0.2.10", success: bool = True,
) -> AuthenticationEvent:
    return AuthenticationEvent(
        f"fictional-{suffix}", account.namespace_id, account.account_id, STAMP - age,
        "LOGIN_SUCCESS" if success else "LOGIN_FAILURE", browser, ip,
    )


def established_history() -> tuple[AuthenticationEvent, ...]:
    return tuple(
        observation(str(day), timedelta(days=day, hours=3 if day <= 8 else 0),
                    browser="browser-a" if day <= 8 else "browser-b",
                    ip="192.0.2.10" if day <= 7 else "2001:db8::1")
        for day in range(1, 11)
    )


def _result(expected, actual, **detail):
    return {"expected": expected, "actual": actual, "passed": expected == actual, **detail}


def profile_scenarios():
    events = established_history()

    def build(items, account=ACCOUNT, **options):
        return build_profile(account, HistoryContext(items, True), STAMP, **options)

    initial = build(events)
    other = observation("other", timedelta(days=1, hours=8), account=OTHER, browser="shared-lab")
    second = build((*events, other), OTHER)
    empty = build(())
    failures = tuple(observation(f"failure-{i}", timedelta(seconds=i), browser="unseen-browser",
                                 ip="192.0.2.99", success=False) for i in range(1, 6))
    burst = build((*events, *failures))
    novel = observation("unfamiliar", timedelta(minutes=40), browser="unseen-browser")
    admit = tuple(EligibilityDecision(ACCOUNT, item.event_id, STAMP, "admit", "fixture_review") for item in events)
    held = build((*events, novel), eligibility_policy=EligibilityPolicy("explicit_admission"), decisions=admit)
    excluded_detail = EligibilityDecision(ACCOUNT, events[0].event_id, STAMP, "exclude", "fixture_correction")
    excluded = build(events, decisions=(excluded_detail,))
    distinct = observation("same-external-id", timedelta(days=1), account=ISOLATED, browser="other-scope")
    isolated = build((*events, distinct), ISOLATED)
    delayed = observation("delayed", timedelta(days=2, hours=5))
    corrected = build((*events, delayed))
    future = observation("future", timedelta(seconds=-1))
    around_midnight = build((
        observation("late", timedelta(hours=13)), observation("early", timedelta(hours=11)),
    ))
    start = STAMP - timedelta(days=2)
    bounded = build_profile(ACCOUNT, HistoryContext(events, coverage_start=start), STAMP)
    later = STAMP + timedelta(days=1)
    state = ProfileHistory(ACCOUNT, HistoryContext(events, True), observed_through=later)
    state = state.with_observations((novel, failures[0], delayed, delayed))
    change = (excluded_detail,)
    rebuilt = build_profile(
        ACCOUNT, HistoryContext((*events, novel, failures[0], delayed), True), later, decisions=change,
    )

    return {
        "A": _result(
            [10, 10, 8, 7, 9, "ESTABLISHED", 24, 7],
            [initial.eligibility.observed_successes, initial.eligibility.candidate_successes,
             initial.browsers.observations[0].successful_authentications,
             initial.ips.observations[0].successful_authentications, initial.timing.hours_utc.mode,
             initial.maturity.timing.level, len(initial.timing.hours_utc.counts),
             len(initial.timing.weekdays_utc.counts)], profile=initial.to_dict(),
        ),
        "B": _result([9, 4, "shared-lab", 1], [initial.timing.hours_utc.mode, second.timing.hours_utc.mode,
                     second.browsers.most_frequent_identifier, second.eligibility.observed_attempts]),
        "C": _result([0, "EMPTY", False, None], [empty.eligibility.candidate_successes, empty.maturity.timing.level,
                     empty.browsers.baseline_available, empty.timing.circular_mean_hour], profile=empty.to_dict()),
        "D": _result([15, 5, True, True], [burst.eligibility.observed_attempts, burst.eligibility.observed_failures,
                     burst.browsers == initial.browsers, burst.ips == initial.ips]),
        "E": _result([11, 10, 1, 2, 3], [held.eligibility.observed_successes, held.eligibility.candidate_successes,
                     held.eligibility.held_successes, held.browsers.observed_distinct_identifiers,
                     build((*events, novel)).browsers.observed_distinct_identifiers]),
        "F": _result([10, 9, 1, 7], [excluded.eligibility.observed_successes, excluded.eligibility.candidate_successes,
                     excluded.eligibility.explicitly_excluded_successes,
                     excluded.browsers.observations[0].successful_authentications]),
        "G": _result([10, 11, True, True],
                     [initial.eligibility.observed_attempts, corrected.eligibility.observed_attempts,
                      build((*events, delayed, future)).to_json() == corrected.to_json(),
                      build((*events, other, delayed), OTHER).to_json() == second.to_json()]),
        "H": _result(True, build((*events, delayed, delayed)).to_json() == corrected.to_json()),
        "I": _result([10, 1, True], [initial.eligibility.observed_attempts, isolated.eligibility.observed_attempts,
                      build((*events, distinct)).content_fingerprint == initial.content_fingerprint],
                     external_employee_id="fictional-external-id"),
        "J": _result([0.0, 0.965926], [around_midnight.timing.circular_mean_hour,
                     round(around_midnight.timing.circular_concentration, 6)]),
        "K": _result([None, 0, None, 48, 1],
                     [bounded.coverage.complete_available_observation_count, bounded.observed_rolling_attempts.previous_24h,
                      bounded.observed_rolling_attempts.previous_7d, bounded.activity.hourly_attempts.n,
                      bounded.activity.daily_attempts.n]),
        "L": _result([True, 0], [state.evaluate(later, decisions=change).to_json() == rebuilt.to_json(),
                                rebuilt.observed_rolling_attempts.previous_24h]),
    }


def benchmark_profiles(repetitions: int):
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import Session

    from backend.database import Base
    from backend.models.event import LoginEvent
    from backend.models.identity import AuthenticationNamespace, MonitoredAccount
    from backend.services.behavioural_profile_service import load_profile_history, load_profile_snapshot

    results = []
    delayed = observation("benchmark-delayed", timedelta(minutes=3))
    targets = [STAMP - timedelta(minutes=15 * index) for index in range(5)]

    def summarize(samples):
        return {
            "median": round(median(samples), 3),
            "p90": round(sorted(samples)[ceil(len(samples) * 0.9) - 1], 3),
            "maximum": round(max(samples), 3),
        }

    for size in (100, 1000, 5000, 10000):
        engine = create_engine("sqlite:///:memory:")
        queries = []
        event.listen(engine, "before_cursor_execute", lambda *args: queries.append(args[2]))
        try:
            Base.metadata.create_all(engine)
            with engine.begin() as conn:
                conn.execute(AuthenticationNamespace.__table__.insert(), dict(
                    id=ACCOUNT.namespace_id, slug="profile-fixture", name="Profile fixture", kind="test", is_active=True,
                ))
                conn.execute(MonitoredAccount.__table__.insert(), dict(
                    id=ACCOUNT.account_id, namespace_id=ACCOUNT.namespace_id, external_user_id="fixture",
                ))
                items = (
                    observation(f"bench-{index}", timedelta(seconds=(index + 1) * 450),
                                browser=f"browser-{index % 16}", ip=f"192.0.2.{1 + index % 64}",
                                success=index % 7 != 0)
                    for index in range(size)
                )
                conn.execute(LoginEvent.__table__.insert(), [
                    dict(event_id=item.event_id, account_id=item.account_id, user_id="fixture", source="fixture",
                         event_type=item.event_type, timestamp=item.timestamp, device_id=item.device_id,
                         ip_address=item.ip_address, payload_hash="fixture", created_at=STAMP)
                    for item in items
                ])

            def measure(db, *, compare_repeated=True):
                timings = {}
                tick = perf_counter_ns()

                def record(label):
                    nonlocal tick
                    now = perf_counter_ns()
                    timings[label] = (now - tick) / 1e6
                    tick = now

                history = load_profile_history(db, account=ACCOUNT, observed_through=STAMP)
                record("retrieval")
                state = ProfileHistory(ACCOUNT, history, observed_through=STAMP)
                profile = state.evaluate(STAMP)
                record("initial_construction")
                profile.to_json()
                record("serialization")
                timings["initial_end_to_end"] = sum(timings.values())
                state.with_observations((delayed,)).evaluate(STAMP)
                record("delayed_correction")
                build_profile(ACCOUNT, HistoryContext(
                    (*history.events, delayed), history.complete_available_history, history.coverage_start,
                ), STAMP)
                record("full_reconstruction")
                if compare_repeated:
                    count_before = len(queries)
                    state = load_profile_snapshot(db, account=ACCOUNT, observed_through=STAMP)
                    for stamp in targets:
                        state.evaluate(stamp)
                    record("five_reused_queries")
                    used_reuse = len(queries) - count_before
                    for stamp in targets:
                        load_profile_snapshot(db, account=ACCOUNT, observed_through=stamp).evaluate(stamp)
                    record("five_independent_queries")
                    counts = [count_before, used_reuse, len(queries) - count_before - used_reuse]
                    return timings, counts
                return timings, None

            with Session(engine) as db:
                measure(db)
                samples = []
                query_counts = []
                for _ in range(repetitions):
                    queries.clear()
                    timings, counts = measure(db)
                    samples.append(timings)
                    query_counts.append(counts)
                tracemalloc.start()
                try:
                    measure(db, compare_repeated=False)
                    peak = tracemalloc.get_traced_memory()[1] / 1024
                finally:
                    tracemalloc.stop()
            results.append({
                "history_events": size, "milliseconds": {
                    key: summarize([sample[key] for sample in samples]) for key in samples[0]
                },
                "select_counts_initial_reused_independent": query_counts[0],
                "select_counts_stable": all(counts == query_counts[0] for counts in query_counts),
                "peak_python_kib": round(peak, 1),
            })
        finally:
            engine.dispose()
    return {"python": platform.python_version(), "platform": platform.platform(),
            "processor": os.environ.get("PROCESSOR_IDENTIFIER") or platform.processor(),
            "logical_cpus": os.cpu_count(), "database": "SQLite in-memory",
            "repetitions": repetitions, "results": results}


def verify_portal_profiles():
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import Session

    from backend.models.event import LoginEvent
    from backend.models.identity import MonitoredAccount
    from backend.services.behavioural_profile_service import load_profile_snapshot
    from demo_apps.employee_portal.verify_telemetry import Lab

    lab = Lab("010b")
    try:
        lab.setup()
        engine = create_engine(lab.backend_env["DATABASE_URL"])
        try:
            with lab.client() as browser, lab.client() as fresh, Session(engine) as db:
                actual = []
                for client, user, ok in (
                    (browser, "riley.demo", True), (browser, "riley.demo", True),
                    (fresh, "riley.demo", True), (fresh, "riley.demo", False),
                    (browser, "delay.demo", True),
                ):
                    lab.http_login(client, user, success=ok)
                    payload = lab.payload()
                    lab.delivery(payload)
                    with db.begin():
                        account_id, namespace_id = db.execute(
                            select(LoginEvent.account_id, MonitoredAccount.namespace_id)
                            .join(MonitoredAccount, LoginEvent.account_id == MonitoredAccount.id)
                            .where(LoginEvent.event_id == payload["event_id"])
                        ).one()
                        end = datetime.now(timezone.utc)
                        profile = load_profile_snapshot(
                            db, account=AccountContext(namespace_id, account_id), observed_through=end,
                        ).evaluate(end)
                    actual.append([
                        profile.eligibility.observed_attempts, profile.eligibility.observed_failures,
                        profile.browsers.observed_distinct_identifiers,
                        profile.browsers.usable_candidate_observations, profile.ips.observed_distinct_identifiers,
                    ])
            return _result([[1, 0, 1, 1, 1], [2, 0, 1, 2, 1], [3, 0, 2, 3, 1],
                            [4, 1, 2, 3, 1], [1, 0, 1, 1, 1]], actual)
        finally:
            engine.dispose()
    finally:
        lab.close()
