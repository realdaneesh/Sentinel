"""Phase measurements and repeated-target comparison on disposable SQLite."""

from dataclasses import replace
from datetime import timedelta
from math import ceil
import os
import platform
from statistics import median
from time import perf_counter_ns
import tracemalloc

from .feature_extractor import extract_features
from .profile_builder import build_profile
from .statistical_comparisons import compare_frequency, compare_hour, explain, frequency_reference
from .statistical_demo import ACCOUNT, STAMP, target_at
from .statistical_detector import DEFAULT_STATISTICAL_CONFIG, _assemble, _scoped_history, evaluate_statistical_anomalies
from .statistical_schema import Finding


def benchmark_statistics(repetitions: int):
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import Session

    from backend.database import Base
    from backend.models.event import LoginEvent
    from backend.models.identity import AuthenticationNamespace, MonitoredAccount
    from backend.services.statistical_anomaly_service import evaluate_stored_authentication, load_statistical_history

    config = DEFAULT_STATISTICAL_CONFIG
    target = target_at()
    start = STAMP - timedelta(days=90)
    results = []

    def summary(samples):
        return {"median": round(median(samples), 3),
                "p90": round(sorted(samples)[ceil(len(samples) * 0.9) - 1], 3),
                "maximum": round(max(samples), 3)}

    for size in (100, 1000, 5000, 10000):
        engine = create_engine("sqlite:///:memory:")
        queries = []
        event.listen(engine, "before_cursor_execute", lambda *args: queries.append(args[2]))
        try:
            Base.metadata.create_all(engine)
            observations = tuple(
                replace(target, event_id=f"benchmark-{index}",
                        timestamp=STAMP - timedelta(seconds=index * 450),
                        event_type="LOGIN_FAILURE" if index % 7 == 0 else "LOGIN_SUCCESS",
                        device_id=f"browser-{index % 16}", ip_address=f"192.0.2.{1 + index % 64}",
                        payload_hash="fixture")
                for index in range(1, size + 1)
            )
            with engine.begin() as connection:
                connection.execute(AuthenticationNamespace.__table__.insert(), {
                    "id": ACCOUNT.namespace_id, "slug": "statistical-benchmark", "name": "Fictional benchmark",
                    "kind": "test", "is_active": True,
                })
                connection.execute(MonitoredAccount.__table__.insert(), {
                    "id": ACCOUNT.account_id, "namespace_id": ACCOUNT.namespace_id, "external_user_id": "fixture",
                })
                connection.execute(LoginEvent.__table__.insert(), [
                    dict(event_id=item.event_id, account_id=item.account_id, user_id="fixture", source="fixture",
                         event_type=item.event_type, timestamp=item.timestamp, device_id=item.device_id,
                         ip_address=item.ip_address, payload_hash="fixture", created_at=STAMP)
                    for item in (target, *observations)
                ])

            def measure(db, *, repeated=True):
                stages = {}
                tick = perf_counter_ns()

                def record(stage):
                    nonlocal tick
                    now = perf_counter_ns()
                    stages[stage] = (now - tick) / 1e6
                    tick = now

                loaded, history = load_statistical_history(
                    db, event_id=target.event_id, account=ACCOUNT, history_start=start,
                )
                record("retrieval")
                account, scoped, prior = _scoped_history(loaded, history)
                features = extract_features(loaded, scoped)
                record("features")
                profile = build_profile(account, scoped, loaded.timestamp)
                record("profile")
                samples = frequency_reference(scoped, prior, loaded.timestamp, config.frequency_reference_limit)
                record("reference")
                comparisons = compare_hour(loaded, profile, config), compare_frequency(features, samples, config)
                record("comparison")
                findings = (Finding(comparisons[0], explain(comparisons[0])),
                            Finding(comparisons[1], explain(comparisons[1])))
                record("explanations")
                result = _assemble(features, profile, config, findings)
                result.to_json()
                record("envelope_and_serialization")
                stages["end_to_end"] = sum(stages.values())
                if not repeated:
                    return stages, None
                initial_queries = len(queries)
                _, shared = load_statistical_history(
                    db, event_id=target.event_id, account=ACCOUNT, history_start=start,
                )
                reused = [evaluate_statistical_anomalies(item, shared) for item in observations[:5]]
                record("five_targets_reused")
                reused_queries = len(queries) - initial_queries
                independent = [
                    evaluate_stored_authentication(db, event_id=item.event_id, account=ACCOUNT, history_start=start)
                    for item in observations[:5]
                ]
                record("five_targets_independent")
                if reused != independent:
                    raise AssertionError("Reused and independently loaded evaluations differ")
                return stages, (initial_queries, reused_queries, len(queries) - initial_queries - reused_queries)

            with Session(engine) as db:
                measure(db)
                samples = []
                counts = []
                for _ in range(repetitions):
                    queries.clear()
                    timings, query_count = measure(db)
                    samples.append(timings)
                    counts.append(query_count)
                tracemalloc.start()
                try:
                    measure(db, repeated=False)
                    peak = tracemalloc.get_traced_memory()[1] / 1024
                finally:
                    tracemalloc.stop()
            results.append({
                "history_events": size,
                "milliseconds": {stage: summary([sample[stage] for sample in samples]) for stage in samples[0]},
                "select_counts_initial_reused_independent": counts[0],
                "select_counts_stable": all(count == counts[0] for count in counts),
                "peak_python_kib": round(peak, 1),
            })
        finally:
            engine.dispose()
    return {"python": platform.python_version(), "platform": platform.platform(),
            "processor": os.environ.get("PROCESSOR_IDENTIFIER") or platform.processor(),
            "logical_cpus": os.cpu_count(), "database": "SQLite in-memory",
            "repetitions": repetitions, "results": results}
