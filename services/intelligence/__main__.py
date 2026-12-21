"""Local verification using fictional fixtures or a disposable employee portal lab."""

import argparse
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from math import ceil
import json
import os
import platform
from statistics import median
from time import perf_counter_ns
import tracemalloc

from . import AuthenticationEvent, FEATURE_ORDER, FeatureConfig, HistoryContext, SCHEMA_VERSION, extract_features
from .feature_schema import WINDOWS

TARGET = AuthenticationEvent(
    "fictional-target", "fictional-namespace", "fictional-account",
    datetime(2026, 11, 16, 12, tzinfo=timezone.utc), "LOGIN_SUCCESS", "browser-a", "192.0.2.10",
)


def _prior(event_id, seconds, **changes):
    return replace(TARGET, event_id=event_id, timestamp=TARGET.timestamp - timedelta(seconds=seconds), **changes)


def _report(expected, actual, **details):
    return {"expected": expected, "actual": actual, "passed": expected == actual, **details}


def scenarios():
    established = [_prior("normal-a", 1200), _prior("normal-b", 3000),
                   _prior("normal-c", 86400), _prior("normal-d", 172800)]
    failures = [_prior(f"failed-{index}", 30 * index, event_type="LOGIN_FAILURE")
                for index in range(1, 6)]
    new_browser = replace(TARGET, device_id="browser-new")
    new_ip = replace(TARGET, ip_address="192.0.2.20")
    other_scope = replace(TARGET, namespace_id="fictional-other-namespace", account_id="fictional-other-account")
    cross_scope_prior = replace(established[0], event_id="other-event", namespace_id=other_scope.namespace_id,
                                account_id=other_scope.account_id)

    def vector(target, events):
        return extract_features(target, HistoryContext(events, complete_available_history=True))

    def scenario(target, events, expected):
        result = vector(target, events)
        return _report(expected, {key: result.features[key] for key in expected}, vector=json.loads(result.to_json()))

    baseline = dict(device_seen_before=1, ip_seen_before=1, prior_successful_login_count=4,
                    failed_logins_prev_5m=0)
    recent = dict(failed_logins_prev_5m=5, failure_ratio_prev_15m=1.0,
                  consecutive_failures_before_event=5, seconds_since_previous_failure=30.0)
    before = vector(TARGET, established)
    delayed = vector(TARGET, [*established, failures[0]])
    delayed_with_future = vector(TARGET, [*established, failures[0], _prior("future", -60)])
    changed = {key: [before.features[key], delayed.features[key]] for key in FEATURE_ORDER
               if before.features[key] != delayed.features[key]}
    result_h = _report(
        {"prior_count": [4, 5], "failure_ratio": [None, 1.0], "future_vector_unchanged": True},
        {"prior_count": changed.get("prior_authentication_count"),
         "failure_ratio": changed.get("failure_ratio_prev_15m"),
         "future_vector_unchanged": delayed.to_json() == delayed_with_future.to_json()},
        changed_features=changed, before=json.loads(before.to_json()), vector=json.loads(delayed.to_json()),
    )
    result_i = scenario(other_scope, [*established, cross_scope_prior],
                        {"prior_authentication_count": 1, "device_seen_before": 1, "ip_seen_before": 1})
    first_scope = vector(TARGET, [*established, cross_scope_prior])
    result_i["expected"].update(first_scope_count=4, first_scope_unchanged=True)
    result_i["actual"].update(first_scope_count=first_scope.features["prior_authentication_count"],
                              first_scope_unchanged=first_scope.to_json() == before.to_json())
    result_i["passed"] = result_i["expected"] == result_i["actual"]
    result_i["first_scope_vector"] = json.loads(first_scope.to_json())
    result_i["external_employee_id"] = "018e0000-0000-7000-8000-000000000010"

    return {
        "A": scenario(TARGET, established, baseline),
        "B": scenario(new_browser, established, {**baseline, "device_seen_before": 0,
                      "device_is_novel": 1, "device_success_count_prev_30d": 0}),
        "C": scenario(new_ip, established, {**baseline, "ip_seen_before": 0,
                      "ip_is_novel": 1, "ip_success_count_prev_30d": 0}),
        "D": scenario(TARGET, [*established, *failures], recent),
        "E": scenario(replace(new_browser, ip_address=new_ip.ip_address), [*established, *failures],
                      {**recent, "device_is_novel": 1, "ip_is_novel": 1}),
        "F": scenario(TARGET, [], dict(prior_authentication_count=0, has_prior_successful_login=0,
                      device_is_novel=None, ip_is_novel=None, failure_ratio_prev_15m=None)),
        "G": scenario(replace(TARGET, device_id=None, ip_address=None), established,
                      dict(device_id_available=0, ip_address_available=0, device_history_available=1,
                           ip_history_available=1, device_is_novel=None, ip_is_novel=None)),
        "H": result_h,
        "I": result_i,
    }


def benchmark(repetitions):
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import Session

    from backend.database import Base
    from backend.models.event import LoginEvent
    from backend.models.identity import AuthenticationNamespace, MonitoredAccount
    from backend.services.feature_history import load_feature_history

    def measure(db):
        start = perf_counter_ns()
        target, history = load_feature_history(
            db, event_id=TARGET.event_id, namespace_id=TARGET.namespace_id, account_id=TARGET.account_id,
        )
        retrieved = perf_counter_ns()
        vector = extract_features(target, history)
        computed = perf_counter_ns()
        vector.to_json()
        serialized = perf_counter_ns()
        return {
            "retrieval": (retrieved - start) / 1e6, "computation": (computed - retrieved) / 1e6,
            "serialization": (serialized - computed) / 1e6, "end_to_end": (serialized - start) / 1e6,
        }

    def summary(samples):
        return {"median": round(median(samples), 3),
                "p90": round(sorted(samples)[ceil(len(samples) * 0.9) - 1], 3),
                "maximum": round(max(samples), 3)}

    results = []
    for size in (100, 1000, 5000, 10000):
        engine = create_engine("sqlite:///:memory:")
        queries = []
        event.listen(engine, "before_cursor_execute", lambda *args: queries.append(args[2]))
        try:
            Base.metadata.create_all(engine)
            with Session(engine) as db:
                db.add(AuthenticationNamespace(id=TARGET.namespace_id, slug="fixture", name="Fixture",
                                               kind="test", is_active=True))
                db.flush()
                db.add(MonitoredAccount(id=TARGET.account_id, namespace_id=TARGET.namespace_id,
                                        external_user_id="fictional-employee"))
                db.commit()
                # Seed the storage projection directly to avoid timing existing ingestion reconciliation.
                items = [TARGET] + [
                    _prior(f"benchmark-{i}", i * 450,
                           event_type="LOGIN_FAILURE" if i % 7 == 0 else "LOGIN_SUCCESS",
                           ip_address=f"192.0.2.{1 + i % 64}", device_id=f"browser-{i % 16}")
                    for i in range(1, size + 1)
                ]
                with engine.begin() as connection:
                    connection.execute(LoginEvent.__table__.insert(), [
                        dict(event_id=item.event_id, timestamp=item.timestamp, event_type=item.event_type,
                             source="fixture", user_id="fictional-employee", account_id=item.account_id,
                             ip_address=item.ip_address, device_id=item.device_id, payload_hash="fixture",
                             created_at=TARGET.timestamp)
                        for item in items
                    ])
                measure(db)  # Warm SQL compilation and the interpreter.
                queries.clear()
                samples = [measure(db) for _ in range(repetitions)]
                query_count = len(queries) / repetitions
                tracemalloc.start()
                try:
                    measure(db)
                    peak_kib = tracemalloc.get_traced_memory()[1] / 1024
                finally:
                    tracemalloc.stop()
            results.append({
                "history_events": size, "milliseconds": {
                    stage: summary([sample[stage] for sample in samples]) for stage in samples[0]
                }, "queries_per_extraction": query_count, "peak_python_kib": round(peak_kib, 1),
            })
        finally:
            engine.dispose()
    return {"python": platform.python_version(), "platform": platform.platform(),
            "processor": os.environ.get("PROCESSOR_IDENTIFIER") or platform.processor(),
            "logical_cpus": os.cpu_count(), "database": "SQLite in-memory",
            "repetitions": repetitions, "results": results}


def portal():
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import Session

    from backend.models.event import LoginEvent
    from backend.models.identity import MonitoredAccount
    from backend.services.feature_history import load_feature_history
    from demo_apps.employee_portal.verify_telemetry import Lab

    lab = Lab("010a")
    try:
        lab.setup()
        with lab.client() as browser, lab.client() as new_browser:
            ids = []
            for client in (browser, browser, new_browser):
                lab.http_login(client, "riley.demo")
                payload = lab.payload()
                lab.delivery(payload)
                ids.append(payload["event_id"])
        engine = create_engine(lab.backend_env["DATABASE_URL"])
        try:
            scope = select(LoginEvent.account_id, MonitoredAccount.namespace_id).join(
                MonitoredAccount, LoginEvent.account_id == MonitoredAccount.id,
            )
            with Session(engine) as db:
                actual = []
                for event_id in ids:
                    account_id, namespace_id = db.execute(scope.where(LoginEvent.event_id == event_id)).one()
                    target, history = load_feature_history(
                        db, event_id=event_id, account_id=account_id, namespace_id=namespace_id,
                    )
                    result = extract_features(target, history)
                    actual.append([result.features[key] for key in (
                        "prior_authentication_count", "device_id_available", "ip_address_available",
                        "device_seen_before", "ip_seen_before", "device_is_novel",
                    )])
        finally:
            engine.dispose()
        return _report([[0, 1, 1, None, None, None], [1, 1, 1, 1, 1, 0], [2, 1, 1, 0, 1, 1]],
                       actual, fields=["prior_authentication_count", "device_id_available", "ip_address_available",
                                       "device_seen_before", "ip_seen_before", "device_is_novel"])
    finally:
        lab.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=(
        "schema", "demo", "benchmark", "portal", "profile-demo", "profile-benchmark", "profile-portal",
        "statistical-demo", "statistical-thresholds", "statistical-benchmark", "statistical-portal",
    ))
    parser.add_argument("--repetitions", type=int, default=15)
    arguments = parser.parse_args()
    if arguments.repetitions < 2:
        parser.error("--repetitions must be at least 2")
    if arguments.mode == "schema":
        result = {"schema_version": SCHEMA_VERSION, "configuration_fingerprint": FeatureConfig().fingerprint,
                  "feature_order": FEATURE_ORDER, "window_seconds": {
                      name: duration.total_seconds() for name, duration in WINDOWS.items()
                  }}
        success = True
    elif arguments.mode == "demo":
        result = scenarios()
        success = all(scenario["passed"] for scenario in result.values())
    elif arguments.mode == "benchmark":
        result = benchmark(arguments.repetitions)
        success = True
    elif arguments.mode == "portal":
        result = portal()
        success = result["passed"]
    elif arguments.mode.startswith("profile-"):
        from .profile_demo import benchmark_profiles, profile_scenarios, verify_portal_profiles

        if arguments.mode == "profile-demo":
            result = profile_scenarios()
            success = all(scenario["passed"] for scenario in result.values())
        elif arguments.mode == "profile-benchmark":
            result = benchmark_profiles(arguments.repetitions)
            success = all(sample["select_counts_stable"] for sample in result["results"])
        else:
            result = verify_portal_profiles()
            success = result["passed"]
    elif arguments.mode == "statistical-benchmark":
        from .statistical_benchmark import benchmark_statistics

        result = benchmark_statistics(arguments.repetitions)
        success = all(sample["select_counts_stable"] for sample in result["results"])
    else:
        from .statistical_demo import statistical_scenarios, threshold_evaluation, verify_statistical_portal

        if arguments.mode == "statistical-demo":
            result = statistical_scenarios()
            success = all(scenario["passed"] for scenario in result.values())
        elif arguments.mode == "statistical-thresholds":
            result = threshold_evaluation()
            success = True
        else:
            result = verify_statistical_portal()
            success = result["passed"]
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
