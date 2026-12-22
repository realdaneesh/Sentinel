"""Fictional statistical scenarios, threshold comparison and disposable portal checks."""

from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone

from .feature_extractor import extract_features
from .history_context import AuthenticationEvent, HistoryContext
from .profile_eligibility import AccountContext, EligibilityDecision, EligibilityPolicy
from .statistical_detector import DEFAULT_STATISTICAL_CONFIG, evaluate_statistical_anomalies

STAMP = datetime(2026, 11, 16, 12, tzinfo=timezone.utc)
ACCOUNT = AccountContext("fictional-namespace", "fictional-account")
OTHER = AccountContext("other-fictional-namespace", "other-fictional-account")


def target_at(hour=12, *, stamp=STAMP, account=ACCOUNT, label="target"):
    return AuthenticationEvent(label, account.namespace_id, account.account_id, stamp.replace(hour=hour),
                               "LOGIN_SUCCESS", "fictional-browser", "192.0.2.10")


def habits(target, hours=(12,), *, days=12, repetitions=3):
    return tuple(
        replace(target, event_id=f"{target.event_id}-{day}-{hour}-{index}",
                timestamp=target.timestamp.replace(hour=hour) - timedelta(days=day) + timedelta(seconds=index))
        for day in range(1, days + 1) for hour in hours for index in range(repetitions)
    )


def burst(target, attempts=12, *, success=False):
    return tuple(
        replace(target, event_id=f"{target.event_id}-recent-{index}",
                timestamp=target.timestamp - timedelta(seconds=index + 1),
                event_type="LOGIN_SUCCESS" if success else "LOGIN_FAILURE",
                device_id="fictional-alternate-browser")
        for index in range(attempts)
    )


def interval_history(target, counts):
    return tuple(
        replace(target, event_id=f"{target.event_id}-hour-{interval}-{index}",
                timestamp=target.timestamp - timedelta(hours=interval, minutes=index + 1))
        for interval, count in enumerate(counts, 1) for index in range(count)
    )


def evaluate(target, events, *, hours=720, **options):
    start = target.timestamp - timedelta(hours=hours) if hours is not None else None
    return evaluate_statistical_anomalies(target, HistoryContext(events, coverage_start=start), **options)


def _statuses(result):
    return [finding.comparison.status for finding in result.findings]


def statistical_scenarios():
    day = target_at()
    night = target_at(2)
    midnight = target_at(0)
    regular = habits(day)
    at_night = habits(night, (2,))
    first = evaluate(day, regular)
    rare = evaluate(night, regular)
    overnight = evaluate(night, at_night)
    wrapped = evaluate(midnight, habits(midnight, (23, 1)))
    morning = target_at(8)
    evening = target_at(19)
    two_modes = habits(day, (8, 19))
    uniform = evaluate(day, habits(day, tuple(range(24)), repetitions=1))
    empty = evaluate(day, ())
    sparse = evaluate(day, regular[:2])
    variable = interval_history(day, [1, 2, 3, 4, 5] * 25)
    normal_frequency = evaluate(day, (*variable, *burst(day, 3)))
    high = evaluate(day, (*variable, *burst(day, 18)))
    flat = evaluate(day, (*interval_history(day, [1] * 48), *burst(day, 6)), hours=49)
    failed = evaluate(day, (*regular, *burst(day)), eligibility_policy=EligibilityPolicy("explicit_admission"))
    incomplete = evaluate(day, regular, hours=None)
    late = replace(regular[0], event_id="delayed-earlier", timestamp=day.timestamp - timedelta(minutes=5))
    corrected = evaluate(day, (*regular, late))
    future = replace(late, event_id="future", timestamp=day.timestamp + timedelta(seconds=1))
    simultaneous = replace(late, event_id="same-time", timestamp=day.timestamp)
    second = target_at(2, account=OTHER, label="other-target")
    second_events = habits(second, (2,))
    isolated = evaluate(second, (*regular, *second_events))
    decision = EligibilityDecision(ACCOUNT, regular[0].event_id, day.timestamp, "exclude", "fixture_review")
    excluded = evaluate(day, regular, decisions=(decision,))
    new_successes = burst(night, 24, success=True)
    admitted = tuple(EligibilityDecision(ACCOUNT, item.event_id, night.timestamp, "admit", "fixture_review")
                     for item in regular)
    default = evaluate(night, (*regular, *new_successes))
    guarded = evaluate(night, (*regular, *new_successes), eligibility_policy=EligibilityPolicy("explicit_admission"),
                       decisions=admitted)
    combined = evaluate(night, (*regular, *burst(night)))

    def result(expected, actual, detail=None, *, comparison_target=None, observations=()):
        return {"expected": expected, "actual": actual, "passed": expected == actual,
                **({"evaluation": detail.to_dict()} if detail is not None else {}),
                **({"target_features": dict(extract_features(
                    comparison_target, HistoryContext(
                        observations, coverage_start=comparison_target.timestamp - timedelta(hours=720),
                    ),
                ).features)} if comparison_target is not None else {})}

    return {
        "A": result("NOT_ANOMALOUS", _statuses(first)[0], first, comparison_target=day, observations=regular),
        "B": result("ANOMALOUS", _statuses(rare)[0], rare),
        "C": result("NOT_ANOMALOUS", _statuses(overnight)[0], overnight),
        "D": result("NOT_ANOMALOUS", _statuses(wrapped)[0], wrapped),
        "E": result(["NOT_ANOMALOUS", "NOT_ANOMALOUS"],
                    [_statuses(evaluate(item, two_modes))[0] for item in (morning, evening)]),
        "F": result(["NOT_ANOMALOUS", True], [_statuses(uniform)[0],
                    len(set(uniform.findings[0].comparison.evidence.smoothed_hour_masses)) == 1]),
        "G": result(["INSUFFICIENT_HISTORY", "INSUFFICIENT_HISTORY"], _statuses(empty), empty),
        "H": result("INSUFFICIENT_HISTORY", _statuses(sparse)[0], sparse),
        "I": result("NOT_ANOMALOUS", _statuses(normal_frequency)[1], normal_frequency),
        "J": result("ANOMALOUS", _statuses(high)[1], high),
        "K": result(["ANOMALOUS", "empirical_tail_zero_mad", None], [
            _statuses(flat)[1], flat.findings[1].comparison.method,
            flat.findings[1].comparison.evidence.robust_deviation,
        ], flat),
        "L": result(["ANOMALOUS", 12, 0, "failed_login_burst"], [
            _statuses(failed)[1], failed.findings[1].comparison.evidence.observed_failures,
            failed.findings[0].comparison.evidence.eligible_successes,
            failed.findings[1].comparison.evidence.overlapping_rule,
        ], failed),
        "M": result(["INSUFFICIENT_COVERAGE", "INSUFFICIENT_COVERAGE"], _statuses(incomplete), incomplete),
        "N": result([0, 1, True], [
            first.findings[1].comparison.evidence.observed_attempts,
            corrected.findings[1].comparison.evidence.observed_attempts,
            first.lineage.source_history_fingerprint != corrected.lineage.source_history_fingerprint,
        ]),
        "O": result(True, evaluate(day, (*regular, future, simultaneous)).to_json() == first.to_json()),
        "P": result(True, evaluate(day, (*regular, regular[0])).to_json() == first.to_json()),
        "Q": result(["ANOMALOUS", "NOT_ANOMALOUS", True], [
            _statuses(rare)[0], _statuses(isolated)[0],
            isolated.to_json() == evaluate(second, second_events).to_json(),
        ], isolated),
        "R": result([36, 35, True], [
            first.findings[0].comparison.evidence.eligible_successes,
            excluded.findings[0].comparison.evidence.eligible_successes,
            excluded.lineage.source_history_fingerprint == first.lineage.source_history_fingerprint,
        ]),
        "S": result(["NOT_ANOMALOUS", "ANOMALOUS", 60, 36], [
            _statuses(default)[0], _statuses(guarded)[0], default.findings[0].comparison.evidence.eligible_successes,
            guarded.findings[0].comparison.evidence.eligible_successes,
        ], guarded),
        "T": result(["ANOMALOUS", "ANOMALOUS"], _statuses(combined), combined,
                    comparison_target=night, observations=(*regular, *burst(night))),
    }


def threshold_evaluation():
    """Compare fixed configurations on separately seeded, labelled fictional cohorts."""
    default = DEFAULT_STATISTICAL_CONFIG
    configurations = {
        "permissive": replace(default, hour_mass_threshold=0.025, frequency_tail_threshold=0.1,
                              minimum_excess_attempts=2, robust_deviation_threshold=2.5),
        "default": default,
        "conservative": replace(default, hour_mass_threshold=0.008, frequency_tail_threshold=0.025,
                                minimum_excess_attempts=4, robust_deviation_threshold=4.5),
    }

    def cohort(label, stamp, variation):
        def case(name, hour, typical, *, repeats=3, days=12, attempts=0, expected=(False, False)):
            target = target_at(hour, stamp=stamp, label=f"{label}-{name}",
                               account=AccountContext("fictional-study", f"{label}-{name}"))
            return name, target, (*habits(target, typical, days=days, repetitions=repeats),
                                   *burst(target, attempts)), expected

        return (
            case("day", 12 + variation, (12 + variation,)),
            case("night_shift", 2 + variation, (2 + variation,)),
            case("irregular", 16, (6, 10, 16 + variation, 21), repeats=1),
            case("second_mode", 20, (7 + variation, 20)),
            case("legitimate_schedule_change", 3 + variation, (11,)),
            case("unusual_time", 3, (13 + variation,), expected=(True, False)),
            case("near_hour_threshold", 9, (10, 12 + variation, 15, 18, 20, 21), repeats=4,
                 expected=(True, False)),
            case("normal_activity", 12, (12,), attempts=2 + variation),
            case("high_activity", 12, (12,), attempts=9 + variation, expected=(False, True)),
            case("borderline_activity", 12, (12,), attempts=3 + variation, expected=(False, True)),
            case("cold_start", 12, (), expected=(False, False)),
            case("sparse", 2, (12,), repeats=1, days=2, expected=(True, False)),
        )

    def metrics(rows, index):
        tested = tp = fp = tn = fn = abstain_positive = 0
        for row in rows:
            expected, status = row["labels"][index], row["statuses"][index]
            if status not in ("ANOMALOUS", "NOT_ANOMALOUS"):
                abstain_positive += int(expected)
                continue
            tested += 1
            if status == "ANOMALOUS":
                tp += int(expected)
                fp += int(not expected)
            else:
                fn += int(expected)
                tn += int(not expected)
        return {
            "events": len(rows), "evaluated": tested, "abstentions": len(rows) - tested,
            "coverage": tested / len(rows), "findings": tp + fp, "false_positives": fp, "false_negatives": fn,
            "positive_abstentions": abstain_positive, "true_positives": tp, "true_negatives": tn,
            "conditional_precision": tp / (tp + fp) if tp + fp else None,
            "conditional_recall": tp / (tp + fn) if tp + fn else None,
            "conditional_false_positive_rate": fp / (fp + tn) if fp + tn else None,
        }

    results = {}
    for label, stamp, variation in (
        ("development", datetime(2026, 6, 15, 12, tzinfo=timezone.utc), 0),
        ("evaluation", STAMP, 1),
    ):
        fixtures = cohort(label, stamp, variation)
        results[label] = {}
        for name, config in configurations.items():
            rows = [
                {"scenario": scenario, "labels": expected,
                 "statuses": _statuses(evaluate(target, history, config=config))}
                for scenario, target, history, expected in fixtures
            ]
            results[label][name] = {"hour": metrics(rows, 0), "frequency": metrics(rows, 1), "cases": rows}
    return {
        "configurations": {name: {**asdict(config), "fingerprint": config.fingerprint}
                           for name, config in configurations.items()},
        "cohorts": results,
    }


def verify_statistical_portal():
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import Session

    from backend.models.event import LoginEvent
    from backend.models.identity import MonitoredAccount
    from backend.services.statistical_anomaly_service import evaluate_stored_authentication
    from demo_apps.employee_portal.verify_telemetry import Lab

    lab = Lab("010c")
    actual = []
    try:
        lab.setup()
        engine = create_engine(lab.backend_env["DATABASE_URL"])
        try:
            with lab.client() as existing, lab.client() as fresh, Session(engine) as db:
                for client, user, success in (
                    (existing, "riley.demo", True), (existing, "riley.demo", True),
                    (fresh, "riley.demo", True), (fresh, "riley.demo", False),
                    (existing, "delay.demo", True),
                ):
                    lab.http_login(client, user, success=success)
                    payload = lab.payload()
                    lab.delivery(payload)
                    event_id = payload["event_id"]
                    with db.begin():
                        account_id, namespace_id = db.execute(
                            select(LoginEvent.account_id, MonitoredAccount.namespace_id)
                            .join(MonitoredAccount, LoginEvent.account_id == MonitoredAccount.id)
                            .where(LoginEvent.event_id == event_id)
                        ).one()
                        saved = select(LoginEvent.detection_result).where(LoginEvent.event_id == event_id)
                        detection = db.scalar(saved)
                        result = evaluate_stored_authentication(
                            db, event_id=event_id, account=AccountContext(namespace_id, account_id),
                        )
                        actual.append([
                            result.coverage.complete_available_observation_count, *_statuses(result),
                            detection["risk_score"], detection == db.scalar(saved),
                        ])
        finally:
            engine.dispose()
    finally:
        lab.close()
    expected = [
        [0, "INSUFFICIENT_HISTORY", "INSUFFICIENT_COVERAGE", 0, True],
        [1, "INSUFFICIENT_HISTORY", "INSUFFICIENT_COVERAGE", 0, True],
        [2, "INSUFFICIENT_HISTORY", "INSUFFICIENT_COVERAGE", 20, True],
        [3, "NOT_APPLICABLE", "INSUFFICIENT_COVERAGE", 0, True],
        [0, "INSUFFICIENT_HISTORY", "INSUFFICIENT_COVERAGE", 0, True],
    ]
    return {"expected": expected, "actual": actual, "passed": actual == expected}
