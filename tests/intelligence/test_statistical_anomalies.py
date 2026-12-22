"""Deterministic statistical semantics over Tasks 010A and 010B."""

from dataclasses import replace
from datetime import timedelta, timezone
import json
from math import fsum, ulp

import pytest

from services.intelligence import (
    EligibilityDecision, EligibilityPolicy, HistoryContext, ProfileConfig, StatisticalConfig,
    build_profile, evaluate_statistical_anomalies, extract_features,
)
from services.intelligence.statistical_comparisons import compare_frequency, frequency_reference, hour_masses
from services.intelligence.statistical_demo import (
    ACCOUNT, OTHER, STAMP, burst, evaluate, habits, interval_history, statistical_scenarios,
    target_at, threshold_evaluation,
)


def comparisons(result):
    return tuple(finding.comparison for finding in result.findings)


@pytest.mark.parametrize("options", [
    {"schema_version": "v2"}, {"minimum_temporal_days": True}, {"minimum_temporal_days": 21},
    {"minimum_active_intervals": 50}, {"frequency_reference_limit": 30}, {"minimum_excess_attempts": 0},
    {"hour_smoothing": float("inf")}, {"hour_mass_threshold": float("nan")},
    {"hour_mass_threshold": 1 / 24}, {"frequency_tail_threshold": 0.001}, {"robust_deviation_threshold": -1},
])
def test_configuration_rejects_invalid_thresholds_or_evidence(options):
    with pytest.raises(ValueError):
        StatisticalConfig(**options)


def test_fingerprint_serialization_and_determinism():
    target = target_at()
    events = habits(target)
    original = evaluate(target, events)
    assert original.to_json() == evaluate(target, reversed(events)).to_json()
    data = json.loads(original.to_json())
    assert data["schema_version"] == "statistical_anomaly_v1"
    assert data["feature_schema_version"] == "behavioural_features_v1"
    assert data["profile_schema_version"] == "behavioural_profile_v1"
    assert data["configuration_fingerprint"] == StatisticalConfig().fingerprint
    assert StatisticalConfig(robust_deviation_threshold=4).fingerprint == StatisticalConfig(
        robust_deviation_threshold=4.0,
    ).fingerprint
    assert StatisticalConfig(hour_smoothing=1).fingerprint != StatisticalConfig().fingerprint
    assert [item["comparison"]["finding_id"] for item in data["findings"]] == [
        "statistical_unusual_hour", "statistical_high_frequency",
    ]
    assert "risk_score" not in original.to_json() and "fictional-browser" not in original.to_json()


def test_hour_kernel_wraps_normalizes_and_preserves_modes():
    counts = [0] * 24
    counts[23], counts[1], counts[12] = 20, 20, 40
    masses = hour_masses(tuple(counts), 0.5)
    assert len(masses) == 24 and fsum(masses) == pytest.approx(1)
    assert masses[0] == pytest.approx((10 + 0.5) / 92)
    assert masses[23] == masses[1] and masses[12] > masses[2]
    assert hour_masses((10,) * 24, 0.5) == (1 / 24,) * 24
    assert hour_masses((0,) * 24, 0.5) == (1 / 24,) * 24


def test_positive_smoothing_survives_float_underflow():
    minimum = ulp(0.0)
    config = StatisticalConfig(hour_smoothing=minimum)
    masses = hour_masses((30,) + (0,) * 23, config.hour_smoothing)
    assert min(masses) == minimum
    assert fsum(masses) == pytest.approx(1.0)


def test_one_shot_and_mutable_histories_are_stable_across_evidence_layers():
    target = target_at()
    events = list(habits(target))
    context = HistoryContext(iter(events), complete_available_history=True)
    mutable_source = HistoryContext(events, complete_available_history=True)
    features = extract_features(target, context)
    profile = build_profile(ACCOUNT, context, target.timestamp)
    events.clear()
    result = evaluate_statistical_anomalies(target, context, features=features, profile=profile)
    assert features.features["prior_successful_login_count"] == profile.eligibility.observed_successes == 36
    assert result.to_json() == evaluate_statistical_anomalies(target, mutable_source).to_json()


def test_temporal_personalization_weekends_and_identifier_missingness():
    day = target_at(2)
    saturday = replace(day, timestamp=day.timestamp - timedelta(days=2), device_id=None, ip_address=None)
    ordinary = habits(day, (12,))
    night = habits(day, (2,))
    shifted = replace(day, timestamp=day.timestamp.astimezone(timezone(timedelta(hours=5))))
    assert evaluate(day, ordinary).to_json() == evaluate(shifted, ordinary).to_json()
    assert comparisons(evaluate(day, ordinary))[0].status == "ANOMALOUS"
    assert comparisons(evaluate(day, night))[0].status == "NOT_ANOMALOUS"
    no_ids = tuple(replace(item, device_id=None, ip_address=None) for item in night)
    evaluation = evaluate(saturday, no_ids)
    hour, _ = comparisons(evaluation)
    assert hour.status == "NOT_ANOMALOUS" and hour.evidence.temporal_maturity == "ESTABLISHED"
    assert "some_successes_lack_identifier_telemetry" in evaluation.data_quality_limitations


def test_temporal_insufficiency_maturity_and_applicability():
    target = target_at()
    events = habits(target)
    assert comparisons(evaluate(target, ()))[0].status == "INSUFFICIENT_HISTORY"
    assert comparisons(evaluate(target, events, hours=None))[0].status == "INSUFFICIENT_COVERAGE"
    assert comparisons(evaluate(target, events, profile_config=ProfileConfig(
        established_observations=100,
    )))[0].abstention_reason == "timing_profile_not_established"
    failure = replace(target, event_type="LOGIN_FAILURE")
    assert comparisons(evaluate(failure, events))[0].status == "NOT_APPLICABLE"


def test_disjoint_hour_edges_include_covered_idle_time_and_exclude_target():
    target = target_at()
    offsets = (timedelta(), timedelta(hours=1), timedelta(hours=1, microseconds=1),
               timedelta(hours=2), timedelta(hours=2, microseconds=1), timedelta(hours=3))
    events = tuple(replace(target, event_id=f"edge-{index}", timestamp=target.timestamp - offset)
                   for index, offset in enumerate(offsets))
    history = HistoryContext(events, coverage_start=STAMP - timedelta(hours=4))
    prior = tuple(history.eligible(target))
    assert frequency_reference(history, prior, STAMP, 168) == (2, 2, 0)
    assert frequency_reference(history, prior, STAMP, 1) == (2,)
    activity = comparisons(evaluate_statistical_anomalies(target, history))[1]
    assert activity.evidence.observed_attempts == 1
    assert activity.status == "INSUFFICIENT_COVERAGE"
    assert frequency_reference(HistoryContext(events, True), prior, STAMP, 168) == ()
    partial = HistoryContext(events, coverage_start=STAMP - timedelta(hours=3, minutes=59))
    assert frequency_reference(partial, prior, STAMP, 168) == (2, 2)


def test_robust_upper_tail_median_quantile_and_failures():
    target = target_at()
    counts = [1, 2, 3, 4, 5] * 10
    result = evaluate(target, (*interval_history(target, counts), *burst(target)), hours=51)
    frequency = comparisons(result)[1]
    assert frequency.status == "ANOMALOUS"
    assert frequency.evidence.reference_counts_newest_first == tuple(counts)
    assert frequency.evidence.observed_attempts == frequency.evidence.observed_failures == 12
    assert frequency.evidence.median == 3 and frequency.evidence.p90 == 5 and frequency.evidence.mad == 1
    assert frequency.evidence.robust_deviation == pytest.approx(0.67448975 * 9)
    assert frequency.evidence.empirical_upper_tail == 1 / 51
    assert frequency.evidence.overlapping_rule == "failed_login_burst"
    low = comparisons(evaluate(target, interval_history(target, counts), hours=51))[1]
    assert low.status == "NOT_ANOMALOUS" and low.evidence.robust_deviation < 0


def test_zero_dispersion_empirical_fallback_and_ties():
    target = target_at()
    events = interval_history(target, [1] * 48)
    equal = comparisons(evaluate(target, (*events, *burst(target, 1)), hours=49))[1]
    above = comparisons(evaluate(target, (*events, *burst(target, 6)), hours=49))[1]
    assert equal.method == above.method == "empirical_tail_zero_mad"
    assert equal.evidence.empirical_upper_tail == 1
    assert equal.status == "NOT_ANOMALOUS"
    assert above.evidence.empirical_upper_tail == 1 / 49 and above.status == "ANOMALOUS"
    assert above.evidence.robust_deviation is None
    assert comparisons(evaluate(target, (), hours=49))[1].status == "INSUFFICIENT_HISTORY"
    missing = compare_frequency(extract_features(target, HistoryContext(())), (1,) * 48, StatisticalConfig())
    assert missing.status == "MISSING_DATA" and missing.evidence.empirical_upper_tail is None


def test_temporal_eligibility_reversal_cutoff_and_frequency_independence():
    target = target_at(2)
    day = habits(target, (12,))
    unusual = burst(target, 24, success=True)
    admit = tuple(EligibilityDecision(ACCOUNT, item.event_id, target.timestamp - timedelta(seconds=1), "admit", "review")
                  for item in day)
    delayed = EligibilityDecision(ACCOUNT, unusual[0].event_id, target.timestamp + timedelta(seconds=1),
                                  "admit", "late_review")
    original = evaluate(target, (*day, *unusual))
    guarded = evaluate(target, (*day, *unusual), eligibility_policy=EligibilityPolicy("explicit_admission"),
                       decisions=(*admit, delayed))
    assert comparisons(original)[0].status == "NOT_ANOMALOUS"
    assert comparisons(guarded)[0].status == "ANOMALOUS"
    assert comparisons(original)[1] == comparisons(guarded)[1]
    exclude = replace(admit[0], recorded_at=target.timestamp - timedelta(hours=1), action="exclude")
    restore = replace(exclude, recorded_at=target.timestamp, action="admit")
    dropped = evaluate(target, day, decisions=(exclude,))
    restored = evaluate(target, day, decisions=(restore, exclude))
    assert comparisons(restored)[0].evidence.eligible_successes == comparisons(
        dropped,
    )[0].evidence.eligible_successes + 1
    with pytest.raises(ValueError, match="cutoff cannot follow"):
        evaluate(target, day, eligibility_cutoff=delayed.recorded_at)


def test_scope_duplicates_timestamps_and_lineage():
    target = target_at()
    events = habits(target)
    isolated = replace(events[0], namespace_id=OTHER.namespace_id)
    unrelated = replace(events[0], account_id=OTHER.account_id)
    future = replace(target, event_id="future", timestamp=STAMP + timedelta(seconds=1))
    peer = replace(target, event_id="peer")
    late = replace(target, event_id="late", timestamp=STAMP - timedelta(seconds=1))
    result = evaluate(target, events)
    assert result.to_json() == evaluate(target, (*events, events[0], isolated, unrelated, future, peer)).to_json()
    assert result.lineage.source_history_fingerprint != evaluate(target, (*events, late)).lineage.source_history_fingerprint
    with pytest.raises(ValueError, match="Conflicting duplicate"):
        evaluate(target, (*events, replace(target, timestamp=late.timestamp)))
    with pytest.raises(ValueError, match="Quarantined"):
        evaluate(replace(target, quarantined=True), events)


def test_validation_of_supplied_inputs_and_availability_filters():
    target = target_at()
    history = HistoryContext(habits(target), coverage_start=STAMP - timedelta(days=30), receipt_cutoff=STAMP)
    features = extract_features(target, history)
    profile = build_profile(ACCOUNT, history, target.timestamp)
    result = evaluate_statistical_anomalies(target, history, features=features, profile=profile)
    assert result.lineage.receipt_cutoff_utc == result.evaluation_timestamp_utc
    for different in (replace(features, schema_version="other"), replace(features, target=replace(
        features.target, namespace_id=OTHER.namespace_id,
    )), extract_features(target, HistoryContext(history.events, True))):
        with pytest.raises(ValueError, match="Incompatible feature"):
            evaluate_statistical_anomalies(target, history, features=different)
    for different in (replace(profile, schema_version="other"), replace(profile, as_of_utc="later"),
                      replace(profile, account=OTHER)):
        with pytest.raises(ValueError, match="Incompatible profile"):
            evaluate_statistical_anomalies(target, history, profile=different)
    with pytest.raises(ValueError, match="Incompatible profile"):
        evaluate_statistical_anomalies(target, history, profile=profile,
                                       eligibility_policy=EligibilityPolicy("explicit_admission"))
    with pytest.raises(ValueError, match="Receipt cutoff"):
        evaluate_statistical_anomalies(target, replace(history, receipt_cutoff=STAMP + timedelta(seconds=1)))


def test_all_twenty_demos_and_threshold_cohorts():
    scenarios = statistical_scenarios()
    assert tuple(scenarios) == tuple("ABCDEFGHIJKLMNOPQRST")
    assert all(case["passed"] for case in scenarios.values())
    report = threshold_evaluation()
    assert len(report["configurations"]) == 3
    for cohort in report["cohorts"].values():
        for result in cohort.values():
            for metrics in (result["hour"], result["frequency"]):
                assert metrics["events"] == metrics["evaluated"] + metrics["abstentions"] == 12
                assert metrics["findings"] == metrics["true_positives"] + metrics["false_positives"]
                assert metrics["abstentions"] > 0
