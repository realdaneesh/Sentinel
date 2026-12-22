"""Deterministic behavioural feature semantics independent of the backend."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import math

import pytest

from services.intelligence import FEATURE_ORDER, FeatureConfig, HistoryContext, extract_features
from services.intelligence.__main__ import TARGET, _prior, scenarios


def compute(*events, target=TARGET, **coverage):
    return extract_features(target, HistoryContext(events, **(
        coverage or {"complete_available_history": True}
    )))


def test_cold_start_and_only_failures():
    empty = compute().features
    assert empty["auth_attempts_prev_5m"] == empty["prior_authentication_count"] == 0
    assert empty["consecutive_failures_before_event"] == empty["has_prior_successful_login"] == 0
    for key in ("failure_ratio_prev_15m", "seconds_since_previous_authentication", "device_is_novel",
                "ip_is_novel", "observed_history_age_seconds", "ip_success_frequency_prev_30d"):
        assert empty[key] is None
    failed = _prior("failed", 60, event_type="LOGIN_FAILURE")
    result = compute(failed, target=replace(TARGET, event_type="LOGIN_FAILURE")).features
    assert result["current_event_is_failure"] == result["consecutive_failures_before_event"] == 1
    assert result["failed_logins_prev_5m"] == 1
    assert result["failure_ratio_prev_15m"] == 1
    assert result["device_history_available"] == result["ip_baseline_available"] == 0
    assert result["device_seen_before"] is None and result["seconds_since_previous_success"] is None


@pytest.mark.parametrize("label,seconds", [("5m", 300), ("15m", 900), ("60m", 3600), ("24h", 86400)])
def test_exact_attempt_window_boundaries(label, seconds):
    before = _prior("excluded", seconds + 0.000001, event_type="LOGIN_FAILURE")
    at = _prior("included", seconds, event_type="LOGIN_FAILURE")
    inside = _prior("success", seconds - 0.000001)
    tied = replace(TARGET, event_id="tied")
    future = _prior("future", -0.000001)
    features = compute(before, at, TARGET, inside, tied, future).features
    assert features[f"auth_attempts_prev_{label}"] == 2
    assert features[f"failed_logins_prev_{label}"] == 1
    assert features["prior_authentication_count"] == 3
    if label != "5m":
        assert features[f"successful_logins_prev_{label}"] == 1
        assert features[f"failure_ratio_prev_{label}"] == 0.5


@pytest.mark.parametrize("label,seconds", [("24h", 86400), ("7d", 604800), ("30d", 2592000)])
def test_distinct_identifier_window_boundaries(label, seconds):
    at = _prior("included", seconds)
    before = _prior("excluded", seconds + 0.000001, device_id="different", ip_address="192.0.2.11")
    recent_failure = _prior("failure", 30, event_type="LOGIN_FAILURE", device_id="only-failure")
    features = compute(before, at, recent_failure).features
    assert features[f"distinct_devices_prev_{label}"] == features[f"distinct_ips_prev_{label}"] == 1
    if label == "30d":
        assert features["prior_successful_logins_30d"] == 1
        assert features["device_success_frequency_prev_30d"] == 1


def test_identifier_frequency_denominators_and_partial_telemetry():
    known = _prior("known", 180)
    partial = _prior("partial", 32, ip_address=None)
    different = _prior("other", 66, device_id="other", ip_address="192.0.2.40")
    missing = _prior("missing", 200, device_id=None, ip_address=None)
    result = compute(known, partial, different, missing)
    values = result.features
    assert values["prior_successful_logins_30d"] == 4
    assert values["prior_device_observations_30d"] == 3
    assert values["prior_ip_observations_30d"] == 2
    assert values["device_success_frequency_prev_30d"] == 2 / 3
    assert values["ip_success_frequency_prev_30d"] == 1 / 2
    assert values["device_success_count_prev_30d"] == 2
    assert values["ip_success_count_prev_30d"] == 1
    assert values["seconds_since_device_last_success"] == 32
    assert values["seconds_since_ip_last_success"] == 180
    assert result.data_quality.successes_missing_device == 1
    assert result.data_quality.successes_missing_ip == 2
    values = compute(known, target=replace(TARGET, device_id=None, ip_address=None)).features
    for name, present in (("device", "device_id"), ("ip", "ip_address")):
        assert values[f"{present}_available"] == 0 and values[f"{name}_baseline_available"] == 1
        assert values[f"{name}_is_novel"] is None
        assert values[f"{name}_success_count_prev_30d"] is None
    values = compute(missing).features
    assert values["has_prior_successful_login"] == 1
    assert values["device_history_available"] == values["ip_history_available"] == 0
    assert values["device_is_novel"] is None and values["ip_is_novel"] is None


@pytest.mark.parametrize("prior,current,seen", [
    ("192.0.2.10", "192.0.2.10", 1),
    ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1", 1),
    ("::ffff:c000:020a", "::FFFF:192.0.2.10", 1),
    ("::ffff:192.0.2.10", "192.0.2.10", 0),
    ("2001:db8::1", "2001:db8::2", 0),
])
def test_ip_address_equivalence(prior, current, seen):
    target = replace(TARGET, ip_address=current)
    values = compute(_prior("ip", 60, ip_address=prior), target=target).features
    assert values["ip_seen_before"] == seen and values["ip_is_novel"] == 1 - seen
    assert values["ip_success_frequency_prev_30d"] == seen


def test_consecutive_failures_mixed_group_is_an_unordered_barrier():
    older = _prior("older", 90, event_type="LOGIN_FAILURE")
    a = _prior("a", 60, event_type="LOGIN_FAILURE")
    b = replace(a, event_id="b")
    success = _prior("success", 60)
    recent = _prior("recent", 30, event_type="LOGIN_FAILURE")
    groups = [older, a, b, recent]
    assert compute(*groups).features["consecutive_failures_before_event"] == 4
    result = compute(*groups, success)
    assert result.features["consecutive_failures_before_event"] == 1
    assert result.features["seconds_since_previous_success"] == 60
    assert result.features["seconds_since_previous_failure"] == 30
    assert result.features["seconds_since_previous_authentication"] == 30
    assert result.data_quality.mixed_timestamp_stopped_streak
    assert result.to_json() == compute(success, *reversed(groups)).to_json()


def test_long_gaps_keep_familiarity_with_no_recent_baseline():
    old = _prior("old", 365 * 86400)
    values = compute(old).features
    assert values["observed_history_age_seconds"] == values["seconds_since_previous_success"] == 31536000
    assert values["device_seen_before"] == values["ip_seen_before"] == 1
    assert values["device_baseline_available"] == values["ip_baseline_available"] == 0
    assert values["device_success_count_prev_30d"] is None
    assert values["distinct_devices_prev_30d"] == 0


def test_unknown_and_bounded_coverage_distinguish_positive_evidence_from_absence():
    known = _prior("known", 60)
    failure = _prior("failed", 30, event_type="LOGIN_FAILURE")
    unknown = compute(known, failure, complete_available_history=False)
    assert unknown.history.coverage == "unknown"
    assert unknown.features["auth_attempts_prev_5m"] is None
    assert unknown.features["device_seen_before"] == 1
    assert unknown.features["seconds_since_previous_authentication"] is None
    bounded = compute(known, failure, coverage_start=TARGET.timestamp - timedelta(minutes=15))
    assert bounded.history.covered_windows == ("5m", "15m")
    assert bounded.features["auth_attempts_prev_15m"] == 2
    assert bounded.features["auth_attempts_prev_60m"] is None
    assert bounded.features["prior_authentication_count"] is None
    assert bounded.features["consecutive_failures_before_event"] == 1
    assert bounded.features["seconds_since_previous_success"] == 60
    unsatisfied = compute(failure, coverage_start=TARGET.timestamp - timedelta(days=30))
    assert unsatisfied.features["consecutive_failures_before_event"] is None
    assert unsatisfied.features["has_prior_successful_login"] is None
    novel = compute(known, target=replace(TARGET, device_id="new"),
                    coverage_start=TARGET.timestamp - timedelta(days=30)).features
    assert novel["device_seen_before"] is None and novel["device_is_novel"] is None
    assert novel["device_success_count_prev_30d"] == 0
    assert novel["device_baseline_available"] == 1


def test_deduplication_exclusion_and_conflicts():
    a = _prior("a", 60)
    b = _prior("b", 90)
    equivalent_offset = replace(a, timestamp=a.timestamp.astimezone(timezone(timedelta(hours=5, minutes=30))))
    assert compute(a, b).to_json() == compute(b, equivalent_offset, a, TARGET).to_json()
    with pytest.raises(ValueError, match="Conflicting duplicate"):
        compute(a, replace(a, device_id="conflict"))
    with pytest.raises(ValueError, match="Conflicting duplicate"):
        compute(replace(TARGET, timestamp=TARGET.timestamp - timedelta(seconds=1)))
    with pytest.raises(ValueError, match="Conflicting duplicate"):
        compute(replace(a, payload_hash="one"), replace(a, payload_hash="two"))


def test_scope_and_quarantine_boundary():
    known = _prior("known", 60)
    assert compute(known).to_json() == compute(
        known, replace(known, namespace_id="other"), replace(known, account_id="other"),
        _prior("quarantine", 30, quarantined=True),
    ).to_json()
    with pytest.raises(ValueError, match="Quarantined"):
        compute(target=replace(TARGET, quarantined=True))


def test_temporal_offsets_midnight_and_weekday_wrap():
    midnight = datetime(2026, 11, 16, tzinfo=timezone.utc)
    monday = compute(target=replace(TARGET, timestamp=midnight)).features
    sunday = compute(target=replace(TARGET, timestamp=midnight - timedelta(microseconds=1))).features
    assert monday["login_hour_utc"] == monday["login_day_of_week_utc"] == monday["is_weekend_utc"] == 0
    assert (sunday["login_hour_utc"], sunday["login_day_of_week_utc"], sunday["is_weekend_utc"]) == (23, 6, 1)
    assert math.dist([sunday["hour_sin"], sunday["hour_cos"]], [0, 1]) < 1e-9
    assert math.dist([sunday["weekday_sin"], sunday["weekday_cos"]], [0, 1]) == pytest.approx(
        math.dist([math.sin(math.tau / 7), math.cos(math.tau / 7)], [0, 1]),
    )
    local = midnight.astimezone(timezone(timedelta(hours=-7)))
    assert compute(target=replace(TARGET, timestamp=local)).to_json() == compute(
        target=replace(TARGET, timestamp=midnight),
    ).to_json()
    six_am = compute(target=replace(TARGET, timestamp=midnight + timedelta(hours=6))).features
    assert six_am["hour_sin"] == 1 and six_am["hour_cos"] == pytest.approx(0)


def test_schema_and_json_contract():
    result = compute()
    parsed = json.loads(result.to_json())
    assert parsed["schema_version"] == "behavioural_features_v1"
    assert tuple(parsed["features"]) == tuple(parsed["feature_order"]) == FEATURE_ORDER
    assert len(FEATURE_ORDER) == len(set(FEATURE_ORDER)) == 56
    assert parsed["configuration_fingerprint"] == FeatureConfig().fingerprint
    assert parsed["configuration_fingerprint"] == "45b259eddf79311802aed7c7f65e257c7d71180472d5003501ccc81a0098cb66"
    assert all(value is None or type(value) in (int, float) and math.isfinite(value)
               for value in parsed["features"].values())
    assert TARGET.ip_address not in result.to_json() and TARGET.device_id not in result.to_json()
    assert "fictional-account" not in json.dumps(parsed["features"])
    with pytest.raises(TypeError):
        result.features["prior_authentication_count"] = 9
    with pytest.raises(ValueError, match="Unsupported"):
        FeatureConfig("behavioural_features_v2")
    with pytest.raises(TypeError, match="config"):
        extract_features(TARGET, HistoryContext([]), config={})
    with pytest.raises(ValueError, match="timezone-aware"):
        replace(TARGET, timestamp=TARGET.timestamp.replace(tzinfo=None))
    with pytest.raises(ValueError, match="canonical IP"):
        replace(TARGET, ip_address="fe80::1%eth0")
    with pytest.raises(ValueError, match="lower bound"):
        HistoryContext([], True, TARGET.timestamp)
    with pytest.raises(ValueError, match="starts after"):
        compute(coverage_start=TARGET.timestamp + timedelta(seconds=1))


def test_all_documented_scenarios():
    results = scenarios()
    assert tuple(results) == tuple("ABCDEFGHI")
    assert all(result["passed"] for result in results.values())
    assert len(results["E"]["vector"]["features"]) == len(FEATURE_ORDER)
