"""Deterministic scoped profiling, lineage, statistics and replay invariants."""

from dataclasses import replace
from datetime import timedelta, timezone
import json
from math import sqrt

import pytest

from services.intelligence import (
    AccountContext, EligibilityDecision, EligibilityPolicy, HistoryContext,
    ProfileConfig, ProfileHistory, build_profile,
)
from services.intelligence.profile_demo import (
    ACCOUNT, ISOLATED, OTHER, STAMP, established_history, observation, profile_scenarios,
)
from services.intelligence.profile_statistics import summarize


def profile(*events, as_of=STAMP, account=ACCOUNT, **options):
    return build_profile(account, HistoryContext(events, True), as_of, **options)


def test_empty_and_failed_only_profiles():
    empty = profile()
    assert empty.coverage.complete_available_observation_count == 0
    assert empty.maturity.timing.level == empty.maturity.browser.level == empty.maturity.ip.level == "EMPTY"
    assert empty.timing.hours_utc.counts == (0,) * 24
    assert empty.timing.weekdays_utc.relative_frequencies == (None,) * 7
    assert empty.timing.circular_mean_hour is empty.browsers.most_frequent_identifier is None
    failed = profile(observation("failed", timedelta(seconds=2), success=False))
    assert failed.eligibility.observed_failures == 1
    assert failed.eligibility.candidate_successes == 0
    assert failed.observed_rolling_attempts.previous_24h == 1
    assert failed.activity.daily_failure_ratio.mean == 1
    assert failed.browsers == empty.browsers and failed.ips == empty.ips


def test_browser_and_ip_population_and_deterministic_ties():
    first = observation("a", timedelta(days=9), browser="browser-a", ip="192.0.2.4")
    second = observation("b", timedelta(days=1), browser="browser-b", ip="192.0.2.4")
    third = observation("c", timedelta(hours=2), browser=None, ip="2001:db8::1")
    fourth = observation("d", timedelta(hours=1), browser=None, ip=None)
    result = profile(second, fourth, first, third)
    assert result.browsers.most_frequent_identifier == "browser-a"
    assert [entry.frequency for entry in result.browsers.observations] == [0.5, 0.5]
    assert result.browsers.missing_candidate_observations == 2
    assert result.ips.missing_candidate_observations == 1
    assert result.ips.observations[0].frequency == 2 / 3
    assert result.ips.observations[0].rolling_successes.previous_7d == 1
    assert result.ips.observations[0].rolling_successes.previous_30d == 2
    assert result.ips.observations[0].first_success_utc == "2026-11-07T12:00:00Z"
    assert result.ips.observations[0].last_success_utc == "2026-11-15T12:00:00Z"
    assert result.quality.observed_successes_missing_browser == 2
    assert result.to_json() == profile(first, second, third, fourth).to_json()


@pytest.mark.parametrize("left,right,count", [
    ("192.0.2.10", "192.0.2.10", 1),
    ("2001:0DB8:0:0:0:0:0:1", "2001:db8::1", 1),
    ("::ffff:192.0.2.10", "::ffff:c000:20a", 1),
    ("::ffff:192.0.2.10", "192.0.2.10", 2),
])
def test_profile_preserves_canonical_ip_equivalence(left, right, count):
    events = (observation("a", timedelta(hours=2), ip=left), observation("b", timedelta(hours=1), ip=right))
    assert profile(*events).ips.observed_distinct_identifiers == count


def test_weekdays_utc_and_midnight():
    sunday = observation("sun", timedelta(hours=13))
    monday = observation("mon", timedelta(hours=11))
    result = profile(sunday, monday)
    shifted = replace(sunday, timestamp=sunday.timestamp.astimezone(timezone(timedelta(hours=8))))
    assert profile(monday, shifted).to_json() == result.to_json()
    assert result.timing.weekdays_utc.counts == (1, 0, 0, 0, 0, 0, 1)
    assert result.timing.weekdays_utc.mode == 0
    assert result.timing.weekday_frequency == result.timing.weekend_frequency == 0.5
    assert result.timing.hours_utc.counts[23] == result.timing.hours_utc.counts[1] == 1
    assert result.timing.hours_utc.relative_frequencies[1] == 0.5
    assert result.timing.circular_mean_hour == 0
    assert result.timing.circular_concentration == pytest.approx(0.965925826)


@pytest.mark.parametrize("hours", [(0, 12), tuple(range(24)), (0, 6, 12, 18)])
def test_uniform_and_cancelled_circular_distributions(hours):
    result = profile(*(observation(str(hour), timedelta(hours=36 - hour)) for hour in hours))
    assert result.timing.hours_utc.observations == len(hours)
    assert result.timing.circular_mean_hour is None and result.timing.circular_concentration == 0


def test_population_statistics_quantiles_and_weighted_zero_intervals():
    sample = summarize([1, 2, 3, 4])
    assert (sample.mean, sample.median, sample.minimum, sample.maximum) == (2.5, 2.5, 1, 4)
    assert sample.population_stddev == sqrt(1.25)
    assert (sample.p25, sample.p75, sample.p90, sample.median_absolute_deviation) == (1.75, 3.25, 3.7, 1.0)
    assert summarize([3, 3, 4], zero_intervals=20) == summarize([3, 3, 4] + [0] * 20)
    assert summarize([]).mean is None and summarize([7]).population_stddev == 0


def test_calendar_coverage_zero_intervals_and_gap_ties():
    as_of = STAMP.replace(hour=0)
    start = as_of - timedelta(days=3, hours=2)
    partial = observation("partial", STAMP - start + timedelta(minutes=-30))
    at = observation("a", STAMP - as_of + timedelta(days=3))
    tied_failure = replace(at, event_id="tied", event_type="LOGIN_FAILURE")
    later = observation("b", STAMP - as_of + timedelta(days=1))
    events = (partial, at, tied_failure, later)
    bounded = build_profile(ACCOUNT, HistoryContext(events, coverage_start=start), as_of)
    # Two complete hours on the partial first day, plus three complete days.
    assert bounded.activity.hourly_attempts.n == 74
    assert bounded.activity.daily_attempts.n == 3
    assert bounded.activity.daily_attempts.mean == 1
    assert bounded.activity.daily_successes.mean == 2 / 3
    assert bounded.activity.daily_failures.mean == 1 / 3
    assert bounded.activity.daily_failure_ratio.n == 2
    assert bounded.activity.daily_failure_ratio.mean == 0.25
    assert bounded.activity.attempt_gap_seconds.n == 2
    assert bounded.quality.simultaneous_attempt_groups == 1
    assert bounded.observed_rolling_attempts.previous_7d is None
    complete = profile(*events, as_of=as_of)
    assert complete.activity.calendar_sample == "observed_buckets_only"
    assert complete.activity.daily_attempts.n == 3 and complete.activity.daily_attempts.minimum > 0
    unknown = build_profile(ACCOUNT, HistoryContext(events), as_of)
    assert unknown.coverage.complete_available_observation_count is None
    assert unknown.activity.attempt_gap_seconds.mean is None
    assert unknown.observed_rolling_attempts.previous_24h is None
    assert unknown.maturity.timing.level == "INSUFFICIENT_HISTORY"


def test_calendar_with_no_whole_bucket_and_old_bounded_history():
    item = observation("recent", timedelta(minutes=5))
    narrow = build_profile(ACCOUNT, HistoryContext([item], coverage_start=STAMP - timedelta(minutes=10)), STAMP)
    assert narrow.activity.hourly_attempts.n == narrow.activity.daily_attempts.n == 0
    old = build_profile(ACCOUNT, HistoryContext([], coverage_start=STAMP - timedelta(days=100000)), STAMP)
    assert old.activity.daily_attempts.n == 99999 and old.activity.daily_attempts.mean == 0
    assert old.activity.daily_failure_ratio.n == 0


def test_maturity_is_per_family_and_configuration_is_versioned():
    events = established_history()
    result = profile(*(replace(event, ip_address=None) for event in events))
    assert result.maturity.timing.level == result.maturity.browser.level == "ESTABLISHED"
    assert result.maturity.ip.level == "EMPTY"
    assert profile(*events[:1]).maturity.browser.level == "INSUFFICIENT_HISTORY"
    assert profile(*events[:3]).maturity.browser.level == "DEVELOPING"
    custom = ProfileConfig(minimum_observations=2)
    changed = profile(*events, config=custom)
    assert changed.configuration_fingerprint != profile(*events).configuration_fingerprint
    assert changed.lineage == profile(*events).lineage
    assert changed.content_fingerprint != profile(*events).content_fingerprint


@pytest.mark.parametrize("options", [
    {"minimum_observations": True}, {"minimum_observations": 0},
    {"established_observations": 1}, {"established_days": 20}, {"schema_version": "wrong"},
])
def test_invalid_maturity_config(options):
    with pytest.raises(ValueError):
        ProfileConfig(**options)


def test_successes_hold_exclude_readmit_and_preserve_observed_attempts():
    item = observation("review", timedelta(hours=1))
    default = profile(item)
    assert default.eligibility.candidate_successes == 1
    assert default.eligibility.independently_verified == 0
    guarded = EligibilityPolicy("explicit_admission")
    assert profile(item, eligibility_policy=guarded).eligibility.held_successes == 1
    hold = EligibilityDecision(ACCOUNT, item.event_id, STAMP - timedelta(minutes=40), "hold", "fixture_hold")
    exclude = replace(hold, recorded_at=STAMP - timedelta(minutes=15), action="exclude", reason_code="fixture_exclude")
    admit = replace(hold, recorded_at=STAMP + timedelta(minutes=15), action="admit", reason_code="fixture_readmit")
    events = (hold, exclude, admit)
    excluded = profile(item, decisions=events)
    assert excluded.eligibility.explicitly_excluded_successes == 1
    assert excluded.activity == default.activity
    assert not excluded.browsers.baseline_available and not excluded.ips.baseline_available
    corrected = profile(item, decisions=reversed(events), eligibility_cutoff=admit.recorded_at)
    assert corrected.browsers == default.browsers
    assert corrected.lineage.source_history_fingerprint == excluded.lineage.source_history_fingerprint
    assert corrected.lineage.effective_decisions_fingerprint != excluded.lineage.effective_decisions_fingerprint
    assert ("admit:fixture_readmit", 1) in corrected.eligibility.reason_counts
    old = profile(item, decisions=events, eligibility_cutoff=hold.recorded_at)
    assert old.eligibility.held_successes == 1
    assert excluded.to_json() == profile(item, decisions=(exclude, hold, exclude)).to_json()
    with pytest.raises(ValueError, match="Conflicting eligibility"):
        profile(item, decisions=(hold, replace(hold, action="exclude")))


def test_duplicates_scope_cutoff_and_canonical_lineage():
    known = observation("known", timedelta(hours=1))
    future = replace(known, event_id="future", timestamp=STAMP + timedelta(seconds=1))
    simultaneous = replace(known, event_id="same", timestamp=STAMP)
    quarantined = replace(known, event_id="quarantine", quarantined=True)
    ignored = EligibilityDecision(OTHER, known.event_id, STAMP, "exclude", "scope_test")
    assert profile(known).to_json() == profile(
        known, known, replace(known, namespace_id=ISOLATED.namespace_id),
        replace(known, account_id=OTHER.account_id), future, simultaneous, quarantined, decisions=(ignored,),
    ).to_json()
    with pytest.raises(ValueError, match="Conflicting duplicate"):
        profile(known, replace(known, payload_hash="changed"))
    with pytest.raises(ValueError, match="Quarantined"):
        AccountContext("quarantined", "fictional", quarantined=True)
    parsed = json.loads(profile(known).to_json())
    assert parsed["schema_version"] == "behavioural_profile_v1"
    assert parsed["content_fingerprint"] == profile(known).content_fingerprint
    assert "fictional-known" not in profile(known).to_json()
    assert "NaN" not in profile().to_json()


def test_reusable_state_delayed_event_expiration_reversal_and_boundary():
    event = observation("edge", timedelta(days=1))
    delay = observation("delay", timedelta(hours=4))
    fail = observation("failed", timedelta(hours=3), success=False)
    later = STAMP + timedelta(hours=12)
    history = ProfileHistory(ACCOUNT, HistoryContext((event,), True), observed_through=later)
    assert history.evaluate(STAMP).observed_rolling_attempts.previous_24h == 1
    corrected = history.with_observations((delay, fail, delay))
    exclusion = EligibilityDecision(ACCOUNT, delay.event_id, STAMP, "exclude", "fixture")
    assert corrected.evaluate(later, decisions=(exclusion,)).to_json() == profile(
        event, delay, fail, as_of=later, decisions=(exclusion,),
    ).to_json()
    assert corrected.evaluate(later).observed_rolling_attempts.previous_24h == 2
    assert history.evaluate(later).observed_rolling_attempts.previous_24h == 0
    with pytest.raises(ValueError, match="outside"):
        history.evaluate(later + timedelta(microseconds=1))
    limited = ProfileHistory(ACCOUNT, HistoryContext([event], True, receipt_cutoff=STAMP), observed_through=later)
    with pytest.raises(ValueError, match="receipt-limited"):
        limited.with_observations((delay,))
    assert limited.evaluate(STAMP).lineage.receipt_cutoff_utc == "2026-11-16T12:00:00Z"


def test_all_profile_demo_scenarios_pass():
    scenarios = profile_scenarios()
    assert tuple(scenarios) == tuple("ABCDEFGHIJKL")
    assert all(case["passed"] for case in scenarios.values())
