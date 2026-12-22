"""Personalized UTC hour and upper-tail authentication activity comparisons."""

from datetime import datetime, timedelta
from math import ulp

from .feature_schema import WINDOWS, FeatureResult
from .history_context import AuthenticationEvent, HistoryContext
from .profile_schema import BehaviouralProfile
from .profile_statistics import summarize
from .statistical_schema import Comparison, FrequencyEvidence, HourEvidence, StatisticalConfig

FREQUENCY_WINDOW = WINDOWS["60m"]
TEMPORAL_LIMITATIONS = ("UTC overall hour distribution", "Candidate successes depend on eligibility policy")
FREQUENCY_LIMITATIONS = ("Comparable intervals may be correlated", "Upper-tail activity only")
ABSTENTION_EXPLANATIONS = {
    "temporal_baseline_applies_to_successes": "the timing baseline applies to successful target authentications",
    "too_few_candidate_successes_or_days": "the account has too few eligible successes or observed days",
    "unknown_observation_coverage": "the history has unknown observation coverage",
    "timing_profile_not_established": "the timing profile has not reached established maturity",
    "too_few_covered_reference_hours": "too few historical hours have established coverage",
    "too_few_active_reference_hours": "too few covered reference hours contain observed activity",
    "rolling_activity_value_unavailable": "the current rolling activity value is unavailable",
}


def hour_masses(counts: tuple[int, ...], alpha: float) -> tuple[float, ...]:
    denominator = sum(counts) + 24 * alpha
    smallest_mass = ulp(0.0)
    return tuple(
        max(smallest_mass, (0.25 * counts[(hour - 1) % 24] + 0.5 * counts[hour]
                            + 0.25 * counts[(hour + 1) % 24] + alpha) / denominator)
        for hour in range(24)
    )


def frequency_reference(
    history: HistoryContext, prior: tuple[AuthenticationEvent, ...], stamp: datetime, limit: int,
) -> tuple[int, ...]:
    """Count disjoint covered hours before the current rolling hour."""
    if history.coverage_start is None:
        return ()
    complete_hours = (stamp - history.coverage_start) // FREQUENCY_WINDOW
    counts = [0] * max(0, min(limit, complete_hours - 1))
    if not counts:
        return ()
    resolution = timedelta.resolution
    for event in prior:
        age = stamp - event.timestamp
        # An event exactly at a lower edge belongs to the interval with that edge.
        index = (age - resolution) // FREQUENCY_WINDOW - 1
        if 0 <= index < len(counts):
            counts[index] += 1
    return tuple(counts)


def compare_hour(
    target: AuthenticationEvent, profile: BehaviouralProfile, config: StatisticalConfig,
) -> Comparison:
    counts = profile.timing.hours_utc.counts
    n = profile.timing.hours_utc.observations
    maturity = profile.maturity.timing
    hour = target.timestamp.hour
    status, reason = "NOT_ANOMALOUS", None
    if not target.success:
        status, reason = "NOT_APPLICABLE", "temporal_baseline_applies_to_successes"
    elif n < config.minimum_temporal_observations or maturity.observed_utc_days < config.minimum_temporal_days:
        status, reason = "INSUFFICIENT_HISTORY", "too_few_candidate_successes_or_days"
    elif profile.coverage.kind == "unknown":
        status, reason = "INSUFFICIENT_COVERAGE", "unknown_observation_coverage"
    elif maturity.level != "ESTABLISHED":
        status, reason = "INSUFFICIENT_HISTORY", "timing_profile_not_established"
    masses = hour_masses(counts, config.hour_smoothing) if reason is None else None
    observed = masses[hour] if masses is not None else None
    if observed is not None and observed < config.hour_mass_threshold:
        status = "ANOMALOUS"
    return Comparison(
        "statistical_unusual_hour", "circular_hour_mass_v1", status, "circular_kernel_additive_smoothing",
        "low", HourEvidence(hour, counts, masses, observed, n, maturity.observed_utc_days, maturity.level,
                            config.hour_mass_threshold), TEMPORAL_LIMITATIONS, reason,
    )


def compare_frequency(
    features: FeatureResult, reference: tuple[int, ...], config: StatisticalConfig,
) -> Comparison:
    attempts_feature = features.features["auth_attempts_prev_60m"]
    failures_feature = features.features["failed_logins_prev_60m"]
    observed = attempts_feature if type(attempts_feature) is int else None
    failures = failures_feature if type(failures_feature) is int else None
    intervals = len(reference)
    active = sum(count > 0 for count in reference)
    summary = summarize(reference)
    status, reason = "NOT_ANOMALOUS", None
    method = "empirical_tail_and_mad"
    deviation = tail = None
    if intervals < config.minimum_frequency_intervals:
        status, reason = "INSUFFICIENT_COVERAGE", "too_few_covered_reference_hours"
    elif active < config.minimum_active_intervals:
        status, reason = "INSUFFICIENT_HISTORY", "too_few_active_reference_hours"
    elif observed is None or failures is None:
        status, reason = "MISSING_DATA", "rolling_activity_value_unavailable"
    else:
        difference = observed - summary.median
        tail = (1 + sum(count >= observed for count in reference)) / (intervals + 1)
        if summary.median_absolute_deviation == 0:
            method = "empirical_tail_zero_mad"
        else:
            deviation = 0.67448975 * difference / summary.median_absolute_deviation
        if (difference >= config.minimum_excess_attempts and observed > summary.p90
                and tail <= config.frequency_tail_threshold
                and (deviation is None or deviation >= config.robust_deviation_threshold)):
            status = "ANOMALOUS"
    return Comparison(
        "statistical_high_frequency", "hourly_attempt_tail_v1", status, method, "high",
        FrequencyEvidence(
            observed, failures, int(FREQUENCY_WINDOW.total_seconds()), reference, intervals, active, summary.median,
            summary.p90, summary.median_absolute_deviation, deviation, tail, config.minimum_excess_attempts,
            config.frequency_tail_threshold, config.robust_deviation_threshold,
        ), FREQUENCY_LIMITATIONS, reason,
    )


def explain(comparison: Comparison) -> str:
    evidence = comparison.evidence
    if isinstance(evidence, HourEvidence):
        prefix = (f"Authentication occurred in the {evidence.observed_hour_utc:02d}:00 UTC hour. "
                  f"The profile contains {evidence.eligible_successes} eligible successes across "
                  f"{evidence.observed_utc_days} UTC days.")
        if comparison.available:
            relation = "below" if comparison.status == "ANOMALOUS" else "at or above"
            return (f"{prefix} The smoothed hour mass was {evidence.observed_hour_mass:.5f}, "
                    f"{relation} the development threshold of {evidence.mass_threshold:g}.")
    else:
        prefix = (f"The reference contained {evidence.reference_intervals} covered hourly intervals, "
                  f"including {evidence.active_reference_intervals} with activity.")
        if comparison.available:
            outcome = "met" if comparison.status == "ANOMALOUS" else "did not meet"
            return (f"The prior 60 minutes contained {evidence.observed_attempts} attempts, including "
                    f"{evidence.observed_failures} failures. {prefix} Its median was {evidence.median:g}, "
                    f"and the empirical upper-tail frequency was {evidence.empirical_upper_tail:.5f}. "
                    f"The activity {outcome} the development criteria for unusually high frequency.")
    return f"{prefix} The comparison abstained because {ABSTENTION_EXPLANATIONS[comparison.abstention_reason]}."
