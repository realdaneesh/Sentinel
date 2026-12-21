"""Pure event-time feature computation shared by replay and future inference."""

from bisect import bisect_right
from itertools import accumulate, groupby
from math import cos, sin, tau
from types import MappingProxyType

from .feature_schema import (
    ATTEMPT_WINDOWS, FEATURE_ORDER, IDENTIFIER_WINDOWS, SUCCESS_WINDOWS, WINDOWS,
    DataQuality, FeatureConfig, FeatureResult, FeatureValues, HistoryMetadata, TargetMetadata,
)
from .history_context import AuthenticationEvent, HistoryContext, utc_text

DEFAULT_CONFIG = FeatureConfig()


def _failure_streak(events: list[AuthenticationEvent], history: HistoryContext) -> tuple[int | None, bool]:
    if history.coverage == "unknown":
        return None, False
    count = 0
    for _, group in groupby(events, key=lambda event: event.timestamp):
        outcomes = [event.success for event in group]
        if any(outcomes):
            # A mixed group is an unordered barrier. Count only strictly newer failures.
            return count, not all(outcomes)
        count += len(outcomes)
    return (count if history.complete_available_history else None), False


def _identifier_features(
    target: AuthenticationEvent,
    successes: list[tuple[AuthenticationEvent, float]],
    covered: set[str],
    history: HistoryContext,
    *,
    field: str,
    identifier: str,
    plural: str,
) -> tuple[FeatureValues, int]:
    current = getattr(target, identifier)
    observations = usage = missing = 0
    history_available = False
    last_match = None
    distinct: dict[str, set[str]] = {window: set() for window in IDENTIFIER_WINDOWS}
    cutoffs = {window: WINDOWS[window].total_seconds() for window in IDENTIFIER_WINDOWS}
    for event, age in successes:
        value = getattr(event, identifier)
        if value is None:
            missing += 1
            continue
        history_available = True
        if current == value and last_match is None:
            last_match = age
        if age <= cutoffs["30d"]:
            observations += 1
            usage += int(value == current)
            for window in IDENTIFIER_WINDOWS:
                if age <= cutoffs[window]:
                    distinct[window].add(value)

    seen_before = None
    if last_match is not None:
        seen_before = 1
    elif current is not None and history_available and history.complete_available_history:
        seen_before = 0

    baseline = "30d" in covered and observations > 0
    comparable = current is not None and baseline
    values: FeatureValues = {
        f"{identifier}_available": int(current is not None),
        f"{field}_history_available": int(history_available),
        f"{field}_seen_before": seen_before,
        f"{field}_is_novel": None if seen_before is None else 1 - seen_before,
        f"{field}_success_count_prev_30d": usage if comparable else None,
        f"{field}_success_frequency_prev_30d": usage / observations if comparable else None,
        f"seconds_since_{field}_last_success": last_match if history.coverage != "unknown" else None,
        f"prior_{field}_observations_30d": observations if "30d" in covered else None,
        f"{field}_baseline_available": int(baseline),
    }
    for window in IDENTIFIER_WINDOWS:
        # A zero coverage-qualified distinct count means no usable observations.
        values[f"distinct_{plural}_prev_{window}"] = len(distinct[window]) if window in covered else None
    return values, missing


def extract_features(
    target_event: AuthenticationEvent,
    history: HistoryContext,
    config: FeatureConfig = DEFAULT_CONFIG,
) -> FeatureResult:
    """Compute ordered numerical features without storage or live detection dependencies."""
    if not isinstance(config, FeatureConfig):
        raise TypeError("config must be a FeatureConfig")
    timestamp = target_event.timestamp
    events = history.eligible(target_event)
    ages = [(timestamp - event.timestamp).total_seconds() for event in events]
    successes = [(event, age) for event, age in zip(events, ages) if event.success]
    failure_prefix = list(accumulate((int(not event.success) for event in events), initial=0))
    covered = {window for window, delta in WINDOWS.items() if history.covers(timestamp, delta)}
    attempts = {window: bisect_right(ages, WINDOWS[window].total_seconds()) for window in WINDOWS}
    failure_count = failure_prefix[-1]
    streak, tied = _failure_streak(events, history)
    known_recent = history.coverage != "unknown"

    values: FeatureValues = {}
    for window in ATTEMPT_WINDOWS:
        count = attempts[window]
        failures = failure_prefix[count]
        in_coverage = window in covered
        values[f"auth_attempts_prev_{window}"] = count if in_coverage else None
        values[f"failed_logins_prev_{window}"] = failures if in_coverage else None
        if window in SUCCESS_WINDOWS:
            values[f"successful_logins_prev_{window}"] = count - failures if in_coverage else None
            values[f"failure_ratio_prev_{window}"] = failures / count if in_coverage and count else None

    values.update(
        consecutive_failures_before_event=streak,
        current_event_is_failure=int(not target_event.success),
        seconds_since_previous_authentication=ages[0] if known_recent and ages else None,
        seconds_since_previous_success=successes[0][1] if known_recent and successes else None,
        seconds_since_previous_failure=next(
            (age for event, age in zip(events, ages) if not event.success), None,
        ) if known_recent else None,
        prior_authentication_count=len(events) if history.complete_available_history else None,
        prior_successful_login_count=len(successes) if history.complete_available_history else None,
        prior_failed_login_count=failure_count if history.complete_available_history else None,
        prior_successful_logins_30d=(
            attempts["30d"] - failure_prefix[attempts["30d"]] if "30d" in covered else None
        ),
        observed_history_age_seconds=ages[-1] if ages else None,
        has_prior_successful_login=(
            int(bool(successes)) if successes or history.complete_available_history else None
        ),
    )
    device, missing_device = _identifier_features(
        target_event, successes, covered, history, field="device", identifier="device_id", plural="devices",
    )
    network, missing_ip = _identifier_features(
        target_event, successes, covered, history, field="ip", identifier="ip_address", plural="ips",
    )
    values.update(device)
    values.update(network)
    weekday = timestamp.weekday()
    hour = timestamp.hour + (
        timestamp.minute * 60 + timestamp.second + timestamp.microsecond / 1_000_000
    ) / 3600
    values.update(
        login_hour_utc=timestamp.hour, login_day_of_week_utc=weekday, is_weekend_utc=int(weekday >= 5),
        hour_sin=sin(tau * hour / 24), hour_cos=cos(tau * hour / 24),
        weekday_sin=sin(tau * weekday / 7), weekday_cos=cos(tau * weekday / 7),
    )
    return FeatureResult(
        schema_version=config.schema_version,
        configuration_fingerprint=config.fingerprint,
        features=MappingProxyType({name: values[name] for name in FEATURE_ORDER}),
        target=TargetMetadata(
            target_event.event_id, utc_text(timestamp), target_event.event_type,
            target_event.namespace_id, target_event.account_id,
        ),
        history=HistoryMetadata(
            history.coverage, utc_text(history.coverage_start) if history.coverage_start else None,
            tuple(window for window in WINDOWS if window in covered),
            utc_text(history.receipt_cutoff) if history.receipt_cutoff else None, len(events),
        ),
        data_quality=DataQuality(missing_device, missing_ip, tied),
    )
