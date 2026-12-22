"""Statistical evaluation over one authoritative, strictly prior history."""

from datetime import datetime
from typing import Iterable

from .feature_extractor import extract_features
from .feature_schema import FeatureResult
from .history_context import AuthenticationEvent, HistoryContext, utc
from .profile_builder import build_profile
from .profile_eligibility import AccountContext, EligibilityDecision, EligibilityPolicy
from .profile_schema import BehaviouralProfile, ProfileConfig
from .statistical_comparisons import compare_frequency, compare_hour, explain, frequency_reference
from .statistical_schema import Finding, StatisticalConfig, StatisticalEvaluation, feature_fingerprint

DEFAULT_STATISTICAL_CONFIG = StatisticalConfig()


def _scoped_history(
    target: AuthenticationEvent, history: HistoryContext,
) -> tuple[AccountContext, HistoryContext, tuple[AuthenticationEvent, ...]]:
    account = AccountContext(target.namespace_id, target.account_id, target.quarantined)
    # Reuse Task 010A's target-ID conflict checks before trimming the history.
    prior = tuple(history.eligible(target))
    return account, HistoryContext(
        prior, history.complete_available_history, history.coverage_start, history.receipt_cutoff,
    ), prior


def _assemble(
    features: FeatureResult, profile: BehaviouralProfile, config: StatisticalConfig,
    findings: tuple[Finding, Finding],
) -> StatisticalEvaluation:
    available_count = sum(finding.comparison.available for finding in findings)
    limitations = [
        "stored_receipt_cutoff_is_an_approximation" if profile.lineage.receipt_cutoff_utc
        else "corrected_event_time_without_receipt_cutoff",
    ]
    if profile.coverage.kind == "unknown":
        limitations.append("unknown_history_coverage")
    if profile.quality.observed_successes_missing_browser or profile.quality.observed_successes_missing_ip:
        limitations.append("some_successes_lack_identifier_telemetry")
    return StatisticalEvaluation(
        config.schema_version, config.fingerprint, features.target, features.target.timestamp_utc,
        features.schema_version, feature_fingerprint(features), profile.schema_version, profile.content_fingerprint,
        profile.coverage, profile.lineage,
        "AVAILABLE" if available_count == 2 else "PARTIAL" if available_count else "UNAVAILABLE",
        tuple(limitations), findings,
    )


def evaluate_statistical_anomalies(
    target_event: AuthenticationEvent,
    history: HistoryContext,
    *,
    config: StatisticalConfig = DEFAULT_STATISTICAL_CONFIG,
    profile_config: ProfileConfig = ProfileConfig(),
    eligibility_policy: EligibilityPolicy = EligibilityPolicy(),
    decisions: Iterable[EligibilityDecision] = (),
    eligibility_cutoff: datetime | None = None,
    features: FeatureResult | None = None,
    profile: BehaviouralProfile | None = None,
) -> StatisticalEvaluation:
    """Compute both inputs from trusted history and verify any supplied artifacts."""
    if not isinstance(config, StatisticalConfig):
        raise TypeError("config must be a StatisticalConfig")
    cutoff = utc(eligibility_cutoff) if eligibility_cutoff is not None else target_event.timestamp
    if cutoff > target_event.timestamp:
        raise ValueError("Eligibility decision cutoff cannot follow the target")
    if history.receipt_cutoff is not None and history.receipt_cutoff > target_event.timestamp:
        raise ValueError("Receipt cutoff cannot follow the target")
    account, scoped, prior = _scoped_history(target_event, history)
    calculated_features = extract_features(target_event, scoped)
    if features is not None and features != calculated_features:
        raise ValueError("Incompatible feature vector for the target and supplied history")
    calculated_profile = build_profile(
        account, scoped, target_event.timestamp, config=profile_config, eligibility_policy=eligibility_policy,
        decisions=decisions, eligibility_cutoff=cutoff,
    )
    if profile is not None and profile != calculated_profile:
        raise ValueError("Incompatible profile for the target, supplied history or eligibility policy")
    reference = frequency_reference(scoped, prior, target_event.timestamp, config.frequency_reference_limit)
    hour = compare_hour(target_event, calculated_profile, config)
    frequency = compare_frequency(calculated_features, reference, config)
    return _assemble(
        calculated_features, calculated_profile, config,
        (Finding(hour, explain(hour)), Finding(frequency, explain(frequency))),
    )
