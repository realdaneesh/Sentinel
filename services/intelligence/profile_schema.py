"""Versioned behavioural profile content and stable serialization."""

from dataclasses import asdict, dataclass
from datetime import timedelta
from hashlib import sha256
from typing import Literal

from .feature_schema import dumps
from .profile_eligibility import AccountContext
from .profile_statistics import ActivityStatistics, Distribution

PROFILE_SCHEMA_VERSION = "behavioural_profile_v1"
MaturityLevel = Literal["EMPTY", "INSUFFICIENT_HISTORY", "DEVELOPING", "ESTABLISHED"]


def fingerprint(value: object) -> str:
    return sha256(dumps(value).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class ProfileConfig:
    schema_version: str = PROFILE_SCHEMA_VERSION
    minimum_observations: int = 3
    established_observations: int = 10
    established_days: int = 4
    established_span_days: int = 7

    def __post_init__(self) -> None:
        if self.schema_version != PROFILE_SCHEMA_VERSION:
            raise ValueError("Unsupported behavioural profile schema")
        thresholds = (
            self.minimum_observations, self.established_observations,
            self.established_days, self.established_span_days,
        )
        if (any(type(value) is not int or value < 1 for value in thresholds)
                or self.established_observations < self.minimum_observations
                or self.established_days > self.established_observations
                or self.established_span_days > timedelta.max.days):
            raise ValueError("Invalid profile maturity configuration")

    @property
    def fingerprint(self) -> str:
        return fingerprint(asdict(self))


@dataclass(frozen=True, slots=True)
class RollingCounts:
    previous_24h: int | None
    previous_7d: int | None
    previous_30d: int | None


@dataclass(frozen=True, slots=True)
class IdentifierUsage:
    identifier: str
    successful_authentications: int
    first_success_utc: str
    last_success_utc: str
    frequency: float
    rolling_successes: RollingCounts


@dataclass(frozen=True, slots=True)
class IdentifierProfile:
    observed_distinct_identifiers: int
    usable_candidate_observations: int
    missing_candidate_observations: int
    most_frequent_identifier: str | None
    baseline_available: bool
    observations: tuple[IdentifierUsage, ...]


@dataclass(frozen=True, slots=True)
class TimingProfile:
    hours_utc: Distribution
    weekdays_utc: Distribution
    weekday_frequency: float | None
    weekend_frequency: float | None
    circular_mean_hour: float | None
    circular_concentration: float | None


@dataclass(frozen=True, slots=True)
class Maturity:
    level: MaturityLevel
    observations: int
    observed_utc_days: int
    observation_span_seconds: float | None


@dataclass(frozen=True, slots=True)
class ProfileMaturity:
    timing: Maturity
    browser: Maturity
    ip: Maturity


@dataclass(frozen=True, slots=True)
class ProfileCoverage:
    kind: str
    start_utc: str | None
    end_utc: str
    covered_windows: tuple[str, ...]
    first_observed_authentication_utc: str | None
    last_observed_authentication_utc: str | None
    complete_available_observation_count: int | None


@dataclass(frozen=True, slots=True)
class EligibilitySummary:
    observed_attempts: int
    observed_successes: int
    observed_failures: int
    candidate_successes: int
    explicitly_excluded_successes: int
    held_successes: int
    independently_verified: int
    reason_counts: tuple[tuple[str, int], ...]


@dataclass(frozen=True, slots=True)
class ProfileQuality:
    observed_successes_missing_browser: int
    observed_successes_missing_ip: int
    simultaneous_attempt_groups: int


@dataclass(frozen=True, slots=True)
class ProfileLineage:
    eligibility_policy_version: str
    eligibility_mode: str
    eligibility_cutoff_utc: str
    receipt_cutoff_utc: str | None
    source_history_fingerprint: str
    effective_decisions_fingerprint: str


@dataclass(frozen=True, slots=True)
class BehaviouralProfile:
    schema_version: str
    configuration_fingerprint: str
    account: AccountContext
    as_of_utc: str
    coverage: ProfileCoverage
    eligibility: EligibilitySummary
    quality: ProfileQuality
    maturity: ProfileMaturity
    browsers: IdentifierProfile
    ips: IdentifierProfile
    timing: TimingProfile
    activity: ActivityStatistics
    observed_rolling_attempts: RollingCounts
    lineage: ProfileLineage

    def to_dict(self) -> dict:
        content = asdict(self)
        return {**content, "content_fingerprint": fingerprint(content)}

    @property
    def content_fingerprint(self) -> str:
        return fingerprint(asdict(self))

    def to_json(self) -> str:
        return dumps(self.to_dict())
