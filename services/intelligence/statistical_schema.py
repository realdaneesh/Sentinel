"""Deterministic configuration and result schema for statistical comparisons."""

from dataclasses import asdict, dataclass
from hashlib import sha256
from math import isfinite
from typing import Literal

from .feature_schema import FeatureResult, TargetMetadata, dumps
from .profile_schema import ProfileCoverage, ProfileLineage, fingerprint

STATISTICAL_SCHEMA_VERSION = "statistical_anomaly_v1"
FindingStatus = Literal[
    "ANOMALOUS", "NOT_ANOMALOUS", "INSUFFICIENT_HISTORY", "INSUFFICIENT_COVERAGE",
    "MISSING_DATA", "NOT_APPLICABLE",
]
HourId = Literal["statistical_unusual_hour"]
FrequencyId = Literal["statistical_high_frequency"]


@dataclass(frozen=True, slots=True)
class StatisticalConfig:
    schema_version: str = STATISTICAL_SCHEMA_VERSION
    minimum_temporal_observations: int = 20
    minimum_temporal_days: int = 5
    hour_smoothing: float = 0.5
    hour_mass_threshold: float = 0.015
    minimum_frequency_intervals: int = 48
    frequency_reference_limit: int = 168
    minimum_active_intervals: int = 4
    minimum_excess_attempts: int = 3
    frequency_tail_threshold: float = 0.05
    robust_deviation_threshold: float = 3.5

    def __post_init__(self) -> None:
        if self.schema_version != STATISTICAL_SCHEMA_VERSION:
            raise ValueError("Unsupported statistical anomaly schema")
        integers = (
            self.minimum_temporal_observations, self.minimum_temporal_days,
            self.minimum_frequency_intervals, self.frequency_reference_limit,
            self.minimum_active_intervals, self.minimum_excess_attempts,
        )
        if any(type(value) is not int or value <= 0 for value in integers):
            raise ValueError("Evidence counts must be positive integers")
        if (self.minimum_temporal_days > self.minimum_temporal_observations
                or self.minimum_frequency_intervals > self.frequency_reference_limit
                or self.minimum_active_intervals > self.minimum_frequency_intervals):
            raise ValueError("Inconsistent statistical evidence requirements")
        for name in ("hour_smoothing", "hour_mass_threshold", "frequency_tail_threshold", "robust_deviation_threshold"):
            value = getattr(self, name)
            if type(value) not in (int, float) or not 0 < value <= 1e6 or not isfinite(value):
                raise ValueError(f"Invalid finite positive {name}")
            object.__setattr__(self, name, float(value))
        if self.hour_mass_threshold >= 1 / 24 or self.frequency_tail_threshold >= 1:
            raise ValueError("Threshold must be below the uniform hour mass or unit tail frequency")
        if self.frequency_tail_threshold < 1 / (self.frequency_reference_limit + 1):
            raise ValueError("Tail threshold is below the finest configured reference resolution")

    @property
    def fingerprint(self) -> str:
        return fingerprint(asdict(self))


@dataclass(frozen=True, slots=True)
class HourEvidence:
    observed_hour_utc: int
    counts_utc: tuple[int, ...]
    smoothed_hour_masses: tuple[float, ...] | None
    observed_hour_mass: float | None
    eligible_successes: int
    observed_utc_days: int
    temporal_maturity: str
    mass_threshold: float


@dataclass(frozen=True, slots=True)
class FrequencyEvidence:
    observed_attempts: int | None
    observed_failures: int | None
    window_seconds: int
    reference_counts_newest_first: tuple[int, ...]
    reference_intervals: int
    active_reference_intervals: int
    median: float | None
    p90: float | None
    mad: float | None
    robust_deviation: float | None
    empirical_upper_tail: float | None
    minimum_excess_attempts: int
    upper_tail_threshold: float
    robust_deviation_threshold: float
    overlapping_rule: str = "failed_login_burst"


@dataclass(frozen=True, slots=True)
class Comparison:
    finding_id: HourId | FrequencyId
    detector_version: str
    status: FindingStatus
    method: str
    direction: Literal["low", "high"]
    evidence: HourEvidence | FrequencyEvidence
    limitations: tuple[str, ...]
    abstention_reason: str | None = None

    @property
    def available(self) -> bool:
        return self.status in ("ANOMALOUS", "NOT_ANOMALOUS")


@dataclass(frozen=True, slots=True)
class Finding:
    comparison: Comparison
    explanation: str


@dataclass(frozen=True, slots=True)
class StatisticalEvaluation:
    schema_version: str
    configuration_fingerprint: str
    target: TargetMetadata
    evaluation_timestamp_utc: str
    feature_schema_version: str
    feature_content_fingerprint: str
    profile_schema_version: str
    profile_content_fingerprint: str
    coverage: ProfileCoverage
    lineage: ProfileLineage
    availability: Literal["AVAILABLE", "PARTIAL", "UNAVAILABLE"]
    data_quality_limitations: tuple[str, ...]
    findings: tuple[Finding, Finding]

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self) -> str:
        return dumps(self.to_dict())


def feature_fingerprint(features: FeatureResult) -> str:
    # The digest covers the ordered feature envelope as emitted by Task 010A.
    return sha256(features.to_json().encode("utf-8")).hexdigest()
