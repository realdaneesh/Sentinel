"""Versioned numerical feature layout and deterministic serialization."""

from dataclasses import asdict, dataclass
from datetime import timedelta
from hashlib import sha256
import json
from types import MappingProxyType
from typing import Mapping

SCHEMA_VERSION = "behavioural_features_v1"
WINDOWS = MappingProxyType({
    "5m": timedelta(minutes=5), "15m": timedelta(minutes=15),
    "60m": timedelta(hours=1), "24h": timedelta(days=1),
    "7d": timedelta(days=7), "30d": timedelta(days=30),
})
ATTEMPT_WINDOWS = ("5m", "15m", "60m", "24h")
SUCCESS_WINDOWS = ATTEMPT_WINDOWS[1:]
IDENTIFIER_WINDOWS = ("24h", "7d", "30d")

FEATURE_ORDER = (
    *(f"auth_attempts_prev_{window}" for window in ATTEMPT_WINDOWS),
    *(f"successful_logins_prev_{window}" for window in SUCCESS_WINDOWS),
    *(f"failed_logins_prev_{window}" for window in ATTEMPT_WINDOWS),
    *(f"failure_ratio_prev_{window}" for window in SUCCESS_WINDOWS),
    "consecutive_failures_before_event", "current_event_is_failure",
    "seconds_since_previous_authentication", "seconds_since_previous_success",
    "seconds_since_previous_failure",
    *(name for field, identifier, plural in (
        ("device", "device_id", "devices"), ("ip", "ip_address", "ips"),
    ) for name in (
        f"{identifier}_available", f"{field}_history_available",
        f"{field}_seen_before", f"{field}_is_novel",
        f"{field}_success_count_prev_30d", f"{field}_success_frequency_prev_30d",
        *(f"distinct_{plural}_prev_{window}" for window in IDENTIFIER_WINDOWS),
        f"seconds_since_{field}_last_success",
    )),
    "login_hour_utc", "login_day_of_week_utc", "is_weekend_utc",
    "hour_sin", "hour_cos", "weekday_sin", "weekday_cos",
    "prior_authentication_count", "prior_successful_login_count", "prior_failed_login_count",
    "prior_successful_logins_30d", "prior_device_observations_30d", "prior_ip_observations_30d",
    "observed_history_age_seconds", "has_prior_successful_login",
    "device_baseline_available", "ip_baseline_available",
)

FeatureValue = int | float | None
FeatureValues = dict[str, FeatureValue]


@dataclass(frozen=True, slots=True)
class FeatureConfig:
    """V1 fixes all windows and semantics. A different layout requires a new version."""

    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != SCHEMA_VERSION:
            raise ValueError("Unsupported behavioural feature schema")

    @property
    def fingerprint(self) -> str:
        description = {
            "schema_version": self.schema_version,
            "windows_seconds": {name: int(window.total_seconds()) for name, window in WINDOWS.items()},
            "feature_order": FEATURE_ORDER,
        }
        return sha256(dumps(description).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class TargetMetadata:
    event_id: str
    timestamp_utc: str
    event_type: str
    namespace_id: str
    account_id: str


@dataclass(frozen=True, slots=True)
class HistoryMetadata:
    coverage: str
    coverage_start_utc: str | None
    covered_windows: tuple[str, ...]
    receipt_cutoff_utc: str | None
    observed_events: int


@dataclass(frozen=True, slots=True)
class DataQuality:
    successes_missing_device: int
    successes_missing_ip: int
    mixed_timestamp_stopped_streak: bool


@dataclass(frozen=True, slots=True)
class FeatureResult:
    schema_version: str
    configuration_fingerprint: str
    features: Mapping[str, FeatureValue]
    target: TargetMetadata
    history: HistoryMetadata
    data_quality: DataQuality

    def to_json(self) -> str:
        return dumps({
            "schema_version": self.schema_version,
            "configuration_fingerprint": self.configuration_fingerprint,
            "feature_order": FEATURE_ORDER,
            "features": dict(self.features),
            "target": asdict(self.target),
            "history": asdict(self.history),
            "data_quality": asdict(self.data_quality),
        })


def dumps(value: object) -> str:
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
