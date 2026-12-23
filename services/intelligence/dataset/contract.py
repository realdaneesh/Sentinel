"""Versioned contracts for controlled, offline authentication datasets."""

from dataclasses import asdict, dataclass
from datetime import datetime
from hashlib import sha256
import json
from math import isfinite
from typing import Literal

from ..feature_schema import FeatureConfig, FeatureValue
from ..history_context import AuthenticationEvent, HistoryContext, utc
from ..profile_eligibility import EligibilityDecision, EligibilityPolicy
from ..profile_schema import ProfileConfig
from ..statistical_schema import StatisticalConfig

DATASET_VERSION = "authentication_ml_dataset_v1"
CORPUS_VERSION = "controlled_authentication_corpus_v1"
LABEL_VERSION = "controlled_authentication_label_v1"
Availability = Literal["controlled_as_available", "corrected_event_time"]
Category = Literal["normal", "behavioural_deviation", "security_scenario", "unknown"]
PARTITIONS = ("train", "validation", "test")
CATEGORIES = ("normal", "behavioural_deviation", "security_scenario", "unknown")


def encode(value: object) -> str:
    return json.dumps(value, default=_json_default, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _json_default(value: object) -> str:
    if isinstance(value, datetime):
        return utc(value).isoformat()
    raise TypeError(f"Unsupported artifact value: {type(value).__name__}")


def digest(value: object) -> str:
    return sha256(encode(value).encode("utf-8")).hexdigest()


def identifier(value: str, maximum: int = 256) -> None:
    if type(value) is not str or not value or len(value) > maximum or value.strip() != value or "\x00" in value:
        raise ValueError("Expected a nonempty bounded identifier")
    value.encode("utf-8")


@dataclass(frozen=True, slots=True)
class Observation:
    event: AuthenticationEvent
    available_at: datetime | None

    def __post_init__(self) -> None:
        if not isinstance(self.event, AuthenticationEvent) or self.event.quarantined is not False:
            raise ValueError("Expected a non-quarantined canonical authentication projection")
        identifier(self.event.event_id, 128)
        for value in (self.event.account_id, self.event.namespace_id):
            identifier(value)
        if self.event.device_id is not None:
            identifier(self.event.device_id)
        if self.event.payload_hash is not None:
            identifier(self.event.payload_hash)
        if self.available_at is not None:
            stamp = utc(self.available_at)
            if stamp < self.event.timestamp:
                raise ValueError("Availability cannot precede original event time")
            object.__setattr__(self, "available_at", stamp)


@dataclass(frozen=True, slots=True)
class Target:
    event_id: str
    coverage_start: datetime | None = None
    complete_available_history: bool = False

    def __post_init__(self) -> None:
        identifier(self.event_id, 128)
        coverage = HistoryContext((), self.complete_available_history, self.coverage_start)
        object.__setattr__(self, "coverage_start", coverage.coverage_start)


@dataclass(frozen=True, slots=True)
class Label:
    event_id: str
    scenario: str
    episode: str | None
    category: Category
    available_at: datetime | None
    method: str = "fictional_construction"
    description: str | None = None
    version: str = LABEL_VERSION

    def __post_init__(self) -> None:
        identifier(self.event_id, 128)
        identifier(self.scenario)
        if self.episode is not None:
            identifier(self.episode)
        if self.category not in CATEGORIES or self.version != LABEL_VERSION:
            raise ValueError("Unsupported label")
        if self.method not in ("fictional_construction", "unannotated_controlled_lab"):
            raise ValueError("Unsupported label provenance")
        if self.category != "unknown" and (
            self.method != "fictional_construction" or self.available_at is None
        ):
            raise ValueError("Known labels require controlled construction and annotation time")
        if self.available_at is not None:
            object.__setattr__(self, "available_at", utc(self.available_at))
        if self.description is not None and (type(self.description) is not str or len(self.description) > 256):
            raise ValueError("Invalid controlled description")


@dataclass(frozen=True, slots=True)
class Corpus:
    corpus_id: str
    generation: dict
    observations: tuple[Observation, ...]
    targets: tuple[Target, ...]
    labels: tuple[Label, ...]
    decisions: tuple[EligibilityDecision, ...] = ()
    provenance: Literal["controlled_clock", "corrected_lab"] = "controlled_clock"
    version: str = CORPUS_VERSION

    def __post_init__(self) -> None:
        identifier(self.corpus_id)
        if self.version != CORPUS_VERSION or self.provenance not in ("controlled_clock", "corrected_lab"):
            raise ValueError("Unsupported corpus schema or provenance")
        if type(self.generation) is not dict or type(self.generation.get("seed")) not in (int, type(None)):
            raise ValueError("Invalid corpus generation configuration")
        encode(self.generation)

    def content(self) -> dict:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class DatasetConfig:
    train_end: datetime
    validation_end: datetime
    warmup_end: datetime | None = None
    embargo_seconds: int = 0
    label_lookahead_seconds: int = 0
    minimum_partition_rows: int = 1
    held_accounts: tuple[tuple[str, str], ...] = ()
    held_namespaces: tuple[str, ...] = ()
    availability: Availability = "controlled_as_available"
    statistics: bool = True
    cohort: Literal["normal_only", "all_training"] = "normal_only"
    eligibility: EligibilityPolicy = EligibilityPolicy()
    profile: ProfileConfig = ProfileConfig()
    statistical: StatisticalConfig = StatisticalConfig()

    def __post_init__(self) -> None:
        for name in ("train_end", "validation_end", "warmup_end"):
            stamp = getattr(self, name)
            if stamp is not None:
                object.__setattr__(self, name, utc(stamp))
        if self.train_end >= self.validation_end or (
            self.warmup_end is not None and self.warmup_end >= self.train_end
        ):
            raise ValueError("Chronological boundaries are out of order")
        if (type(self.embargo_seconds) is not int or self.embargo_seconds < 0
                or type(self.label_lookahead_seconds) is not int or self.label_lookahead_seconds < 0
                or type(self.minimum_partition_rows) is not int or self.minimum_partition_rows < 1):
            raise ValueError("Invalid purge, embargo or minimum support")
        if self.availability not in ("controlled_as_available", "corrected_event_time"):
            raise ValueError("Unsupported availability mode; exact original production replay is unavailable")
        if type(self.statistics) is not bool or self.cohort not in ("normal_only", "all_training"):
            raise ValueError("Unsupported feature set or training cohort")
        for account in self.held_accounts:
            if len(account) != 2:
                raise ValueError("Holdouts require a namespace and account")
            for value in account:
                identifier(value)
        for namespace in self.held_namespaces:
            identifier(namespace)
        object.__setattr__(self, "held_accounts", tuple(sorted(set(map(tuple, self.held_accounts)))))
        object.__setattr__(self, "held_namespaces", tuple(sorted(set(self.held_namespaces))))


@dataclass(frozen=True, slots=True)
class Column:
    name: str
    source: str
    units: str
    numerical_type: Literal["int", "float"]
    minimum: float
    maximum: float | None = None
    transform: Literal["identity", "log1p"] = "identity"
    role: Literal["measurement", "indicator"] = "measurement"

    def validate(self, value: FeatureValue) -> None:
        expected = int if self.numerical_type == "int" else float
        if value is None and self.role == "measurement":
            return
        if type(value) is not expected or not (expected is int or isfinite(value)):
            raise ValueError(f"Invalid numerical type or nonfinite value for {self.name}")
        if value < self.minimum or (self.maximum is not None and value > self.maximum):
            raise ValueError(f"Out-of-range numerical value for {self.name}")


def _count(name: str) -> Column:
    return Column(name, name, "count", "int", 0, transform="log1p")


def _seconds(name: str) -> Column:
    return Column(name, name, "seconds", "float", 0, transform="log1p")


def _flag(name: str) -> Column:
    return Column(name, name, "binary", "int", 0, 1, role="indicator")


BASE = (
    _count("auth_attempts_prev_60m"), _count("failed_logins_prev_5m"),
    _count("consecutive_failures_before_event"),
    Column("failure_ratio_prev_15m", "failure_ratio_prev_15m", "fraction", "float", 0, 1),
    _flag("current_event_is_failure"),
    _seconds("seconds_since_previous_authentication"), _seconds("seconds_since_previous_success"),
    _seconds("seconds_since_previous_failure"),
    _flag("device_id_available"), _flag("device_baseline_available"),
    Column("device_success_frequency_prev_30d", "device_success_frequency_prev_30d", "fraction", "float", 0, 1),
    _flag("ip_address_available"), _flag("ip_baseline_available"),
    Column("ip_success_frequency_prev_30d", "ip_success_frequency_prev_30d", "fraction", "float", 0, 1),
    *(Column(name, name, "unitless", "float", -1, 1)
      for name in ("hour_sin", "hour_cos", "weekday_sin", "weekday_cos")),
    _flag("coverage_known"),
)
EXTENSION = (
    Column("observed_hour_mass", "HourEvidence.observed_hour_mass", "fraction", "float", 0, 1),
    Column("empirical_upper_tail", "FrequencyEvidence.empirical_upper_tail", "fraction", "float", 0, 1),
    Column("reference_intervals", "FrequencyEvidence.reference_intervals", "count", "int", 0, transform="log1p"),
)
NULLABLE = frozenset(column.name for column in (*BASE[:4], *BASE[5:8], BASE[10], BASE[13], *EXTENSION[:2]))


def measurements(statistics: bool) -> tuple[Column, ...]:
    return (*BASE, *EXTENSION) if statistics else BASE


def columns(statistics: bool) -> tuple[Column, ...]:
    selected = measurements(statistics)
    return (*selected, *(Column(f"{column.name}__available", column.name, "binary", "int", 0, 1,
                               role="indicator") for column in selected if column.name in NULLABLE))


def validate_vector(values: list, statistics: bool) -> None:
    manifest = columns(statistics)
    if type(values) is not list or len(values) != len(manifest):
        raise ValueError("Invalid ordered numerical vector")
    by_name = {}
    for column, value in zip(manifest, values):
        column.validate(value)
        if column.name.endswith("__available"):
            if value != int(by_name[column.source] is not None):
                raise ValueError(f"Inconsistent missingness mask for {column.source}")
        elif value is None and column.name not in NULLABLE:
            raise ValueError(f"Required measurement is missing: {column.name}")
        by_name[column.name] = value


def schema(statistics: bool = True) -> dict:
    return {
        "version": DATASET_VERSION, "label_version": LABEL_VERSION,
        "scoring_stage": "post_authentication",
        "sources": {"canonical_event": "1.0", "features": FeatureConfig().schema_version,
                    "profile": ProfileConfig().schema_version, "statistical": StatisticalConfig().schema_version},
        "availability_modes": ["controlled_as_available", "corrected_event_time"],
        "coverage": ["complete_available", "bounded", "unknown"],
        "columns": [asdict(column) for column in columns(statistics)],
    }
