"""Point-in-time replay, chronological partitioning and training-only preparation."""

from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from math import isfinite, log1p
from statistics import median
from time import perf_counter

from ..feature_extractor import extract_features
from ..feature_schema import FeatureConfig
from ..history_context import AuthenticationEvent, HistoryContext
from ..profile_builder import build_profile
from ..profile_eligibility import AccountContext
from ..statistical_comparisons import compare_frequency, compare_hour, frequency_reference
from .contract import (
    CATEGORIES, NULLABLE, PARTITIONS, Corpus, DatasetConfig, Label, Observation, Target,
    columns, digest, encode, measurements, schema, validate_vector,
)


@dataclass(frozen=True, slots=True)
class Source:
    event_id: str
    namespace_id: str
    account_id: str
    timestamp: datetime
    available_at: datetime | None

    @property
    def scope(self) -> tuple[str, str]:
        return self.namespace_id, self.account_id


def canonical_corpus(corpus: Corpus) -> Corpus:
    by_id = {}
    for item in corpus.observations:
        key = item.event.event_id
        previous = by_id.setdefault(key, item)
        if previous.event != item.event:
            raise ValueError("Conflicting duplicate authentication event")
        # Repeated deliveries leave the first attested availability intact.
        if item.available_at is None or previous.available_at is None:
            if item.available_at != previous.available_at:
                raise ValueError("Conflicting observation availability provenance")
        elif item.available_at < previous.available_at:
            by_id[key] = item
    if not by_id:
        raise ValueError("Corpus has no canonical observations")
    if corpus.provenance == "controlled_clock" and any(item.available_at is None for item in by_id.values()):
        raise ValueError("Controlled clock requires explicit observation availability")
    targets = {}
    for target in corpus.targets:
        if targets.setdefault(target.event_id, target) != target:
            raise ValueError("Conflicting duplicate target coverage")
        if target.event_id not in by_id:
            raise ValueError("Target lacks canonical observation")
        if target.coverage_start is not None and target.coverage_start > by_id[target.event_id].event.timestamp:
            raise ValueError("Coverage starts after target")
    labels = {}
    for label in corpus.labels:
        if label.event_id not in targets:
            raise ValueError("Label lacks target")
        if labels.setdefault(label.event_id, label) != label:
            raise ValueError("Conflicting target labels")
        if label.available_at is not None and label.available_at < by_id[label.event_id].event.timestamp:
            raise ValueError("Label availability precedes its target")
    for key in targets.keys() - labels.keys():
        labels[key] = Label(key, "unannotated", None, "unknown", None, "unannotated_controlled_lab")
    decisions = {}
    for decision in corpus.decisions:
        item = by_id.get(decision.event_id)
        if item is None or not item.event.success or scope_of(item.event) != (
            decision.account.namespace_id, decision.account.account_id
        ):
            raise ValueError("Eligibility decision requires a scoped canonical success")
        if decision.recorded_at < (item.available_at or item.event.timestamp):
            raise ValueError("Eligibility decision precedes observation availability")
        key = decision.event_id, decision.recorded_at
        if decisions.setdefault(key, decision) != decision:
            raise ValueError("Conflicting eligibility decisions at the same recorded time")
    order = sorted(by_id, key=lambda key: (by_id[key].event.timestamp, key))
    return Corpus(corpus.corpus_id, corpus.generation, tuple(by_id[key] for key in order),
                  tuple(targets[key] for key in order if key in targets),
                  tuple(labels[key] for key in order if key in labels),
                  tuple(decisions[key] for key in sorted(decisions)), corpus.provenance)


def scope_of(event: AuthenticationEvent) -> tuple[str, str]:
    return event.namespace_id, event.account_id


def sources(corpus: Corpus) -> list[Source]:
    return [Source(item.event.event_id, *scope_of(item.event), item.event.timestamp, item.available_at)
            for item in corpus.observations]


def partition_targets(
    source: dict[str, Source], targets: tuple[Target, ...], labels: tuple[Label, ...], config: DatasetConfig,
) -> dict[str, tuple[str | None, str | None]]:
    provisional = {}
    episodes = defaultdict(set)
    for target, label in zip(targets, labels, strict=True):
        if target.event_id != label.event_id:
            raise ValueError("Labels and targets must use identical ordering")
        item = source[target.event_id]
        stamp = item.timestamp
        part = "train" if stamp < config.train_end else "validation" if stamp < config.validation_end else "test"
        reason = None
        if config.warmup_end is not None and stamp < config.warmup_end:
            part = None
            reason = "warmup_history"
        if label.episode is not None:
            episodes[label.episode].add(part)
        if reason is None:
            lower = {"validation": config.train_end, "test": config.validation_end}.get(part)
            upper = {"train": config.train_end, "validation": config.validation_end}.get(part)
            if config.availability == "controlled_as_available" and (
                item.available_at is None or item.available_at > stamp
            ):
                reason = "target_unavailable_at_scoring"
            elif lower is not None and stamp - lower < timedelta(seconds=config.embargo_seconds):
                reason = "embargo"
            elif upper is not None and upper - stamp <= timedelta(seconds=config.label_lookahead_seconds):
                reason = "label_lookahead_purge"
            elif part == "train" and (
                item.namespace_id in config.held_namespaces or item.scope in config.held_accounts
            ):
                reason = "training_holdout"
        provisional[target.event_id] = part, reason

    membership = {}
    for label in labels:
        part, reason = provisional[label.event_id]
        if label.episode and len(episodes[label.episode]) > 1:
            reason = "episode_crosses_boundary"
        membership[label.event_id] = (None, reason) if reason else (part, None)
    totals = Counter(part for part, _ in membership.values())
    if any(totals[part] < config.minimum_partition_rows for part in PARTITIONS):
        raise ValueError(f"Insufficient chronological partition support: {dict(totals)}")
    return membership


class ReplayIndex:
    """Canonical scoped event-time prefixes. Visibility is filtered separately."""

    def __init__(self, items: list[Source]):
        self.scopes = defaultdict(list)
        for item in items:
            self.scopes[item.scope].append(item)
        self.timestamps = {scope: [item.timestamp for item in group] for scope, group in self.scopes.items()}

    def prior(self, item: Source, target: Target) -> list[Source]:
        times = self.timestamps[item.scope]
        start = bisect_left(times, target.coverage_start) if target.coverage_start is not None else 0
        return self.scopes[item.scope][start:bisect_left(times, item.timestamp)]


def visible_history(items: list[Source], item: Source, config: DatasetConfig) -> list[Source]:
    if config.availability == "corrected_event_time":
        return items
    return [row for row in items if row.available_at is not None and row.available_at <= item.timestamp]


def _reference_prior(items: list[Source], item: Source, target: Target) -> list[Source]:
    return [row for row in items if row.scope == item.scope and row.timestamp < item.timestamp
            and (target.coverage_start is None or target.coverage_start <= row.timestamp)]


def evidence_lineage(prior: list[Source], target: Target, item: Source, config: DatasetConfig) -> dict:
    coverage = HistoryContext((), target.complete_available_history, target.coverage_start)
    return {"event_id": item.event_id, "namespace_id": item.namespace_id, "account_id": item.account_id,
            "timestamp": item.timestamp, "availability": config.availability, "coverage": coverage.coverage,
            "coverage_start": target.coverage_start, "prior_observations": len(prior),
            "prior_fingerprint": digest([obs.event_id for obs in prior]),
            "cold_start": not prior}


def _vector(event: AuthenticationEvent, history: HistoryContext, config: DatasetConfig, decisions: tuple) -> tuple[list, dict]:
    result = extract_features(event, history)
    values = {**result.features, "coverage_known": int(history.coverage != "unknown")}
    diagnostics = {"covered_windows": list(result.history.covered_windows), **asdict(result.data_quality)}
    if config.statistics:
        profile = build_profile(AccountContext(*scope_of(event)), history, event.timestamp,
                                config=config.profile, eligibility_policy=config.eligibility, decisions=decisions)
        hour = compare_hour(event, profile, config.statistical)
        reference = frequency_reference(history, tuple(history.events), event.timestamp,
                                        config.statistical.frequency_reference_limit)
        frequency = compare_frequency(result, reference, config.statistical)
        values.update(observed_hour_mass=hour.evidence.observed_hour_mass,
                      empirical_upper_tail=frequency.evidence.empirical_upper_tail,
                      reference_intervals=frequency.evidence.reference_intervals)
        diagnostics.update(hour_missing_reason=hour.abstention_reason,
                           activity_missing_reason=frequency.abstention_reason,
                           eligibility_fingerprint=profile.lineage.effective_decisions_fingerprint)
    vector = [values[column.name] for column in measurements(config.statistics)]
    vector.extend(int(values[column.source] is not None) for column in columns(config.statistics)
                  if column.name.endswith("__available"))
    validate_vector(vector, config.statistics)
    return vector, diagnostics


def _fixed(value, transform: str) -> float:
    try:
        return log1p(value) if transform == "log1p" else float(value)
    except OverflowError:
        raise ValueError("Numerical value cannot be represented by preprocessing") from None


def fit_preprocessing(train: list[list], train_ids: list[str], config: DatasetConfig) -> dict:
    """Fit on already selected training targets. No evaluation values are accepted."""
    manifest = columns(config.statistics)
    if not train or len(train_ids) != len(train) or len(set(train_ids)) != len(train_ids):
        raise ValueError("No usable or unique training cohort")
    for row in train:
        validate_vector(row, config.statistics)
    fitted = []
    for index, column in enumerate(manifest):
        observed = [_fixed(row[index], column.transform) for row in train if row[index] is not None]
        if not observed:
            disposition = "all_null"
        elif min(observed) == max(observed):
            # Retain a varying availability mask independently of the value column.
            disposition = "constant"
        else:
            disposition = "retain"
        fitted.append({"name": column.name, "transform": column.transform, "disposition": disposition,
                       "imputation": median(observed) if disposition == "retain" and column.name in NULLABLE else None})
    return {"version": "authentication_preprocessing_v1", "training_rows": len(train),
            "training_fingerprint": digest(list(zip(train_ids, train))),
            "configuration_fingerprint": digest(asdict(config)), "columns": fitted,
            "output_columns": [item["name"] for item in fitted if item["disposition"] == "retain"]}


def transform_rows(rows: list[list], fitted: dict, config: DatasetConfig) -> list[list[float]]:
    output = []
    for row in rows:
        validate_vector(row, config.statistics)
        values = [_fixed(value, column["transform"]) if value is not None else column["imputation"]
                  for value, column in zip(row, fitted["columns"], strict=True)
                  if column["disposition"] == "retain"]
        if any(value is None or not isfinite(value) for value in values):
            raise ValueError("Preprocessing produced missing or nonfinite output")
        output.append(values)
    return output


def _cohort(ids: list[str], labels: dict[str, Label], config: DatasetConfig) -> tuple[list[int], dict]:
    selected = []
    included, excluded = Counter(), Counter()
    for index, key in enumerate(ids):
        label = labels[key]
        known = label.available_at is not None and label.available_at < config.train_end
        category = label.category if known else "unknown"
        if config.cohort == "all_training" or category == "normal":
            selected.append(index)
            included[category] += 1
        else:
            excluded[category] += 1
    return selected, {"policy": config.cohort, "label_cutoff_exclusive": config.train_end,
                      "included": sum(included.values()), "excluded": sum(excluded.values()),
                      "included_categories_at_cutoff": dict(included), "excluded_categories_at_cutoff": dict(excluded),
                      "known_security_contamination_at_cutoff": included["security_scenario"],
                      "known_deviations_at_cutoff": included["behavioural_deviation"]}


def prepare(matrices: dict, memberships: dict, labels: dict[str, Label], config: DatasetConfig) -> tuple[dict, dict]:
    ids, train = memberships["train"], matrices["train"]
    selected, cohort = _cohort(ids, labels, config)
    fitted = fit_preprocessing([train[index] for index in selected], [ids[index] for index in selected], config)
    return fitted, cohort


def quality(source: list[Source], targets: tuple[Target, ...], membership: dict, labels: dict[str, Label],
            matrices: dict, lineage: dict, cohort: dict, config: DatasetConfig) -> dict:
    retained = set(lineage)
    names = columns(config.statistics)
    sizes = {part: len(matrices[part]) for part in PARTITIONS}
    columns_by_partition = {part: list(zip(*matrix)) for part, matrix in matrices.items()}
    column_report = {}
    for index, column in enumerate(names):
        stats = {}
        for part in PARTITIONS:
            values = columns_by_partition[part][index]
            observed = [value for value in values if value is not None]
            stats[part] = {"missing": len(values) - len(observed), "all_null": not observed,
                           "constant": bool(observed) and min(observed) == max(observed),
                           "median": median(observed) if observed else None}
        column_report[column.name] = stats
    return {
        "observations": len(source), "targets": len(targets), "retained_targets": len(retained),
        "excluded_targets": dict(Counter(reason for _, reason in membership.values() if reason)),
        "namespaces": len({item.namespace_id for item in source}), "accounts": len({item.scope for item in source}),
        "date_range": [source[0].timestamp, source[-1].timestamp],
        "delayed_observations": sum(item.available_at is not None and item.available_at > item.timestamp for item in source),
        "unknown_observation_availability": sum(item.available_at is None for item in source),
        "partition_sizes": sizes,
        "label_distribution": {part: {category: sum(labels[key].category == category for key in retained
                                                     if membership[key][0] == part) for category in CATEGORIES}
                               for part in PARTITIONS},
        "unknown_labels": sum(labels[key].category == "unknown" for key in retained),
        "scenarios": dict(Counter(labels[key].scenario for key in retained)),
        "cold_starts": {part: sum(item["cold_start"] for key, item in lineage.items()
                                  if membership[key][0] == part) for part in PARTITIONS},
        "generalization": {part: dict(Counter(item["generalization"] for key, item in lineage.items()
                                            if membership[key][0] == part)) for part in PARTITIONS},
        "columns": column_report,
        "statistical_availability": {name: {part: sizes[part] - column_report[name][part]["missing"]
                                            for part in PARTITIONS} for name in
                                     ("observed_hour_mass", "empirical_upper_tail") if name in column_report},
        "training_cohort": cohort,
    }


def generalization(item: Source, config: DatasetConfig, trained_scopes: set[tuple[str, str]]) -> str:
    if item.namespace_id in config.held_namespaces:
        return "held_out_namespace"
    if item.scope in config.held_accounts:
        return "held_out_account"
    return "represented_in_training" if item.scope in trained_scopes else "unrepresented_in_training"


def build(corpus: Corpus, config: DatasetConfig, *, indexed: bool = True, timings: dict | None = None) -> dict:
    """Build identical artifacts with the scoped index or the global reference scan."""
    start = perf_counter()
    corpus = canonical_corpus(corpus)
    if config.availability == "controlled_as_available" and corpus.provenance != "controlled_clock":
        raise ValueError("As-available replay requires trusted controlled visibility provenance")
    all_sources = sources(corpus)
    source = {item.event_id: item for item in all_sources}
    events = {item.event.event_id: item.event for item in corpus.observations}
    labels = {item.event_id: item for item in corpus.labels}
    partitioning_start = perf_counter()
    membership = partition_targets(source, corpus.targets, corpus.labels, config)
    ids = {part: [key for key, (assigned, _) in membership.items() if assigned == part] for part in PARTITIONS}
    selected, _ = _cohort(ids["train"], labels, config)
    trained_scopes = {source[ids["train"][index]].scope for index in selected}
    feature_start = perf_counter()
    index = ReplayIndex(all_sources) if indexed else None
    decisions_by_scope = defaultdict(list)
    for decision in corpus.decisions:
        decisions_by_scope[(decision.account.namespace_id, decision.account.account_id)].append(decision)
    lineage, matrices = {}, {part: [] for part in PARTITIONS}
    for target in corpus.targets:
        part, _ = membership[target.event_id]
        if part is None:
            continue
        item = source[target.event_id]
        candidates = index.prior(item, target) if index else _reference_prior(all_sources, item, target)
        prior = visible_history(candidates, item, config)
        history = HistoryContext(tuple(events[obs.event_id] for obs in prior),
                                 target.complete_available_history, target.coverage_start)
        vector, diagnostics = _vector(events[item.event_id], history, config,
                                      tuple(decisions_by_scope[item.scope]))
        matrices[part].append(vector)
        lineage[item.event_id] = {
            **evidence_lineage(prior, target, item, config), "diagnostics": diagnostics,
            "generalization": generalization(item, config, trained_scopes),
        }
    feature_end = perf_counter()
    preprocessing, cohort = prepare(matrices, ids, labels, config)
    parts = {
        "features": {part: matrices[part] for part in PARTITIONS},
        "membership": {key: {"partition": part, "exclusion": reason} for key, (part, reason) in membership.items()},
        "row_order": ids,
        "lineage": lineage,
        "labels": [asdict(label) for label in corpus.labels],
        "source": {"observations": [asdict(item) for item in all_sources],
                   "targets": [asdict(target) for target in corpus.targets]},
        "preprocessing": preprocessing,
        "quality": quality(all_sources, corpus.targets, membership, labels, matrices, lineage, cohort, config),
    }
    manifest = {
        **schema(config.statistics), "configuration": asdict(config),
        "configuration_fingerprints": {"feature": FeatureConfig().fingerprint, "profile": config.profile.fingerprint,
                                       "statistical": config.statistical.fingerprint,
                                       "eligibility": digest(asdict(config.eligibility))},
        "corpus": {"id": corpus.corpus_id, "fingerprint": digest(corpus.content()),
                   "generation": corpus.generation, "provenance": corpus.provenance},
        "content_fingerprints": {key: digest(value) for key, value in parts.items()},
    }
    manifest["dataset_fingerprint"] = digest(manifest)
    if timings is not None:
        timings.update(canonicalization=partitioning_start - start, partitioning=feature_start - partitioning_start,
                       feature_generation=feature_end - feature_start, preparation=perf_counter() - feature_end)
    return {"manifest": manifest, **parts}
