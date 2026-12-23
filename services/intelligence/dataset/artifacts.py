"""Strict JSON artifacts for local corpus exchange and reproducible datasets."""

from dataclasses import asdict, fields
from datetime import datetime
import json
from pathlib import Path
import re

from ..feature_schema import FeatureConfig
from ..history_context import AuthenticationEvent, utc
from ..profile_eligibility import AccountContext, EligibilityDecision, EligibilityPolicy
from ..profile_schema import ProfileConfig
from ..statistical_schema import StatisticalConfig
from .builder import (
    ReplayIndex, Source, _cohort, build, canonical_corpus, evidence_lineage, generalization,
    partition_targets, prepare, quality, transform_rows, visible_history,
)
from .contract import (
    DATASET_VERSION, PARTITIONS, Corpus, DatasetConfig, Label, Observation, Target,
    digest, encode, identifier, schema,
)

PARTS = ("features", "membership", "row_order", "lineage", "labels", "source", "preprocessing", "quality")
FINGERPRINT = re.compile(r"[0-9a-f]{64}")


def _object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"Duplicate JSON field: {name}")
        result[name] = value
    return result


def _nonfinite(value: str) -> None:
    raise ValueError(f"Nonfinite JSON token: {value}")


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_object, parse_constant=_nonfinite)


def _expect_keys(value: dict, names) -> None:
    if type(value) is not dict or value.keys() != set(names):
        raise ValueError("Missing or unknown contract fields")


def _stamp(value: str | None) -> datetime | None:
    return None if value is None else utc(datetime.fromisoformat(value))


def _load(model, value: dict, **parsed):
    _expect_keys(value, (field.name for field in fields(model)))
    return model(**(value | parsed))


def _label(row: dict) -> Label:
    return _load(Label, row, available_at=_stamp(row["available_at"]))


def _target(row: dict) -> Target:
    return _load(Target, row, coverage_start=_stamp(row["coverage_start"]))


def read_corpus(path: Path) -> Corpus:
    raw = read_json(path)
    corpus = _load(
        Corpus, raw,
        observations=tuple(_load(Observation, row, available_at=_stamp(row["available_at"]),
                                 event=_load(AuthenticationEvent, row["event"],
                                             timestamp=_stamp(row["event"]["timestamp"])))
                           for row in raw["observations"]),
        targets=tuple(map(_target, raw["targets"])),
        labels=tuple(map(_label, raw["labels"])),
        decisions=tuple(_load(EligibilityDecision, row, account=_load(AccountContext, row["account"]),
                              recorded_at=_stamp(row["recorded_at"])) for row in raw["decisions"]),
    )
    return canonical_corpus(corpus)


def _save(path: Path, value) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as output:
        output.write(encode(value))
        output.write("\n")


def write_corpus(path: Path, corpus: Corpus) -> None:
    _save(path, canonical_corpus(corpus).content())


def configuration(raw: dict) -> DatasetConfig:
    return _load(DatasetConfig, raw, train_end=_stamp(raw["train_end"]), validation_end=_stamp(raw["validation_end"]),
                 warmup_end=_stamp(raw["warmup_end"]), eligibility=_load(EligibilityPolicy, raw["eligibility"]),
                 profile=_load(ProfileConfig, raw["profile"]), statistical=_load(StatisticalConfig, raw["statistical"]))


def write_dataset(path: Path, dataset: dict) -> None:
    path.mkdir(exist_ok=False)
    for key in PARTS:
        _save(path / f"{key}.json", dataset[key])
    # The manifest is the completion marker for an interrupted write.
    _save(path / "manifest.json", dataset["manifest"])


def read_dataset(path: Path) -> dict:
    expected = {"manifest", *PARTS}
    if {item.name for item in path.iterdir()} != {f"{name}.json" for name in expected}:
        raise ValueError("Missing or unexpected dataset artifact files")
    return {name: read_json(path / f"{name}.json") for name in sorted(expected)}


def _match(actual, expected, message: str) -> None:
    # JSON distinguishes bool from int and int from float for strict contracts.
    if encode(actual) != encode(expected):
        raise ValueError(message)


def _source(row: dict) -> Source:
    item = _load(Source, row, timestamp=_stamp(row["timestamp"]), available_at=_stamp(row["available_at"]))
    identifier(item.event_id, 128)
    for value in item.scope:
        identifier(value)
    if item.timestamp is None or (item.available_at is not None and item.available_at < item.timestamp):
        raise ValueError("Invalid source timestamp or availability")
    return item


def _validate_diagnostics(value: dict, config: DatasetConfig, lineage: dict) -> None:
    from ..feature_schema import WINDOWS
    from ..statistical_comparisons import ABSTENTION_EXPLANATIONS

    base = {"covered_windows", "successes_missing_device", "successes_missing_ip", "mixed_timestamp_stopped_streak"}
    extension = {"hour_missing_reason", "activity_missing_reason", "eligibility_fingerprint"}
    _expect_keys(value, base | extension if config.statistics else base)
    if type(value["mixed_timestamp_stopped_streak"]) is not bool:
        raise ValueError("Invalid tie diagnostic")
    for name in ("successes_missing_device", "successes_missing_ip"):
        if type(value[name]) is not int or not 0 <= value[name] <= lineage["prior_observations"]:
            raise ValueError("Invalid missing identifier count")
    windows = [name for name, window in WINDOWS.items() if lineage["coverage"] == "complete_available"
               or (lineage["coverage_start"] is not None
                   and lineage["timestamp"] - lineage["coverage_start"] >= window)]
    _match(value["covered_windows"], windows, "Inconsistent coverage diagnostic")
    if config.statistics:
        if not FINGERPRINT.fullmatch(value["eligibility_fingerprint"]):
            raise ValueError("Invalid eligibility fingerprint")
        for name in ("hour_missing_reason", "activity_missing_reason"):
            if value[name] is not None and value[name] not in ABSTENTION_EXPLANATIONS:
                raise ValueError("Invalid statistical missingness diagnostic")


def validate_dataset(dataset: dict, *, corpus: Corpus | None = None) -> dict:
    """Check the persisted contract, with optional independent feature replay from source."""
    _expect_keys(dataset, ("manifest", *PARTS))
    manifest = dataset["manifest"]
    if manifest["version"] != DATASET_VERSION:
        raise ValueError("Unsupported dataset schema")
    raw_config = manifest["configuration"]
    config = configuration(json.loads(encode(raw_config)))
    _match(raw_config, asdict(config), "Noncanonical dataset configuration")
    contract = schema(config.statistics)
    _expect_keys(manifest, (*contract, "configuration", "configuration_fingerprints", "corpus",
                            "content_fingerprints", "dataset_fingerprint"))
    _match({key: manifest[key] for key in contract}, contract, "Incompatible schema or ordered feature manifest")
    _match(manifest["configuration_fingerprints"],
           {"feature": FeatureConfig().fingerprint, "profile": config.profile.fingerprint,
            "statistical": config.statistical.fingerprint, "eligibility": digest(asdict(config.eligibility))},
           "Configuration fingerprint mismatch")
    metadata = manifest["corpus"]
    _expect_keys(metadata, ("id", "fingerprint", "generation", "provenance"))
    identifier(metadata["id"])
    if (not FINGERPRINT.fullmatch(metadata["fingerprint"])
            or metadata["provenance"] not in ("controlled_clock", "corrected_lab")
            or type(metadata["generation"]) is not dict):
        raise ValueError("Invalid corpus metadata")
    if config.availability == "controlled_as_available" and metadata["provenance"] != "controlled_clock":
        raise ValueError("Unattested as-available corpus")
    _match(manifest["content_fingerprints"], {key: digest(dataset[key]) for key in PARTS},
           "Artifact content fingerprint mismatch")
    if manifest["dataset_fingerprint"] != digest({key: value for key, value in manifest.items()
                                                  if key != "dataset_fingerprint"}):
        raise ValueError("Dataset fingerprint mismatch")

    raw = json.loads(encode(dataset))
    _expect_keys(raw["source"], ("observations", "targets"))
    observations = list(map(_source, raw["source"]["observations"]))
    order = [(row.timestamp, row.event_id) for row in observations]
    source = {row.event_id: row for row in observations}
    if not order or order != sorted(order) or len(source) != len(order):
        raise ValueError("Invalid canonical source ordering or duplicate IDs")
    if metadata["provenance"] == "controlled_clock" and any(row.available_at is None for row in observations):
        raise ValueError("Missing controlled availability")
    targets = tuple(map(_target, raw["source"]["targets"]))
    target_ids = [target.event_id for target in targets]
    target_set = set(target_ids)
    if target_ids != [key for key in source if key in target_set]:
        raise ValueError("Target ordering, uniqueness or canonical references are invalid")
    labels = tuple(map(_label, raw["labels"]))
    for target, label in zip(targets, labels, strict=True):
        if label.event_id != target.event_id:
            raise ValueError("Labels and targets must use identical ordering")
        stamp = source[target.event_id].timestamp
        if (target.coverage_start is not None and target.coverage_start > stamp
                or label.available_at is not None and label.available_at < stamp):
            raise ValueError("Invalid coverage or annotation datetime")
    membership = partition_targets(source, targets, labels, config)
    _match(raw["membership"], {key: {"partition": part, "exclusion": reason}
                               for key, (part, reason) in membership.items()}, "Invalid chronological membership")
    ids = {part: [key for key, (assigned, _) in membership.items() if assigned == part] for part in PARTITIONS}
    _match(raw["row_order"], ids, "Invalid numerical row ordering")
    matrices = raw["features"]
    _expect_keys(matrices, PARTITIONS)
    if any(type(matrices[part]) is not list or len(matrices[part]) != len(ids[part]) for part in PARTITIONS):
        raise ValueError("Numerical rows do not align with partition membership")
    by_id = {label.event_id: label for label in labels}
    selected, _ = _cohort(ids["train"], by_id, config)
    trained_scopes = {source[ids["train"][index]].scope for index in selected}
    index = ReplayIndex(observations)
    lineage = raw["lineage"]
    _expect_keys(lineage, (key for key, (part, _) in membership.items() if part is not None))
    for target in targets:
        if target.event_id not in lineage:
            continue
        item = source[target.event_id]
        prior = visible_history(index.prior(item, target), item, config)
        expected = evidence_lineage(prior, target, item, config)
        actual = lineage[target.event_id]
        _expect_keys(actual, (*expected, "generalization", "diagnostics"))
        _match({key: actual[key] for key in expected}, expected, "Invalid scoped history lineage or availability")
        _match(actual["generalization"], generalization(item, config, trained_scopes), "Invalid holdout lineage")
        _validate_diagnostics(actual["diagnostics"], config, expected)

    fitted, cohort = prepare(matrices, ids, by_id, config)
    _match(raw["preprocessing"], fitted, "Training preprocessing provenance mismatch")
    for part in PARTITIONS:
        transform_rows(matrices[part], fitted, config)
    _match(raw["quality"], quality(observations, targets, membership, by_id, matrices, lineage, cohort, config),
           "Dataset quality report mismatch")
    if corpus is not None:
        _match(dataset, build(corpus, config, indexed=False), "Dataset differs from canonical corpus reference replay")
    return raw["quality"]
