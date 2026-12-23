"""Validated training data projection, fitted preprocessing and Isolation Forest."""

from dataclasses import asdict, dataclass, replace
import json
from pathlib import Path
from time import perf_counter
from typing import TYPE_CHECKING

from ..dataset.artifacts import _label, configuration, read_corpus, read_dataset, validate_dataset
from ..dataset.builder import _cohort, fit_preprocessing, transform_rows
from ..dataset.contract import Corpus, columns, digest, encode
from .contract import ALGORITHM, MODEL_VERSION, Experiment, feature_contract, runtime

if TYPE_CHECKING:
    from sklearn.ensemble import IsolationForest


@dataclass(frozen=True, slots=True)
class TrainingInputs:
    references: tuple[str, ...]
    rows: list[list]
    metadata: dict


def load_dataset(path: Path, *, corpus: Path | None = None, expected: str | None = None) -> dict:
    dataset = read_dataset(path)
    validate_dataset(dataset, corpus=read_corpus(corpus) if corpus is not None else None)
    if expected is not None and dataset["manifest"]["dataset_fingerprint"] != expected:
        raise ValueError("Dataset fingerprint differs from the expected experiment dataset")
    return dataset


def prepare_training(dataset: dict, experiment: Experiment, *, corpus: Corpus | None = None) -> TrainingInputs:
    """Public preparation always validates the complete dataset first."""
    validate_dataset(dataset, corpus=corpus)
    return _prepare_validated(dataset, experiment)


def _prepare_validated(dataset: dict, experiment: Experiment, *, limit: int | None = None) -> TrainingInputs:
    manifest = dataset["manifest"]
    original = configuration(json.loads(encode(manifest["configuration"])))
    if experiment.statistics and not original.statistics:
        raise ValueError("Dataset lacks required statistical measurements")
    config = replace(original, statistics=experiment.statistics, cohort=experiment.cohort)
    names = [item["name"] for item in manifest["columns"]]
    positions = [names.index(col.name) for col in columns(config.statistics)]
    train_ids = dataset["row_order"]["train"]
    id_set = set(train_ids)
    labels = {row["event_id"]: _label(json.loads(encode(row))) for row in dataset["labels"]
              if row["event_id"] in id_set}
    indices, cohort = _cohort(train_ids, labels, config)
    if limit is not None:
        # Benchmark only. Sample across the ordered fitting cohort without changing evaluation membership.
        if type(limit) is not int or not 1 <= limit <= len(indices):
            raise ValueError("Invalid benchmark training size")
        indices = [indices[index * len(indices) // limit] for index in range(limit)]
        selected, cohort = _cohort([train_ids[index] for index in indices], labels, config)
        if len(selected) != limit:
            raise ValueError("Benchmark selected an incompatible cohort")
    references = tuple(train_ids[index] for index in indices)
    if not references:
        raise ValueError("Empty training cohort")
    rows = [[dataset["features"]["train"][index][position] for position in positions] for index in indices]
    config_data = json.loads(encode(asdict(config)))
    if config == original and limit is None:
        fitted = dataset["preprocessing"]  # Already independently refitted and verified by the validator.
    else:
        fitted = fit_preprocessing(rows, list(references), config)
    if not fitted["output_columns"]:
        raise ValueError("Training preprocessing retained zero features")
    metadata = {
        "version": MODEL_VERSION, "algorithm": ALGORITHM, "experiment": asdict(experiment),
        "estimator_parameters": experiment.estimator,
        "dataset_fingerprint": manifest["dataset_fingerprint"],
        "corpus_fingerprint": manifest["corpus"]["fingerprint"],
        "dataset_configuration": config_data, "input": feature_contract(config_data),
        "training_cohort": cohort, "training_reference_fingerprint": digest(references),
        "raw_dimension": len(positions), "retained_dimension": len(fitted["output_columns"]),
        "preprocessing": fitted, "preprocessing_fingerprint": digest(fitted),
    }
    return TrainingInputs(references, rows, json.loads(encode(metadata)))


@dataclass(frozen=True, slots=True)
class FittedModel:
    estimator: "IsolationForest"
    identity: dict
    diagnostics: dict
    artifact_fingerprint: str | None = None


def resolved(estimator: "IsolationForest") -> dict:
    return {"estimators": len(estimator.estimators_), "samples_per_tree": estimator.max_samples_,
            "input_features": estimator.n_features_in_, "offset": float(estimator.offset_)}


def state_digest(estimator: "IsolationForest") -> str:
    """Fingerprint logical tree state separately from noncanonical archive bytes."""
    trees = []
    for model, features in zip(estimator.estimators_, estimator.estimators_features_, strict=True):
        tree = model.tree_
        trees.append({"features": features.tolist(),
                      **{name: getattr(tree, name).tolist() for name in (
                          "children_left", "children_right", "feature", "threshold", "n_node_samples",
                      )}})
    return digest({"parameters": estimator.get_params(), "resolved": resolved(estimator), "trees": trees,
                   "decision_path_lengths": [item.tolist() for item in estimator._decision_path_lengths],
                   "average_path_lengths": [item.tolist() for item in estimator._average_path_length_per_tree]})


def fit(inputs: TrainingInputs, *, timings: dict | None = None) -> FittedModel:
    environment = runtime()
    import numpy as np
    from sklearn.ensemble import IsolationForest

    transform_start = perf_counter()
    config = configuration(inputs.metadata["dataset_configuration"])
    matrix = np.asarray(transform_rows(inputs.rows, inputs.metadata["preprocessing"], config), dtype=np.float32)
    if (not matrix.size or matrix.shape[1] != inputs.metadata["retained_dimension"]
            or not np.isfinite(matrix).all()):
        raise ValueError("Invalid or nonfinite training matrix")
    estimator = IsolationForest(**inputs.metadata["estimator_parameters"])
    start = perf_counter()
    if timings is not None:
        timings["transform"] = start - transform_start
    estimator.fit(matrix)
    fit_seconds = perf_counter() - start
    scores = -estimator.score_samples(matrix)
    if not np.isfinite(scores).all():
        raise ValueError("Nonfinite training scores")
    identity = inputs.metadata | {"environment": environment, "resolved": resolved(estimator)}
    identity["experiment_id"] = digest(identity)
    identity["model_fingerprint"] = state_digest(estimator)
    diagnostics = {
        "fit_seconds": fit_seconds, "training_rows": len(inputs.references), "nonfinite_scores": 0,
        "minimum": float(scores.min()), "maximum": float(scores.max()), "median": float(np.median(scores)),
        "quantiles": dict(zip(("p05", "p25", "p75", "p95"), np.quantile(scores, (.05, .25, .75, .95)).tolist())),
        "dropped_columns": {col["name"]: col["disposition"] for col in inputs.metadata["preprocessing"]["columns"]
                            if col["disposition"] != "retain"},
    }
    return FittedModel(estimator, identity, diagnostics)
