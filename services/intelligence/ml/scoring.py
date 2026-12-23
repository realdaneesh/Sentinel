"""Continuous offline scores and independent evidence diagnostics."""

from dataclasses import dataclass
from typing import Literal

from ..dataset.artifacts import _match, configuration
from ..dataset.builder import transform_rows
from ..dataset.contract import FeatureValue, identifier
from .contract import SCORE_VERSION
from .training import FittedModel


class ScoringRejected(ValueError):
    """Rejected inputs and unavailable scores have distinct machine-readable statuses."""

    def __init__(self, status: str, reason: str):
        super().__init__(reason)
        self.status = status


@dataclass(frozen=True, slots=True)
class ScoringRow:
    values: list[FeatureValue]
    reference: str | None = None
    prior_observations: int | None = None

    def __post_init__(self) -> None:
        if self.reference is not None:
            identifier(self.reference, 128)
        if self.prior_observations is not None and (
            type(self.prior_observations) is not int or self.prior_observations < 0
        ):
            raise ValueError("Invalid prior observation count")


@dataclass(frozen=True, slots=True)
class Score:
    score_version: str
    experiment_id: str
    model_fingerprint: str
    artifact_fingerprint: str | None
    feature_manifest_id: str
    preprocessing_fingerprint: str
    scoring_stage: str
    reference: str | None
    anomaly_score: float
    raw_estimator_score: float
    evidence: dict
    status: Literal["scored"] = "scored"
    reason: None = None


def score_batch(model: FittedModel, contract: dict, rows: list[ScoringRow]) -> list[Score]:
    import numpy as np

    identity = model.identity
    try:
        _match(contract, identity["input"], "Incompatible scoring stage, availability or ordered feature manifest")
    except (TypeError, ValueError) as error:
        raise ScoringRejected("unsupported_feature_contract", str(error)) from None
    if not rows:
        raise ScoringRejected("invalid_input", "At least one scoring row is required")
    config = configuration(identity["dataset_configuration"])
    fitted = identity["preprocessing"]
    try:
        transformed = transform_rows([row.values for row in rows], fitted, config)
        matrix = np.asarray(transformed, dtype=np.float32)
    except (TypeError, ValueError, OverflowError) as error:
        raise ScoringRejected("invalid_input", str(error)) from None
    if matrix.shape != (len(rows), identity["retained_dimension"]) or not np.isfinite(matrix).all():
        raise ScoringRejected("invalid_input", "Invalid or nonfinite scoring matrix")
    try:
        scores = model.estimator.score_samples(matrix)
    except (ValueError, RuntimeError) as error:
        raise ScoringRejected("model_unavailable", str(error)) from None
    if not np.isfinite(scores).all():
        raise ScoringRejected("model_unavailable", "Model returned a nonfinite score")

    names = [item["name"] for item in contract["feature_manifest"]]
    results = []
    for item, raw in zip(rows, scores, strict=True):
        values = dict(zip(names, item.values, strict=True))
        missing_stats = [name for name in ("observed_hour_mass", "empirical_upper_tail") if values.get(name) is None]
        evidence = {
            "browser_present": bool(values["device_id_available"]), "ip_present": bool(values["ip_address_available"]),
            "browser_baseline_available": bool(values["device_baseline_available"]),
            "ip_baseline_available": bool(values["ip_baseline_available"]),
            "coverage_known": bool(values["coverage_known"]), "prior_observations": item.prior_observations,
            "cold_start": None if item.prior_observations is None else item.prior_observations == 0,
            "statistical_measurements": ("unselected" if not config.statistics else
                                         "unavailable" if len(missing_stats) == 2 else
                                         "partial" if missing_stats else "available"),
            "missing_measurements": [name for name, value in values.items() if value is None],
        }
        results.append(Score(SCORE_VERSION, identity["experiment_id"], identity["model_fingerprint"],
                             model.artifact_fingerprint, contract["feature_manifest_id"],
                             identity["preprocessing_fingerprint"], contract["scoring_stage"], item.reference,
                             -float(raw), float(raw), evidence))
    return results


def score_one(model: FittedModel, contract: dict, row: ScoringRow) -> Score:
    return score_batch(model, contract, [row])[0]
