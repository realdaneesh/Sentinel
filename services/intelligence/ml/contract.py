"""Versioned experiment and score inputs. Optional dependencies load on demand."""

from dataclasses import asdict, dataclass
from importlib.metadata import PackageNotFoundError, version
import platform
from typing import Literal

from ..dataset.artifacts import configuration
from ..dataset.contract import DATASET_VERSION, columns, digest, schema as dataset_schema
from ..feature_schema import FeatureConfig

MODEL_VERSION = "authentication_isolation_forest_v1"
SCORE_VERSION = "authentication_ml_score_v1"
ALGORITHM = "sklearn.ensemble.IsolationForest"
DEVELOPMENT_DATASET = "3d2e080053de47d11094bab97f9c680e6777081fcf39fba66086b3a607b44211"
DEPENDENCIES = (
    "numpy", "scipy", "scikit-learn", "skops", "joblib", "threadpoolctl", "narwhals",
    "cloudpickle", "packaging", "prettytable", "wcwidth",
)
VERIFIED_CORE = {"numpy": "2.5.5", "scipy": "1.18.1", "scikit-learn": "1.10.0", "skops": "0.16.0"}


@dataclass(frozen=True, slots=True)
class Experiment:
    variant: Literal["base", "extended"] = "base"
    cohort: Literal["normal_only", "all_training"] = "normal_only"
    seed: int = 42

    def __post_init__(self) -> None:
        if self.variant not in ("base", "extended") or self.cohort not in ("normal_only", "all_training"):
            raise ValueError("Unsupported feature variant or cohort")
        if type(self.seed) is not int or not 0 <= self.seed < 2**32:
            raise ValueError("Seed must be an integer between 0 and 2**32 - 1")

    @property
    def statistics(self) -> bool:
        return self.variant == "extended"

    @property
    def estimator(self) -> dict:
        return {"n_estimators": 200, "max_samples": "auto", "contamination": "auto",
                "max_features": 1.0, "bootstrap": False, "random_state": self.seed, "n_jobs": 1,
                "verbose": 0, "warm_start": False}


def runtime() -> dict:
    try:
        packages = {name: version(name) for name in DEPENDENCIES}
    except PackageNotFoundError:
        raise RuntimeError("Install optional ML dependencies from requirements-ml.txt") from None
    if (platform.python_implementation() != "CPython" or platform.python_version_tuple()[:2] != ("3", "14")
            or any(packages[name] != expected for name, expected in VERIFIED_CORE.items())):
        raise RuntimeError("Unsupported ML runtime. Use CPython 3.14 and requirements-ml.txt")
    return {"python": platform.python_version(), "implementation": platform.python_implementation(),
            "system": platform.system(), "machine": platform.machine(), "packages": packages}


def feature_contract(config: dict) -> dict:
    model_config = configuration(config)
    manifest = [asdict(item) for item in columns(model_config.statistics)]
    return {
        "dataset_version": DATASET_VERSION, "scoring_stage": "post_authentication",
        "availability": model_config.availability, "sources": dataset_schema(model_config.statistics)["sources"],
        "configuration_fingerprints": {"feature": FeatureConfig().fingerprint,
                                       "profile": model_config.profile.fingerprint,
                                       "statistical": model_config.statistical.fingerprint,
                                       "eligibility": digest(asdict(model_config.eligibility))},
        "feature_manifest": manifest,
        "feature_manifest_id": digest(manifest),
    }


def schema() -> dict:
    return {"model_version": MODEL_VERSION, "score_version": SCORE_VERSION, "algorithm": ALGORITHM,
            "score_orientation": "anomaly_score = -score_samples", "serialization": "skops",
            "experiments": {variant: {"options": asdict(Experiment(variant)),
                                      "estimator": Experiment(variant).estimator,
                                      "raw_columns": [asdict(col) for col in columns(variant == "extended")]}
                            for variant in ("base", "extended")}}
