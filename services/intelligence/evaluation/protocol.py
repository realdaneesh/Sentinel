"""Frozen Task 011C identities, populations and comparison policy."""

from dataclasses import dataclass
from pathlib import Path

from ...detection.risk_scoring import DEFAULT_WEIGHTS, SCORER_VERSION
from ...detection.rules import FAILURE_THRESHOLD, WINDOW
from ..dataset.artifacts import read_corpus
from ..dataset.contract import digest
from ..ml.artifacts import load_model
from ..ml.contract import DEVELOPMENT_DATASET, runtime
from ..ml.training import load_dataset
from ..profile_eligibility import POLICY_VERSION
from ..statistical_schema import StatisticalConfig

PLAN_VERSION = "authentication_ml_evaluation_plan_v1"
REPORT_VERSION = "authentication_ml_evaluation_v1"
OBJECTIVES = ("behaviour", "security")
POINTS = {"fpr_01": 1, "fpr_05": 5, "fpr_10": 10, "max_f1": None}
BEHAVIOUR_POSITIVE = (
    "unusual_hour", "unexpected_browser", "unexpected_ip", "high_frequency", "failed_burst", "combined",
    "cold_failure_episode", "cold_security_deviation",
)
BEHAVIOUR_NEGATIVE = (
    "routine", "legitimate_incorrect_password", "cold_ordinary", "cold_limited_success",
    "cold_limited_failure", "cold_missing_browser", "cold_missing_ip", "challenge_routine",
    "missing_browser", "missing_ip", "missing_both", "unsupported_baselines", "coverage_unknown",
)
BOOTSTRAP_SEED = 1103
BOOTSTRAP_REPETITIONS = 300
CHALLENGE_SEED = 110301
MIN_USEFUL_VALIDATION_RECALL = 0.10
RULE_MIN_HISTORY = 1
RULE_NAMES = ("failed_login_burst", "unfamiliar_device", "unfamiliar_ip", "any_rule",
              "risk_medium", "risk_high", "risk_critical")
STAT_NAMES = ("stat_hour", "stat_frequency", "any_stat")
RANK_NAMES = ("risk_score", "stat_hour", "stat_frequency", "A", "B", "C")
SLICES = ("established_seen", "held_out_account", "held_out_namespace", "cold_start",
          "missing_browser", "missing_ip", "missing_both", "stat_available", "stat_unavailable",
          "familiar", "unfamiliar", "legitimate_change", "security_scenario", "compromise_mimic")


@dataclass(frozen=True, slots=True)
class FrozenModel:
    name: str
    experiment_id: str
    forest: str
    approval: str
    rows: int
    dimensions: tuple[int, int]


MODELS = {
    "A": FrozenModel("011b-base", "50252fa6b18f55b1f81b7963821040bc7c63c1930f4c8b9b978761292227e64d",
                     "e8babc6780a73be763704c77b9b7db0fb0330a6263fa49dda98ac1dbae121803",
                     "662982775a87e1ba8861b86b2056689c7c5dbe5498f5b7d42635c0c21d050af4", 1599, (28, 25)),
    "B": FrozenModel("011b-extended", "618e6d3ecd89b256edcde9cf1887322e0c379aaf41485da31768276bbb25e099",
                     "e1c31b3bb07572302b622cd872055e4809c6b32943130b3ab07925e828472d2a",
                     "9a79fa41548359316989109ae9fdb5545ecf089d840266cbbd1751d09c4c3139", 1599, (33, 30)),
    "C": FrozenModel("011b-contamination", "f221dd2c0bef2819d54e49ba797403b935495c4b7252f8b364fa1028039d29e3",
                     "0d5d664530efbe54ef5000e4ee902b5f2e6f15b6e2f72ef8eaf25c2ea0a9ec79",
                     "54dcc5f0e0ee76121de42f7398fdbee153f45aed2018711eae40c6c283e6047a", 1991, (33, 30)),
}


def objective_label(annotation: dict, objective: str) -> bool | None:
    category, scenario = annotation["category"], annotation["scenario"]
    if objective not in OBJECTIVES:
        raise ValueError("Unsupported evaluation objective")
    if category == "unknown":
        return None
    if objective == "security":
        return True if category == "security_scenario" else False if category == "normal" else None
    if category in ("behavioural_deviation", "security_scenario") and scenario in BEHAVIOUR_POSITIVE:
        return True
    if category == "normal" and scenario in BEHAVIOUR_NEGATIVE:
        return False
    return None


def methodology() -> dict:
    return {
        "version": "sentinel_011c_protocol_v1", "objectives": OBJECTIVES,
        "behaviour_positive_scenarios": BEHAVIOUR_POSITIVE, "behaviour_negative_scenarios": BEHAVIOUR_NEGATIVE,
        "security_labels": {"security_scenario": True, "normal": False, "other": None},
        "thresholds": POINTS, "comparison": "score >= threshold; null threshold flags none",
        "constraint_order": "highest recall, fewest false positives, highest threshold",
        "f1_order": "highest F1, highest recall, fewest false positives, highest threshold",
        "selection": {"models": ["A", "B"], "objective": "security", "point": "fpr_05",
                      "minimum_recall": MIN_USEFUL_VALIDATION_RECALL,
                      "order": ["recall", "lower_fpr", "precision", "coverage", "fewer_features"]},
        "baselines": {"rule_names": RULE_NAMES, "burst_count": FAILURE_THRESHOLD,
                      "burst_seconds": int(WINDOW.total_seconds()), "novelty_min_history": RULE_MIN_HISTORY,
                      "weights": dict(DEFAULT_WEIGHTS), "scorer": SCORER_VERSION, "risk_boundaries": [25, 50, 75],
                      "statistics": STAT_NAMES, "statistics_configuration": StatisticalConfig().fingerprint,
                      "eligibility_version": POLICY_VERSION},
        "abstention": "native conditional metrics; operational denominators include eligible abstentions",
        "common_population": "both statistical components applicable",
        "rankings": RANK_NAMES, "metrics": "confusion, conditional and operational rates, ROC, AP, Wilson 95%",
        "slices": SLICES, "bootstrap": {"unit": "scoped_account", "seed": BOOTSTRAP_SEED,
                                        "repetitions": BOOTSTRAP_REPETITIONS, "interval": "percentile_95"},
        "challenge": {"schema": "canonical_evidence_challenges_v1", "seed": CHALLENGE_SEED},
        "error_examples": "first two chronological rows per outcome and disagreement group",
    }


def verify_inputs(dataset_path: Path, corpus_path: Path, *, models_root: Path = Path("ml-models"),
                  timings: dict | None = None):
    from time import perf_counter

    started = perf_counter()
    dataset = load_dataset(dataset_path, expected=DEVELOPMENT_DATASET)
    corpus = read_corpus(corpus_path)
    manifest = dataset["manifest"]
    config = manifest["configuration"]
    if (digest(corpus.content()) != manifest["corpus"]["fingerprint"]
            or len(corpus.observations) != 5547
            or dataset["quality"]["partition_sizes"] != {"train": 1991, "validation": 711, "test": 714}
            or config["train_end"] != "2026-03-01T17:11:01+00:00"
            or config["validation_end"] != "2026-03-11T14:02:01.250000+00:00"
            or config["held_accounts"] != [["fictional-ns-0", "fictional-account-0"]]
            or config["held_namespaces"] != ["fictional-ns-2"]):
        raise ValueError("Frozen dataset or canonical corpus differs from the Task 011A baseline")
    environment = runtime()
    loaded_at = perf_counter()
    models = {}
    for key, frozen in MODELS.items():
        model = load_model(frozen.name, frozen.approval, root=models_root, validated_dataset=dataset)
        identity = model.identity
        if (identity["experiment_id"] != frozen.experiment_id or identity["model_fingerprint"] != frozen.forest
                or identity["preprocessing"]["training_rows"] != frozen.rows
                or (identity["raw_dimension"], identity["retained_dimension"]) != frozen.dimensions):
            raise ValueError(f"Unexpected frozen model identity for {key}")
        models[key] = model
    if timings is not None:
        timings.update(dataset_validation=loaded_at - started, model_loading=perf_counter() - loaded_at)
    return dataset, corpus, models, environment


def input_identity(dataset: dict, models: dict, environment: dict) -> dict:
    return {"dataset_fingerprint": dataset["manifest"]["dataset_fingerprint"],
            "dataset_configuration": dataset["manifest"]["configuration"],
            "membership_fingerprints": {part: digest(dataset["row_order"][part])
                                        for part in ("validation", "test")},
            "models": {key: {"experiment_id": model.identity["experiment_id"],
                             "model_fingerprint": model.identity["model_fingerprint"],
                             "artifact_fingerprint": model.artifact_fingerprint,
                             "feature_manifest_id": model.identity["input"]["feature_manifest_id"],
                             "preprocessing_fingerprint": model.identity["preprocessing_fingerprint"]}
                       for key, model in models.items()}, "environment": environment}
