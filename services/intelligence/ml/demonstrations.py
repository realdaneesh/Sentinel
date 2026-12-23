"""Expected versus observed checks for offline model behaviour."""

from copy import deepcopy
from dataclasses import replace
from math import isfinite
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from ..dataset.__main__ import _default_boundaries
from ..dataset.builder import build
from ..dataset.contract import DatasetConfig, columns
from ..dataset.corpus import generate
from ..dataset.demonstrations import fixture, row
from .artifacts import ROOT, load_model, write_model
from .contract import Experiment
from .scoring import ScoringRow, score_batch, score_one
from .training import fit, prepare_training


def _result(expected, actual):
    return {"expected": expected, "actual": actual, "passed": expected == actual}


def _reject(action, expected: str) -> bool:
    try:
        action()
    except ValueError as error:
        return expected in str(error)
    return False


def _non_ml() -> bool:
    for module in ("services.intelligence", "services.intelligence.dataset", "services.intelligence.ml"):
        result = subprocess.run([sys.executable, "-S", "-m", module, "schema"], capture_output=True,
                                text=True, timeout=20)
        if result.returncode != 0 or not result.stdout:
            return False
    return True


def _portal(inputs) -> dict:
    from demo_apps.employee_portal.verify_telemetry import Lab
    from ..dataset.portal import _evidence

    lab = Lab("011b-model")
    try:
        lab.setup()
        with lab.client() as known, lab.client() as fresh:
            for client, success in [(known, True), *((known, False),) * 5, (fresh, True)]:
                lab.http_login(client, "riley.demo", success=success)
                lab.delivery(lab.payload())
        lab.stop("worker")
        lab.stop("portal")
        lab.stop("sentinel")
        before = _evidence(lab)
        model = fit(inputs)
        scores = score_batch(model, model.identity["input"], [ScoringRow(value) for value in inputs.rows[:4]])
        return _result(
            {"unchanged": True, "persisted_counts": [7, 1, 1], "linked_evidence_present": True,
             "all_scored": True},
            {"unchanged": _evidence(lab) == before, "persisted_counts": [len(records) for records in before[:3]],
             "linked_evidence_present": bool(before[3]), "all_scored": all(item.status == "scored" for item in scores)},
        )
    finally:
        lab.close()


def demonstrate(*, portal: bool = False) -> dict:
    corpus = generate()
    dataset_config = DatasetConfig(*_default_boundaries(corpus))
    dataset = build(corpus, dataset_config)
    base = prepare_training(dataset, Experiment())
    extended = prepare_training(dataset, Experiment("extended"))
    contaminated = prepare_training(dataset, Experiment("extended", "all_training"))
    first, second, contamination = map(fit, (base, extended, contaminated))
    repeated = fit(base)
    contract = first.identity["input"]
    ex_contract = second.identity["input"]
    rows = [ScoringRow(values) for values in base.rows[:6]]
    single = score_one(first, contract, rows[0])
    batch = score_batch(first, contract, rows)

    ROOT.mkdir(exist_ok=True)
    if ROOT.is_symlink() or ROOT.is_junction():
        raise ValueError("Demo root cannot be redirected")
    with TemporaryDirectory(prefix="demo-", dir=ROOT) as name:
        root = Path(name)
        receipt = write_model("roundtrip", first, root=root)
        loaded = load_model("roundtrip", receipt["artifact_fingerprint"], root=root, training=base)
        reloaded = score_batch(loaded, contract, rows)
        with (root / "roundtrip/forest.skops").open("ab") as stream:
            stream.write(b"corruption probe")
        corrupt = _reject(lambda: load_model("roundtrip", receipt["artifact_fingerprint"], root=root),
                          "integrity mismatch")

    smoke_corpus, smoke_config = fixture()
    smoke = build(smoke_corpus, smoke_config)
    controlled = {key: ScoringRow(row(smoke, key), key, smoke["lineage"][key]["prior_observations"])
                  for key in ("cold", "missing", "established", "mimic")}
    cold, missing, normal, mimic = score_batch(second, ex_contract, list(controlled.values()))
    labels = {label["event_id"]: label["category"] for label in smoke["labels"]}
    scoped = prepare_training(smoke, Experiment("extended"))
    evaluation_ids = set(dataset["row_order"]["validation"]) | set(dataset["row_order"]["test"])
    altered = replace(corpus, observations=tuple(
        replace(item, event=replace(item.event, device_id=None if item.event.device_id else "fictional-replacement"))
        if item.event.event_id in evaluation_ids else item for item in corpus.observations
    ))
    modified = build(altered, dataset_config)
    altered_inputs = prepare_training(modified, Experiment())
    altered_model = fit(altered_inputs)
    wrong_contract = deepcopy(contract)
    wrong_contract["feature_manifest"].reverse()
    bad = ScoringRow([True, *rows[0].values[1:]])
    results = {
        "A_base_training": _result([28, 200], [first.identity["raw_dimension"], first.identity["resolved"]["estimators"]]),
        "B_extended_training": _result([33, 200], [second.identity["raw_dimension"], second.identity["resolved"]["estimators"]]),
        "C_normal_only": _result([True, {"normal": 236}], [base.references == extended.references,
                                                          base.metadata["training_cohort"]["included_categories_at_cutoff"]]),
        "D_contamination": _result([True, True, True], [len(contaminated.rows) > len(extended.rows),
                                   contamination.identity["experiment_id"] != second.identity["experiment_id"],
                                   contaminated.metadata["training_cohort"]["known_security_contamination_at_cutoff"] > 0]),
        "E_feature_order": _result([col.name for col in columns(True)],
                                   [col["name"] for col in ex_contract["feature_manifest"]]),
        "F_finite_score": _result(True, isfinite(single.anomaly_score) and single.anomaly_score == -single.raw_estimator_score),
        "G_single_batch": _result(single.anomaly_score, batch[0].anomaly_score),
        "H_reproducibility": _result([True, True], [first.identity == repeated.identity,
                                     batch == score_batch(repeated, contract, rows)]),
        "I_serialization": _result([s.anomaly_score for s in batch], [s.anomaly_score for s in reloaded]),
        "J_corruption_rejected": _result(True, corrupt),
        "K_order_mismatch_rejected": _result(True, _reject(lambda: score_batch(first, wrong_contract, rows), "ordered")),
        "L_invalid_values_rejected": _result(True, _reject(lambda: score_one(first, contract, bad), "numerical type")),
        "M_absent_telemetry": _result([False, False, "scored"], [missing.evidence["browser_present"],
                                      missing.evidence["ip_present"], missing.status]),
        "N_cold_start": _result([True, "unavailable", "scored"], [cold.evidence["cold_start"],
                                cold.evidence["statistical_measurements"], cold.status]),
        "O_identical_evidence": _result(["normal", "security_scenario", True],
                                        [labels["established"], labels["mimic"], normal.anomaly_score == mimic.anomaly_score]),
        "P_preprocessing_independent": _result([True, True], [dataset["features"]["test"] != modified["features"]["test"],
                                                base.metadata["preprocessing"] == altered_inputs.metadata["preprocessing"]]),
        "Q_fit_independent": _result(first.identity["model_fingerprint"], altered_model.identity["model_fingerprint"]),
        "R_held_out_scope": _result([False, 1, "held_out_account", 0],
                                    ["held-history" in scoped.references, smoke["lineage"]["held-target"]["prior_observations"],
                                     smoke["lineage"]["held-target"]["generalization"],
                                     smoke["lineage"]["other-scope"]["prior_observations"]]),
        "S_non_ml_commands": _result(True, _non_ml()),
    }
    if portal:
        results["T_offline_preserves_detection"] = _portal(extended)
    return results
