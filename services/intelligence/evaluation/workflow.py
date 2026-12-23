"""Separate validation calibration and independently approved test execution."""

from time import perf_counter

from ..dataset.artifacts import _expect_keys, _match, configuration
from ..dataset.builder import transform_rows
from ..dataset.contract import columns, digest
from .challenges import IDENTICAL_PAIR, challenge_corpus
from .metrics import calibrate, decisions
from .protocol import (
    MIN_USEFUL_VALIDATION_RECALL, MODELS, OBJECTIVES, PLAN_VERSION, POINTS, REPORT_VERSION,
    input_identity, methodology,
)
from .replay import Replay, evaluate_challenge, evaluate_partition
from .reporting import build_report, row_labels


def _selection(thresholds, models):
    candidates = {}
    for name in ("A", "B"):
        values = thresholds["security"][name]["fpr_05"]["validation"]
        candidates[name] = (values["overall_recall"] or 0.0, -(values["overall_fpr"] or 0.0),
                            values["precision"] or 0.0, values["coverage"] or 0.0,
                            -models[name].identity["retained_dimension"])
    winner = max(candidates, key=candidates.get)
    return {"objective": "security", "point": "fpr_05", "validation_candidate": winner,
            "recommended_for_further_evaluation": winner if candidates[winner][0] >= MIN_USEFUL_VALIDATION_RECALL else None,
            "validation_recall_floor": MIN_USEFUL_VALIDATION_RECALL, "candidate_ordering_values": candidates}


def _freeze(data: dict) -> dict:
    return data | {"fingerprint": digest(data)}


def calibrate_validation(dataset, corpus, models, environment, *, timings=None) -> tuple[dict, dict]:
    replay = Replay(corpus, configuration(dataset["manifest"]["configuration"]))
    rows = evaluate_partition(dataset, replay, models, "validation", timings=timings)
    start = perf_counter()
    thresholds = {objective: {key: calibrate(row_labels(rows, objective), [row.scores[key] for row in rows])
                              for key in MODELS} for objective in OBJECTIVES}
    plan = _freeze({"version": PLAN_VERSION, "input": input_identity(dataset, models, environment),
                    "protocol": methodology(), "thresholds": thresholds,
                    "challenge_fingerprint": digest(challenge_corpus().content()),
                    "selection": _selection(thresholds, models)})
    if timings is not None:
        timings["threshold_calibration"] = perf_counter() - start
    report = _freeze({"version": REPORT_VERSION, "partition": "validation", "plan_fingerprint": plan["fingerprint"],
                      "input": plan["input"],
                      "result": build_report(rows, thresholds, replay.episode_onsets(rows), timelines=timings)})
    return plan, report


def verify_plan(plan, approved, dataset, models, environment):
    _expect_keys(plan, ("version", "input", "protocol", "thresholds", "challenge_fingerprint", "selection",
                        "fingerprint"))
    if (plan["version"] != PLAN_VERSION or plan["fingerprint"] != approved
            or digest({key: val for key, val in plan.items() if key != "fingerprint"}) != approved):
        raise ValueError("Evaluation plan differs from the frozen approved fingerprint")
    _match(plan["input"], input_identity(dataset, models, environment), "Evaluation inputs differ from the frozen plan")
    _match(plan["protocol"], methodology(), "The implemented protocol differs from the frozen plan")
    _match(plan["challenge_fingerprint"], digest(challenge_corpus().content()), "Challenge corpus differs from plan")
    _expect_keys(plan["thresholds"], OBJECTIVES)
    for variants in plan["thresholds"].values():
        _expect_keys(variants, MODELS)
        for points in variants.values():
            _expect_keys(points, POINTS)
            for name, value in points.items():
                _expect_keys(value, ("threshold", "fpr_budget_percent", "allowed_fp", "no_positive_detection",
                                     "validation", "threshold_fingerprint"))
                _match(value["fpr_budget_percent"], POINTS[name], "Threshold policy differs from plan")
                _match(value["threshold_fingerprint"], digest({key: val for key, val in value.items()
                                                               if key != "threshold_fingerprint"}),
                       "Threshold fingerprint differs from plan")
    _match(plan["selection"], _selection(plan["thresholds"], models), "Selection differs from the frozen policy")


def run_test(plan, approved, dataset, corpus, models, environment, *, timings=None) -> dict:
    verify_plan(plan, approved, dataset, models, environment)
    replay = Replay(corpus, configuration(dataset["manifest"]["configuration"]))
    rows = evaluate_partition(dataset, replay, models, "test", timings=timings)
    report = build_report(rows, plan["thresholds"], replay.episode_onsets(rows), timelines=timings)
    if report["membership_fingerprint"] != plan["input"]["membership_fingerprints"]["test"]:
        raise ValueError("Unexpected test membership")
    return _freeze({"version": REPORT_VERSION, "partition": "test", "plan_fingerprint": approved,
                    "input": plan["input"], "result": report})


def run_challenge(plan, approved, dataset, models, environment, *, timings=None) -> dict:
    verify_plan(plan, approved, dataset, models, environment)
    start = perf_counter()
    corpus = challenge_corpus()
    if timings is not None:
        timings["challenge_generation"] = perf_counter() - start
    rows, onsets = evaluate_challenge(corpus, dataset, models)
    result = build_report(rows, plan["thresholds"], onsets)
    result["challenge_fingerprint"] = plan["challenge_fingerprint"]
    result["cold_history"] = build_report([row for row in rows if row.key.startswith("cold-")],
                                          plan["thresholds"], onsets)
    result["telemetry"] = build_report([row for row in rows if row.key.startswith("telemetry-")],
                                       plan["thresholds"], onsets)
    candidates = {row.key: row for row in rows}
    left, right = (candidates[key] for key in IDENTICAL_PAIR)
    checks = {}
    names = [col.name for col in columns(True)]
    for key, model in models.items():
        identity = model.identity
        config = configuration(identity["dataset_configuration"])
        indexes = [names.index(col["name"]) for col in identity["input"]["feature_manifest"]]
        vectors = transform_rows([[row.values[index] for index in indexes] for row in (left, right)],
                                 identity["preprocessing"], config)
        checks[key] = {"same_transformed": vectors[0] == vectors[1], "same_score": left.scores[key] == right.scores[key],
                       "same_decisions": all(len(set(decisions(
                           [left.scores[key], right.scores[key]], point["threshold"],
                       ))) == 1 for obj in OBJECTIVES for point in plan["thresholds"][obj][key].values())}
    result["identical_evidence"] = {"security_labels": row_labels([left, right], "security"), "models": checks}
    return _freeze({"version": REPORT_VERSION, "partition": "challenge", "plan_fingerprint": approved,
                    "input": plan["input"], "result": result})
