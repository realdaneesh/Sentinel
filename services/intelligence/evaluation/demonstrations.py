"""Expected and actual outcomes for the frozen evaluation workflow."""

from copy import deepcopy
from dataclasses import replace
import subprocess
import sys

from ..dataset.artifacts import configuration
from ..dataset.contract import digest
from ..history_context import AuthenticationEvent
from ..ml.artifacts import load_model
from .challenges import challenge_corpus
from .metrics import calibrate, decisions, metrics
from .protocol import MODELS, objective_label
from .replay import Replay, deterministic, evaluate_challenge
from .workflow import calibrate_validation, run_challenge, verify_plan


def _result(expected, actual):
    return {"expected": expected, "actual": actual, "passed": expected == actual}


def _reject(operation, message):
    try:
        operation()
    except ValueError as error:
        return message in str(error)
    return False


def _parity():
    from backend.models.event import LoginEvent
    from backend.services.detection_adapter import _result as live_result

    records = challenge_corpus().observations
    known = [item.event for item in records if item.event.account_id == "new-episode"]
    instant = known[-1].timestamp
    event = AuthenticationEvent("parity-target", "fictional-challenge", "new-episode", instant, "LOGIN_SUCCESS",
                                "fictional-fresh", "198.51.100.9")
    history = [replace(event, event_id="known-browser", timestamp=known[0].timestamp,
                       device_id="fictional-familiar", ip_address="192.0.2.8"), *known[:-1]]
    peers = [known[-1]]

    def projected(item):
        return LoginEvent(event_id=item.event_id, user_id=item.account_id, timestamp=item.timestamp,
                          event_type=item.event_type, device_id=item.device_id, ip_address=item.ip_address)

    target = projected(event)
    live = live_result(target, [target, *map(projected, [*history, *peers])])
    replay = deterministic(event, history, peers)
    return live["risk_score"], replay["risk_score"], live["severity"], replay["risk_high"]


def _portal(dataset, models):
    from demo_apps.employee_portal.verify_telemetry import Lab
    from ..dataset.portal import _evidence

    lab = Lab("011c-evaluation")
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
        rows, _ = evaluate_challenge(challenge_corpus(), dataset, models)
        return [before == _evidence(lab), [len(item) for item in before[:3]], bool(before[3]), len(rows)]
    finally:
        lab.close()


def demonstrate(plan, approved, dataset, corpus, models, environment, *, portal=False):
    verify_plan(plan, approved, dataset, models, environment)
    challenge = run_challenge(plan, approved, dataset, models, environment)
    content = challenge["result"]
    security = content["objectives"]["security"]
    population = content["rows"]
    labels = [True, True, False, False, None]
    sample = metrics(labels, [True, False, True, False, True])
    bounds = calibrate([True, False, True, False], [.9, .9, .8, .1])
    changed = deepcopy(plan)
    changed["thresholds"]["security"]["A"]["fpr_05"]["threshold"] = 0.0
    frozen = calibrate_validation(dataset, corpus, models, environment)[0]
    # Guard against inspecting test scores even in an in-memory verification probe.
    changed_data = dict(dataset, features=dict(dataset["features"], test=object()))
    isolated = calibrate_validation(changed_data, corpus, models, environment)[0]
    annotations = [{"category": "security_scenario", "scenario": "compromise_mimic"},
                   {"category": "behavioural_deviation", "scenario": "failed_burst"}]
    first = MODELS["A"]
    no_site = subprocess.run([sys.executable, "-S", "-m", "services.intelligence.evaluation", "schema"],
                             capture_output=True, text=True, timeout=30)
    scoped = Replay(corpus, configuration(dataset["manifest"]["configuration"]))
    holdouts = [value for value in dataset["lineage"].values()
                if value["generalization"] in ("held_out_account", "held_out_namespace")]
    other = challenge_corpus()
    challenge_replay = Replay(other, configuration(dataset["manifest"]["configuration"]))
    target = challenge_replay.sources["cold-identical-normal"]
    snapshot = challenge_replay.snapshot("cold-identical-normal")[3]
    burst_episode = security["episodes"]["failed_login_burst"]
    from ..ml.scoring import score_one, ScoringRow

    model = models["B"]
    first_row = dataset["features"]["validation"][0]
    scored = score_one(model, model.identity["input"], ScoringRow(first_row))
    results = {
        "A_frozen_inputs": _result([True, 3], [dataset["manifest"]["dataset_fingerprint"] ==
                                                   plan["input"]["dataset_fingerprint"], len(models)]),
        "B_wrong_approval": _result(True, _reject(lambda: load_model(first.name, "0" * 64), "approved fingerprint")),
        "C_labels": _result([[None, True], [True, None]], [[objective_label(row, obj) for obj in ("behaviour", "security")]
                                                             for row in annotations]),
        "D_unknown_exclusion": _result([1, 1], [sample["unknown"], sample["unknown_flagged"]]),
        "E_confusion": _result([1, 1, 1, 1], [sample[k] for k in ("tp", "fp", "tn", "fn")]),
        "F_undefined": _result(None, metrics([False], [False])["recall"]),
        "G_orientation": _result(-scored.raw_estimator_score, scored.anomaly_score),
        "H_validation_only": _result(approved, frozen["fingerprint"]),
        "I_score_ties": _result([True, True, False], decisions([.9, .9, .8], .9)),
        "J_fpr_budget": _result([0, 0], [bounds["fpr_05"]["allowed_fp"], bounds["fpr_05"]["validation"]["fp"]]),
        "K_no_alert": _result(None, bounds["fpr_05"]["threshold"]),
        "L_plan_validation": _result(approved, plan["fingerprint"]),
        "M_changed_threshold": _result(True, _reject(lambda: verify_plan(
            changed, approved, dataset, models, environment), "approved fingerprint")),
        "N_test_value_isolation": _result(approved, isolated["fingerprint"]),
        "P_stat_abstention": _result(True, security["baselines"]["stat_hour"]["abstained"] > 0),
        "Q_ablation": _result([population, population], [security["models"][k]["fpr_05"]["scored"] for k in ("A", "B")]),
        "R_contamination": _result([1599, 1991], [models[k].identity["preprocessing"]["training_rows"] for k in ("B", "C")]),
        "S_scoped_history": _result([True, True], [
            bool(holdouts) and all(all((event.namespace_id, event.account_id) == (
                row["namespace_id"], row["account_id"]) for event in scoped.snapshot(row["event_id"])[3].events)
                for row in holdouts[:12]),
            not snapshot.events and target.scope == ("fictional-challenge", "new-pair"),
        ]),
        "T_cold_start": _result(True, content["cold_history"]["objectives"]["security"]["slices"][
            "cold_start"]["A"]["scored"] > 0),
        "U_missing_telemetry": _result(1, content["telemetry"]["objectives"]["security"]["slices"][
            "missing_both"]["B"]["rows"]),
        "V_identical_evidence": _result([True, True, True],
                                       [all(value.values()) for value in content["identical_evidence"]["models"].values()]),
        "W_episode": _result([1, 1], [burst_episode["positive_episodes"], burst_episode["detected_positive_episodes"]]),
        "X_reproduced_fingerprint": _result(challenge["fingerprint"],
                                            run_challenge(plan, approved, dataset, models, environment)["fingerprint"]),
        "Y_optional_isolation": _result(0, no_site.returncode),
    }
    if portal:
        results["O_live_rule_parity"] = _result([75, 75, "CRITICAL", True], list(_parity()))
        results["Z_live_state"] = _result([True, [7, 1, 1], True, population], _portal(dataset, models))
    return results
