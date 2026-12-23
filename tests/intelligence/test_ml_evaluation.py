from copy import deepcopy
from datetime import datetime, timedelta, timezone
import subprocess
import sys

import pytest

from services.intelligence.dataset.contract import DatasetConfig, digest
from services.intelligence.evaluation import artifacts, workflow
from services.intelligence.evaluation.challenges import IDENTICAL_PAIR, challenge_corpus
from services.intelligence.evaluation.metrics import calibrate, decisions, metrics, paired_bootstrap, ranking, wilson
from services.intelligence.evaluation.protocol import OBJECTIVES, PLAN_VERSION, methodology, objective_label
from services.intelligence.evaluation.replay import Replay, deterministic, statistics
from services.intelligence.evaluation.reporting import _episode_results, _overlap
from services.intelligence.history_context import AuthenticationEvent, HistoryContext


@pytest.mark.parametrize(("category", "scenario", "expected"), [
    ("normal", "routine", [False, False]),
    ("normal", "legitimate_schedule_change", [None, False]),
    ("security_scenario", "compromise_mimic", [None, True]),
    ("security_scenario", "combined", [True, True]),
    ("behavioural_deviation", "failed_burst", [True, None]),
    ("unknown", "combined", [None, None]),
    ("behavioural_deviation", "new_annotation", [None, None]),
])
def test_objectives_are_independent(category, scenario, expected):
    label = {"category": category, "scenario": scenario}
    assert [objective_label(label, objective) for objective in OBJECTIVES] == expected


def test_confusion_abstentions_and_unknown_flags():
    report = metrics([True, True, False, False, True, False, None], [True, False, True, False, None, None, True])
    assert tuple(report[key] for key in ("tp", "fp", "tn", "fn")) == (1, 1, 1, 1)
    assert report["positive_abstentions"] == report["negative_abstentions"] == 1
    assert report["coverage"] == 5 / 7
    assert report["recall"] == report["fpr"] == report["precision"] == .5
    assert report["overall_recall"] == report["overall_fpr"] == 1 / 3
    assert report["unknown"] == report["unknown_flagged"] == 1
    assert wilson(0, 5)[1] > 0


def test_empty_and_single_class_metrics():
    empty = metrics([], [])
    assert empty["f1"] is empty["coverage"] is empty["precision"] is None
    assert ranking([False, False], [.2, .8])["roc_auc"] is None
    assert ranking([True], [.2])["average_precision"] == 1
    with pytest.raises(ValueError, match="finite"):
        ranking([True], [float("inf")])


def test_ranking_matches_sklearn_with_ties_and_abstention():
    library = pytest.importorskip("sklearn.metrics")
    true = [True, False, True, False, False]
    values = [.9, .9, .8, .1, .05]
    ranking_result = ranking([*true, None, True], [*values, .3, None])
    assert ranking_result["roc_auc"] == pytest.approx(library.roc_auc_score(true, values))
    assert ranking_result["average_precision"] == pytest.approx(library.average_precision_score(true, values))
    measured = metrics(true, decisions(values, .8))
    assert measured["f1"] == library.f1_score(true, decisions(values, .8))
    assert measured["balanced_accuracy"] == pytest.approx(library.balanced_accuracy_score(true, decisions(values, .8)))


def test_calibration_ties_and_no_alert():
    labels, scores = [True, False, True, False], [.9, .9, .8, .1]
    selected = calibrate(labels, scores)
    assert selected["fpr_05"]["threshold"] is None
    assert selected["fpr_05"]["no_positive_detection"]
    assert selected["fpr_05"]["allowed_fp"] == 0
    assert selected["max_f1"]["threshold"] == .8
    assert decisions(scores, .9) == [True, True, False, False]
    assert calibrate(labels[::-1], scores[::-1]) == selected


def test_integer_false_positive_constraint_not_relaxed():
    labels = [True, False, True, *([False] * 19)]
    scores = [.95, .95, .5, *([.25] * 19)]
    result = calibrate(labels, scores)
    assert result["fpr_01"]["threshold"] is None
    assert result["fpr_05"]["allowed_fp"] == result["fpr_05"]["validation"]["fp"] == 1
    assert result["fpr_05"]["threshold"] == .5
    assert result["fpr_05"]["validation"]["recall"] == 1


def test_bootstrap_stays_paired_and_resamples_scoped_accounts():
    outcomes = [True, False, True, False]
    same = [True, True, False, False]
    scopes = [("n1", "a"), ("n1", "a"), ("n2", "a"), ("n2", "a")]
    result = paired_bootstrap(outcomes, same, same, scopes)
    assert result == paired_bootstrap(outcomes, same, same, scopes)
    assert result["groups"] == 2
    assert result["recall_delta"]["percentile_95"] == result["fpr_delta"]["percentile_95"] == [0, 0]
    assert paired_bootstrap([True], [True], [True], [("n1", "a")])["recall_delta"]["percentile_95"] is None


def test_burst_event_includes_target_and_visible_timestamp_peers():
    corpus = challenge_corpus()
    failures = [item.event for item in corpus.observations if item.event.account_id == "new-episode"]
    target = failures[-1]
    assert deterministic(target, failures[:-2], ())["failed_login_burst"] is False
    assert deterministic(target, failures[:-1])["risk_score"] == 35
    assert deterministic(target, failures[:-2], (failures[-2],))["risk_score"] == 35


def test_cold_statistics_abstains_and_challenges_are_deterministic():
    corpus = challenge_corpus()
    assert digest(corpus.content()) == digest(challenge_corpus().content())
    stamp = datetime(2026, 4, 5, tzinfo=timezone.utc)
    config = DatasetConfig(stamp, stamp + timedelta(days=1))
    replay = Replay(corpus, config)
    events = [replay.events[key] for key in IDENTICAL_PAIR]
    item, _, prior, history = replay.snapshot(events[0].event_id)
    assert not prior and not history.events and item.scope == ("fictional-challenge", "new-pair")
    result = statistics(events[0], history, config, ())
    assert result["any_stat"] is result["stat_frequency"] is result["stat_hour"] is None
    annotations = replay.annotations(IDENTICAL_PAIR)
    assert [objective_label(annotations[key], "security") for key in IDENTICAL_PAIR] == [False, True]


def test_complete_unknown_history_distinction():
    stamp = datetime(2026, 4, 5, tzinfo=timezone.utc)
    event = AuthenticationEvent("one", "fictional", "account", stamp, "LOGIN_FAILURE")
    config = DatasetConfig(stamp, stamp + timedelta(days=1))
    comparison = statistics(event, HistoryContext(()), config, ())
    assert comparison["stat_status"][0] == "NOT_APPLICABLE"
    assert comparison["stat_frequency_rank"] is None


def test_overlap_preserves_abstentions_and_counts_only_known_labels():
    report = _overlap([True, False, None], [False, False, False], [None, False, True], [True, True, True])
    assert report["ml_extra_known_positives_vs_any_rule"] == 1
    assert report["ml_extra_known_negatives_vs_any_rule"] == 1
    assert report["overlap"] == {"ml": 2, "stat+ml": 1}


def test_episode_counts_one_onset_and_first_flag():
    from types import SimpleNamespace

    stamp = datetime(2026, 4, 5, tzinfo=timezone.utc)
    rows = [SimpleNamespace(annotation={"episode": "episode"}, lineage={"timestamp": stamp + timedelta(seconds=n)})
            for n in (2, 3, 4)]
    result = _episode_results(rows, [True] * 3, [False, True, True], {"episode": stamp})
    assert result["positive_episodes"] == result["detected_positive_episodes"] == 1
    assert result["seconds_to_first_flag"] == [3]
    assert result["duplicate_flags_in_annotated_episodes"] == 1


def _plan_content():
    return workflow._freeze({"version": PLAN_VERSION, "input": {}, "protocol": methodology(), "thresholds": {},
                             "challenge_fingerprint": digest(challenge_corpus().content()), "selection": {}})


def test_completed_publication_and_corrupted_content(tmp_path):
    plan = _plan_content()
    artifacts.publish("plan", plan, root=tmp_path)
    assert artifacts.read("plan", expected=plan["fingerprint"], root=tmp_path)["fingerprint"] == plan["fingerprint"]
    with pytest.raises(FileExistsError):
        artifacts.publish("plan", plan, root=tmp_path)
    (tmp_path / "plan/manifest.json").unlink()
    with pytest.raises(ValueError, match="Incomplete"):
        artifacts.read("plan", root=tmp_path)
    with pytest.raises(ValueError, match="evaluation root"):
        artifacts.publish("../unsafe", plan, root=tmp_path)


def test_unapproved_test_plan_rejected_before_reading_inputs(monkeypatch):
    plan = _plan_content()
    modified = deepcopy(plan)
    modified["thresholds"] = {"changed": True}

    def unreachable(*args, **kwargs):
        pytest.fail("Evaluation scoring started before plan verification")

    monkeypatch.setattr(workflow, "evaluate_partition", unreachable)
    with pytest.raises(ValueError, match="approved fingerprint"):
        workflow.run_test(modified, plan["fingerprint"], None, None, None, None)


def test_no_optional_imports_in_contract_cli():
    ready = subprocess.run([sys.executable, "-S", "-m", "services.intelligence.evaluation", "schema"],
                           capture_output=True, text=True, timeout=20)
    assert ready.returncode == 0
    assert PLAN_VERSION in ready.stdout
