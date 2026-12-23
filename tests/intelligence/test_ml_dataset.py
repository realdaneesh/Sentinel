from copy import deepcopy
from dataclasses import replace
from datetime import timedelta

import pytest

from services.intelligence.dataset.artifacts import (
    read_corpus, read_dataset, validate_dataset, write_corpus, write_dataset,
)
from services.intelligence.dataset.builder import build, fit_preprocessing, prepare, transform_rows
from services.intelligence.dataset.contract import (
    DATASET_VERSION, NULLABLE, Observation, Target, columns, digest, validate_vector,
)
from services.intelligence.dataset.corpus import Generation, START, generate
from services.intelligence.dataset.demonstrations import demonstrate, fixture, row
from services.intelligence.history_context import AuthenticationEvent
from services.intelligence.profile_eligibility import AccountContext, EligibilityDecision


@pytest.fixture(scope="module")
def example():
    corpus, config = fixture()
    return corpus, config, build(corpus, config)


def test_controlled_demonstrations():
    results = demonstrate()
    assert len(results) == 20
    assert all(result["passed"] for result in results.values()), results


def test_generated_corpus_and_partition_order(tmp_path):
    settings = Generation(seed=11)
    corpus = generate(settings)
    assert corpus == generate(settings)
    assert corpus != generate(replace(settings, seed=12))
    path = tmp_path / "corpus.json"
    write_corpus(path, corpus)
    replay = read_corpus(path)
    assert digest(replay.content()) == digest(read_corpus(path).content())
    assert {label.category for label in replay.labels} == {
        "normal", "behavioural_deviation", "security_scenario", "unknown",
    }
    assert any(row.available_at > row.event.timestamp for row in replay.observations)
    assert any(not row.event.success for row in replay.observations)
    assert any(row.event.device_id is None for row in replay.observations)
    assert {decision.action for decision in replay.decisions} == {"hold", "exclude", "admit"}
    with pytest.raises(FileExistsError):
        write_corpus(path, corpus)


def test_future_observations_do_not_change_earlier_rows(example):
    corpus, config, baseline = example
    target = next(item for item in corpus.observations if item.event.event_id == "established")
    future = replace(target.event, event_id="future-event", timestamp=target.event.timestamp + timedelta(seconds=1),
                     device_id="browser-future")
    altered = replace(corpus, observations=(*corpus.observations, Observation(future, future.timestamp)))
    result = build(altered, config)
    for key in ("established", "legitimate-browser", "unusual-hour"):
        assert row(result, key) == row(baseline, key)
        assert result["lineage"][key] == baseline["lineage"][key]


def test_visibility_edge_scope_and_window_expiry(example):
    corpus, config, baseline = example
    instant = baseline["lineage"]["established"]["timestamp"]
    target = next(item.event for item in corpus.observations if item.event.event_id == "established")
    # Inclusive availability ties, inclusive window lower edge, exclusive original target timestamp.
    additions = (
        ("window-edge", -3600, instant, target.namespace_id),
        ("expired", -3601, instant, target.namespace_id),
        ("just-unavailable", -30, instant + timedelta(microseconds=1), target.namespace_id),
        ("different-namespace", -30, instant, "fictional-other"),
        ("simultaneous", 0, instant, target.namespace_id),
    )
    records = tuple(Observation(replace(target, event_id=key, timestamp=instant + timedelta(seconds=seconds),
                                        namespace_id=namespace), available)
                    for key, seconds, available, namespace in additions)
    altered = replace(corpus, observations=(*corpus.observations, *records))
    result = build(altered, config)
    assert result == build(altered, config, indexed=False)
    assert row(result, "established")[0] == 1
    assert row(result, "established")[1] == 0
    assert result["lineage"]["established"]["prior_observations"] == (
        baseline["lineage"]["established"]["prior_observations"] + 2
    )


def test_decision_hold_exclusion_reversal_and_tie(example):
    corpus, config, baseline = example
    account = AccountContext("fictional-a", "shared-external-id")
    instant = baseline["lineage"]["established"]["timestamp"]
    eligible = "history-0"
    hold = EligibilityDecision(account, eligible, instant - timedelta(days=2), "hold", "test_review")
    exclude = replace(hold, action="exclude", recorded_at=instant)
    reverse = replace(hold, action="admit", recorded_at=instant + timedelta(days=3))
    altered = replace(corpus, decisions=(hold, exclude, reverse))
    result = build(altered, config)
    assert result == build(altered, config, indexed=False)
    current = result["lineage"]["established"]["diagnostics"]["eligibility_fingerprint"]
    later = result["lineage"]["test-target"]["diagnostics"]["eligibility_fingerprint"]
    assert current != later
    assert current != baseline["lineage"]["established"]["diagnostics"]["eligibility_fingerprint"]
    # Future pushes to eligible state do not change the earlier fingerprint or features.
    assert row(result, "established") == row(build(replace(altered, decisions=(hold, exclude)), config),
                                              "established")
    # Phase 010A familiarity still uses observed successes.
    position = next(index for index, column in enumerate(columns(True))
                    if column.name == "device_success_frequency_prev_30d")
    assert row(result, "established")[position] == row(baseline, "established")[position]
    with pytest.raises(ValueError, match="Conflicting eligibility"):
        build(replace(altered, decisions=(hold, exclude, replace(exclude, action="admit"))), config)


def test_coverage_unknown_and_bounded_empty_are_distinct(example):
    corpus, config, baseline = example
    changes = {
        "established": Target("established"),
        "missing": Target("missing", baseline["lineage"]["missing"]["timestamp"] - timedelta(minutes=5)),
    }
    limited = replace(corpus, targets=tuple(changes.get(target.event_id, target) for target in corpus.targets))
    result = build(limited, config)
    positions = {column.name: index for index, column in enumerate(columns(True))}
    assert row(result, "established")[positions["failed_logins_prev_5m"]] is None
    assert row(result, "missing")[positions["failed_logins_prev_5m"]] == 0
    assert row(result, "missing")[positions["auth_attempts_prev_60m"]] is None
    assert row(result, "missing")[positions["auth_attempts_prev_60m__available"]] == 0
    assert row(result, "missing")[positions["failed_logins_prev_5m__available"]] == 1
    assert result == build(limited, config, indexed=False)


def test_corrected_mode_refuses_unattested_production_replay(example):
    corpus, config, _ = example
    corrected = replace(corpus, observations=tuple(replace(item, available_at=None) for item in corpus.observations),
                        provenance="corrected_lab")
    with pytest.raises(ValueError, match="trusted controlled visibility"):
        build(corrected, config)
    with pytest.raises(ValueError, match="Unsupported availability mode"):
        replace(config, availability="exact_production_replay")
    result = build(corrected, replace(config, availability="corrected_event_time"))
    assert set(item["availability"] for item in result["lineage"].values()) == {"corrected_event_time"}


def test_duplicate_receipt_uses_earliest_known_availability(example):
    corpus, config, baseline = example
    original = corpus.observations[0]
    copy = replace(original, available_at=original.available_at + timedelta(days=2))
    assert build(replace(corpus, observations=(copy, *corpus.observations)), config) == baseline
    conflict = replace(original, event=replace(original.event, namespace_id="collision"))
    with pytest.raises(ValueError, match="Conflicting duplicate"):
        build(replace(corpus, observations=(conflict, *corpus.observations)), config)


def test_labels_are_separate_and_unknown_training_labels_stay_unknown(example):
    corpus, config, baseline = example
    label = next(label for label in corpus.labels if label.event_id == "history-10")
    revised = replace(label, category="unknown", available_at=None)
    changed = replace(corpus, labels=tuple(revised if item == label else item for item in corpus.labels))
    altered = build(changed, config)
    assert altered["features"] == baseline["features"]
    assert altered["lineage"] == baseline["lineage"]
    assert altered["quality"]["training_cohort"]["excluded_categories_at_cutoff"] == {"unknown": 1}
    all_training = build(changed, replace(config, cohort="all_training"))
    assert all_training["quality"]["training_cohort"]["included_categories_at_cutoff"]["unknown"] == 1
    missing = replace(corpus, labels=tuple(item for item in corpus.labels if item != label))
    unknown = build(missing, config)
    assert next(item for item in unknown["labels"] if item["event_id"] == label.event_id)["category"] == "unknown"


def test_labels_after_training_cutoff_cannot_select_normal_training(example):
    corpus, config, _ = example
    revised = tuple(replace(label, available_at=config.train_end) if label.event_id == "history-10" else label
                    for label in corpus.labels)
    built = build(replace(corpus, labels=revised), config)
    assert built["quality"]["training_cohort"]["excluded_categories_at_cutoff"] == {"unknown": 1}


def test_partition_boundary_and_namespace_holdout(example):
    corpus, config, baseline = example
    near_end = AuthenticationEvent("purged", "fictional-a", "shared-external-id",
                                   config.train_end - timedelta(seconds=30), "LOGIN_SUCCESS")
    near_start = replace(near_end, event_id="embargoed", timestamp=config.train_end + timedelta(seconds=2))
    amended = replace(corpus, observations=(*corpus.observations, Observation(near_end, near_end.timestamp),
                                            Observation(near_start, near_start.timestamp)),
                      targets=(*corpus.targets, Target("purged", START), Target("embargoed", START)))
    modified = build(amended, replace(config, label_lookahead_seconds=60, embargo_seconds=10,
                                       held_namespaces=("fictional-b",), warmup_end=START + timedelta(days=9)))
    assert modified["membership"]["purged"]["exclusion"] == "label_lookahead_purge"
    assert modified["membership"]["embargoed"]["exclusion"] == "embargo"
    assert modified["membership"]["episode-left"]["exclusion"] == "episode_crosses_boundary"
    assert modified["membership"]["held-history"]["exclusion"] == "warmup_history"
    assert modified["lineage"]["other-scope"]["generalization"] == "held_out_namespace"
    assert modified["lineage"]["held-target"]["prior_observations"] == baseline["lineage"]["held-target"][
        "prior_observations"]
    with pytest.raises(ValueError, match="Insufficient chronological partition support"):
        build(corpus, replace(config, minimum_partition_rows=100))


def test_training_only_and_sparse_preprocessing(example):
    corpus, config, baseline = example
    order = baseline["row_order"]
    labels = {label.event_id: label for label in corpus.labels}
    changed = deepcopy(baseline["features"])
    position = next(i for i, col in enumerate(columns(True)) if col.name == "current_event_is_failure")
    for part in ("validation", "test"):
        for values in changed[part]:
            values[position] = 1 - values[position]
    assert prepare(changed, order, labels, config)[0] == baseline["preprocessing"]
    features = columns(True)
    names = [column.name for column in features]
    a = row(baseline, "established").copy()
    b, c = a.copy(), a.copy()
    for values, value in ((a, None), (b, 4), (c, 8)):
        values[names.index("failed_logins_prev_5m")] = value
        values[names.index("failed_logins_prev_5m__available")] = int(value is not None)
        values[names.index("seconds_since_previous_failure")] = None
        values[names.index("seconds_since_previous_failure__available")] = 0
    fitted = fit_preprocessing([a, b, c], ["a", "b", "c"], config)
    dispositions = {entry["name"]: entry["disposition"] for entry in fitted["columns"]}
    assert dispositions["seconds_since_previous_failure"] == "all_null"
    assert dispositions["ip_address_available"] == "constant"
    assert dispositions["failed_logins_prev_5m"] == "retain"
    assert dispositions["failed_logins_prev_5m__available"] == "retain"
    output = transform_rows([a, b, c], fitted, config)
    assert output[1][0] < output[0][0] < output[2][0]
    base = build(corpus, replace(config, statistics=False))
    assert len(row(base, "established")) < len(a)
    assert "observed_hour_mass" not in {column["name"] for column in base["manifest"]["columns"]}


@pytest.mark.parametrize("bad", [True, -1, 1.0, float("nan"), float("inf"), "5"])
def test_rejects_invalid_integer_values(example, bad):
    _, _, baseline = example
    values = row(baseline, "established").copy()
    values[0] = bad
    with pytest.raises(ValueError):
        validate_vector(values, True)


def _resign(dataset):
    manifest = dataset["manifest"]
    manifest["content_fingerprints"] = {name: digest(value) for name, value in dataset.items() if name != "manifest"}
    manifest["dataset_fingerprint"] = digest({key: val for key, val in manifest.items() if key != "dataset_fingerprint"})


def test_artifact_roundtrip_conflict_and_corruption(tmp_path, example):
    corpus, _, baseline = example
    path = tmp_path / "dataset"
    write_dataset(path, baseline)
    assert validate_dataset(read_dataset(path), corpus=corpus)["retained_targets"] == len(baseline["lineage"])
    with pytest.raises(FileExistsError):
        write_dataset(path, baseline)
    features = path / "features.json"
    features.write_text('{"train":[],"train":[]}', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate JSON"):
        read_dataset(path)
    features.write_text('{"train":[NaN]}', encoding="utf-8")
    with pytest.raises(ValueError, match="Nonfinite JSON"):
        read_dataset(path)
    features.write_text('{"train":[]}', encoding="utf-8")
    with pytest.raises(ValueError, match="content fingerprint"):
        validate_dataset(read_dataset(path))


@pytest.mark.parametrize(("mutation", "error"), [
    (lambda d: d["manifest"].update(version="unsupported"), "Unsupported dataset schema"),
    (lambda d: d["manifest"]["columns"].reverse(), "ordered feature manifest"),
    (lambda d: d["manifest"]["columns"][0].update(name="event_id"), "ordered feature manifest"),
    (lambda d: d["lineage"]["established"].update(namespace_id="fictional-b"), "scoped history"),
    (lambda d: d["lineage"]["established"].update(availability="corrected_event_time"), "availability"),
    (lambda d: d["membership"]["episode-right"].update(partition="validation"), "chronological membership"),
    (lambda d: d["labels"].reverse(), "identical ordering"),
    (lambda d: d["source"]["observations"].append(d["source"]["observations"][0]), "canonical source ordering"),
    (lambda d: d["preprocessing"].update(training_rows=99), "preprocessing provenance"),
])
def test_structural_tampering_rejected_even_with_recomputed_hashes(example, mutation, error):
    _, _, baseline = example
    dataset = deepcopy(baseline)
    mutation(dataset)
    _resign(dataset)
    with pytest.raises(ValueError, match=error):
        validate_dataset(dataset)


def test_feature_manifest_contract_and_missing_mask(example):
    _, _, baseline = example
    assert baseline["manifest"]["version"] == DATASET_VERSION
    names = [col.name for col in columns(True)]
    assert len(names) == len(set(names))
    assert {name.removesuffix("__available") for name in names if name.endswith("__available")} == NULLABLE
    values = row(baseline, "established").copy()
    values[names.index("auth_attempts_prev_60m__available")] = 0
    with pytest.raises(ValueError, match="Inconsistent missingness mask"):
        validate_vector(values, True)
    with pytest.raises(ValueError, match="ordered numerical vector"):
        validate_vector(values[:-1], True)
