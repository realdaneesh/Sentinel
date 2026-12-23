from copy import deepcopy
from dataclasses import asdict, replace
from importlib.util import find_spec
from math import isfinite
import os
import subprocess
import sys

import pytest

from services.intelligence.dataset.__main__ import _default_boundaries
from services.intelligence.dataset.artifacts import read_json
from services.intelligence.dataset.builder import build
from services.intelligence.dataset.contract import DatasetConfig, columns, digest, encode
from services.intelligence.dataset.corpus import generate
from services.intelligence.dataset.demonstrations import fixture, row
from services.intelligence.ml.artifacts import load_model, write_model
from services.intelligence.ml.contract import Experiment, SCORE_VERSION
from services.intelligence.ml.scoring import ScoringRejected, ScoringRow, score_batch, score_one
from services.intelligence.ml.training import _prepare_validated, fit, prepare_training

requires_ml = pytest.mark.skipif(
    any(find_spec(name) is None for name in ("numpy", "scipy", "sklearn", "skops")),
    reason="Optional requirements-ml.txt environment required",
)


@pytest.fixture(scope="module")
def data():
    corpus = generate()
    config = DatasetConfig(*_default_boundaries(corpus))
    return corpus, config, build(corpus, config)


@pytest.fixture(scope="module")
def fitted(data):
    inputs = prepare_training(data[2], Experiment())
    return inputs, fit(inputs)


def test_schema_and_dataset_commands_with_ml_dependencies_unavailable():
    for module in ("services.intelligence", "services.intelligence.dataset", "services.intelligence.ml"):
        result = subprocess.run([sys.executable, "-S", "-m", module, "schema"], check=True,
                                capture_output=True, text=True, timeout=30)
        assert result.stdout.startswith("{")
    doctor = subprocess.run([sys.executable, "-S", "-m", "services.intelligence.ml", "doctor"],
                            capture_output=True, text=True, timeout=30)
    assert doctor.returncode == 2
    assert "requirements-ml.txt" in doctor.stderr


@pytest.mark.parametrize("changes", [{"seed": True}, {"seed": -1}, {"seed": 2**32},
                                     {"variant": "raw"}, {"cohort": "test_labels"}])
def test_reject_invalid_experiment(changes):
    with pytest.raises(ValueError):
        Experiment(**changes)


def test_allowlisted_projection_keeps_cohort_and_refits_base(data):
    dataset = data[2]
    base = prepare_training(dataset, Experiment())
    extended = prepare_training(dataset, Experiment("extended"))
    assert base.references == extended.references
    assert base.metadata["training_reference_fingerprint"] == extended.metadata["training_reference_fingerprint"]
    assert set(base.references) <= set(dataset["row_order"]["train"])
    assert base.metadata["raw_dimension"] == 28
    assert extended.metadata["raw_dimension"] == 33
    assert base.metadata["preprocessing"] != extended.metadata["preprocessing"]
    assert extended.metadata["preprocessing"] == dataset["preprocessing"]
    for selected, stats in ((base, False), (extended, True)):
        assert selected.metadata["input"]["feature_manifest"] == [asdict(c) for c in columns(stats)]


def test_contaminated_experiment_keeps_unknown_and_known_deviations(data):
    primary = prepare_training(data[2], Experiment("extended"))
    other = prepare_training(data[2], Experiment("extended", "all_training"))
    composition = other.metadata["training_cohort"]["included_categories_at_cutoff"]
    assert set(composition) == {"normal", "unknown", "behavioural_deviation", "security_scenario"}
    assert other.references != primary.references
    assert other.metadata["preprocessing_fingerprint"] != primary.metadata["preprocessing_fingerprint"]


def test_dataset_full_validation_and_schema_mismatch(data):
    corpus, config, dataset = data
    changed = deepcopy(dataset)
    changed["features"]["test"][0][0] = True
    with pytest.raises(ValueError, match="content fingerprint"):
        prepare_training(changed, Experiment())
    with pytest.raises(ValueError, match="lacks required statistical"):
        prepare_training(build(corpus, replace(config, statistics=False)), Experiment("extended"))


def test_empty_cohort_and_zero_retained_features(data):
    corpus, config, _ = data
    labels = tuple(replace(label, category="unknown") for label in corpus.labels)
    dataset = build(replace(corpus, labels=labels), replace(config, cohort="all_training"))
    with pytest.raises(ValueError, match="Empty training cohort"):
        prepare_training(dataset, Experiment())
    with pytest.raises(ValueError, match="zero features"):
        _prepare_validated(data[2], Experiment(), limit=1)


@requires_ml
def test_orientation_and_batch_and_type_checks(fitted):
    inputs, model = fitted
    contract = model.identity["input"]
    rows = [ScoringRow(values) for values in inputs.rows[:3]]
    scores = score_batch(model, contract, rows)
    assert scores[0] == score_one(model, contract, rows[0])
    assert all(s.score_version == SCORE_VERSION and s.anomaly_score == -s.raw_estimator_score
               and isfinite(s.anomaly_score) for s in scores)
    for values in (rows[0].values[:-1], [True, *rows[0].values[1:]], [float("inf"), *rows[0].values[1:]]):
        with pytest.raises(ScoringRejected) as rejected:
            score_one(model, contract, ScoringRow(values))
        assert rejected.value.status == "invalid_input"
    bad_contract = deepcopy(contract)
    bad_contract["feature_manifest"].reverse()
    with pytest.raises(ScoringRejected, match="ordered feature manifest") as rejected:
        score_batch(model, bad_contract, rows)
    assert rejected.value.status == "unsupported_feature_contract"


@requires_ml
def test_missing_and_cold_inputs_and_identical_evidence(data):
    model = fit(prepare_training(data[2], Experiment("extended")))
    corpus, config = fixture()
    dataset = build(corpus, config)
    rows = [ScoringRow(row(dataset, key), key, dataset["lineage"][key]["prior_observations"])
            for key in ("missing", "cold", "established", "mimic")]
    missing, cold, normal, mimic = score_batch(model, model.identity["input"], rows)
    assert missing.evidence["browser_present"] is missing.evidence["ip_present"] is False
    assert cold.evidence["cold_start"] is True
    assert cold.evidence["statistical_measurements"] == "unavailable"
    assert cold.status == "scored"
    assert normal.anomaly_score == mimic.anomaly_score
    assert dataset["lineage"]["other-scope"]["prior_observations"] == 0
    assert dataset["lineage"]["held-target"]["prior_observations"] == 1
    assert "held-history" not in prepare_training(dataset, Experiment()).references


@requires_ml
def test_reproducible_model_and_other_seed(data, fitted):
    inputs, initial = fitted
    repeated = fit(inputs)
    other = fit(prepare_training(data[2], Experiment(seed=43)))
    rows = [ScoringRow(values) for values in inputs.rows[:12]]
    assert initial.identity == repeated.identity
    assert score_batch(initial, initial.identity["input"], rows) == score_batch(repeated, repeated.identity["input"], rows)
    assert other.identity["model_fingerprint"] != initial.identity["model_fingerprint"]
    assert other.identity["experiment_id"] != initial.identity["experiment_id"]
    assert other.identity["preprocessing_fingerprint"] == initial.identity["preprocessing_fingerprint"]


@requires_ml
def test_eval_changes_do_not_affect_fit(data, fitted):
    corpus, config, dataset = data
    inputs, initial = fitted
    keys = set(dataset["row_order"]["test"]) | set(dataset["row_order"]["validation"])
    modified = replace(corpus, observations=tuple(
        replace(obs, event=replace(obs.event, device_id=None if obs.event.device_id else "fictional-browser"))
        if obs.event.event_id in keys else obs for obs in corpus.observations
    ))
    alternate = build(modified, config)
    assert alternate["features"]["test"] != dataset["features"]["test"]
    result = prepare_training(alternate, Experiment())
    assert result.references == inputs.references
    assert result.metadata["preprocessing"] == inputs.metadata["preprocessing"]
    assert fit(result).identity["model_fingerprint"] == initial.identity["model_fingerprint"]


@requires_ml
def test_round_trip_and_corrupted_archive_rejection(tmp_path, fitted):
    inputs, model = fitted
    manifest = write_model("model", model, root=tmp_path)
    receipt = manifest["artifact_fingerprint"]
    restored = load_model("model", receipt, root=tmp_path, training=inputs)
    rows = [ScoringRow(values) for values in inputs.rows[:7]]
    expected = score_batch(model, model.identity["input"], rows)
    actual = score_batch(restored, model.identity["input"], rows)
    assert [item.anomaly_score for item in expected] == [item.anomaly_score for item in actual]
    assert all(item.artifact_fingerprint == receipt for item in actual)
    with pytest.raises(FileExistsError):
        write_model("model", model, root=tmp_path)
    with pytest.raises(ValueError, match="approved fingerprint"):
        load_model("model", "0" * 64, root=tmp_path)
    (tmp_path / "model/extra").touch()
    with pytest.raises(ValueError, match="unexpected model artifact"):
        load_model("model", receipt, root=tmp_path)
    (tmp_path / "model/extra").unlink()
    with (tmp_path / "model/forest.skops").open("ab") as stream:
        stream.write(b"bad")
    with pytest.raises(ValueError, match="archive integrity"):
        load_model("model", receipt, root=tmp_path)


@requires_ml
@pytest.mark.parametrize(("key", "value", "message"), [
    ("environment", {"python": "0"}, "dependencies"),
    ("input", {}, "feature manifest"),
    ("preprocessing_fingerprint", "0" * 64, "preprocessing provenance"),
])
def test_contract_checked_before_deserialization(tmp_path, fitted, key, value, message, monkeypatch):
    import skops.io

    _, model = fitted
    manifest = write_model("model", model, root=tmp_path)
    path = tmp_path / "model/manifest.json"
    content = read_json(path)
    content["model"][key] = value
    content.pop("artifact_fingerprint")
    receipt = digest(content)
    path.write_text(encode(content | {"artifact_fingerprint": receipt}), encoding="utf-8")

    def unreachable(*args, **kwargs):
        pytest.fail("An incompatible model reached deserialization")

    monkeypatch.setattr(skops.io, "loads", unreachable)
    with pytest.raises(ValueError, match=message):
        load_model("model", receipt, root=tmp_path)
    assert manifest["artifact_fingerprint"] != receipt


@requires_ml
def test_reject_unsafe_path_and_hardlink(tmp_path, fitted):
    _, model = fitted
    for name in ("../other", "models\\nested", "CON", "C:other"):
        with pytest.raises(ValueError, match="simple experiment"):
            load_model(name, "0" * 64, root=tmp_path)
    manifest = write_model("model", model, root=tmp_path)
    os.link(tmp_path / "model/forest.skops", tmp_path / "link")
    with pytest.raises(ValueError, match="Unsafe"):
        load_model("model", manifest["artifact_fingerprint"], root=tmp_path)
