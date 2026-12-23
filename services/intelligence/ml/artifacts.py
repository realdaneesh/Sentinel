"""Publish and verify approved local skops archives before loading."""

from hashlib import sha256
from io import BytesIO
from math import isfinite
from ntpath import isreserved
from pathlib import Path
import re
from zipfile import ZIP_STORED, ZipFile

from ..dataset.artifacts import _expect_keys, _match, configuration, read_json
from ..dataset.contract import NULLABLE, columns, digest, encode
from .contract import ALGORITHM, MODEL_VERSION, Experiment, feature_contract, runtime
from .training import FittedModel, TrainingInputs, _prepare_validated, resolved, state_digest

ROOT = Path("ml-models")
APPROVED_TYPES = ("sklearn.tree._tree.Tree",)
MAX_ARCHIVE = 64 * 1024**2
HEX = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}")


def _artifact_path(name: str, root: Path, *, create: bool = False) -> Path:
    if type(name) is not str or not NAME.fullmatch(name) or isreserved(name):
        raise ValueError("Use a simple experiment directory name under ml-models")
    if any(path.is_symlink() or path.is_junction() for path in (root, *root.parents)):
        raise ValueError("Model root cannot cross a symlink or junction")
    if create:
        root.mkdir(exist_ok=True)
    path = root / name
    if path.is_symlink() or path.is_junction():
        raise ValueError("Model directory cannot be redirected")
    return path


def _fingerprint(value: str) -> None:
    if type(value) is not str or not HEX.fullmatch(value):
        raise ValueError("Expected a 64-character lowercase SHA-256 fingerprint")


def _layout(data: bytes) -> None:
    with ZipFile(BytesIO(data)) as archive:
        entries = archive.infolist()
        names = {entry.filename for entry in entries}
        if (len(names) != len(entries) or "schema.json" not in names or len(entries) > 10000
                or sum(entry.file_size for entry in entries) > MAX_ARCHIVE
                or any(entry.compress_type != ZIP_STORED or entry.flag_bits & 1
                       or not re.fullmatch(r"(schema\.json|[0-9]+\.npy)", entry.filename) for entry in entries)):
            raise ValueError("Unexpected skops archive layout")


def _validate_identity(identity: dict) -> Experiment:
    _expect_keys(identity, ("version", "algorithm", "experiment", "estimator_parameters", "dataset_fingerprint",
                            "corpus_fingerprint", "dataset_configuration", "input", "training_cohort",
                            "training_reference_fingerprint", "raw_dimension", "retained_dimension", "preprocessing",
                            "preprocessing_fingerprint", "environment", "resolved", "experiment_id",
                            "model_fingerprint"))
    if identity["version"] != MODEL_VERSION or identity["algorithm"] != ALGORITHM:
        raise ValueError("Unsupported model schema or algorithm")
    for key in ("dataset_fingerprint", "corpus_fingerprint", "training_reference_fingerprint",
                "preprocessing_fingerprint", "experiment_id", "model_fingerprint"):
        _fingerprint(identity[key])
    _match(identity["environment"], runtime(), "Incompatible ML dependencies, Python or platform")
    _expect_keys(identity["experiment"], ("variant", "cohort", "seed"))
    experiment = Experiment(**identity["experiment"])
    _match(identity["estimator_parameters"], experiment.estimator, "Incompatible estimator configuration")
    config = configuration(identity["dataset_configuration"])
    if config.statistics != experiment.statistics or config.cohort != experiment.cohort:
        raise ValueError("Incompatible experiment features or training cohort")
    _match(identity["input"], feature_contract(identity["dataset_configuration"]), "Incompatible feature manifest")
    fitted = identity["preprocessing"]
    _expect_keys(fitted, ("version", "training_rows", "training_fingerprint", "configuration_fingerprint",
                          "columns", "output_columns"))
    expected = columns(experiment.statistics)
    if (fitted["version"] != "authentication_preprocessing_v1"
            or type(fitted["training_rows"]) is not int or fitted["training_rows"] < 1
            or len(fitted["columns"]) != len(expected) or identity["raw_dimension"] != len(expected)
            or fitted["configuration_fingerprint"] != digest(identity["dataset_configuration"])
            or identity["preprocessing_fingerprint"] != digest(fitted)):
        raise ValueError("Incompatible preprocessing provenance")
    _fingerprint(fitted["training_fingerprint"])
    retained = []
    for spec, item in zip(expected, fitted["columns"], strict=True):
        _expect_keys(item, ("name", "transform", "disposition", "imputation"))
        if (item["name"] != spec.name or item["transform"] != spec.transform
                or item["disposition"] not in ("retain", "constant", "all_null")):
            raise ValueError("Incompatible preprocessing column order")
        keep = item["disposition"] == "retain"
        imputation = item["imputation"]
        if keep and spec.name in NULLABLE:
            if type(imputation) not in (int, float) or not isfinite(imputation):
                raise ValueError("Invalid fitted imputation")
        elif imputation is not None or (item["disposition"] == "all_null" and spec.name not in NULLABLE):
            raise ValueError("Invalid fitted column disposition")
        if keep:
            retained.append(spec.name)
    if not retained or retained != fitted["output_columns"] or len(retained) != identity["retained_dimension"]:
        raise ValueError("Incompatible retained feature dimensions")
    _match(identity["resolved"],
           {"estimators": 200, "samples_per_tree": min(256, fitted["training_rows"]),
            "input_features": len(retained), "offset": -0.5},
           "Incompatible resolved estimator parameters")
    cohort = identity["training_cohort"]
    if (cohort["policy"] != experiment.cohort or cohort["included"] != fitted["training_rows"]
            or cohort["label_cutoff_exclusive"] != identity["dataset_configuration"]["train_end"]):
        raise ValueError("Incompatible training cohort")
    if identity["experiment_id"] != digest({key: value for key, value in identity.items()
                                            if key not in ("experiment_id", "model_fingerprint")}):
        raise ValueError("Experiment identity fingerprint mismatch")
    return experiment


def write_model(name: str, model: FittedModel, *, root: Path = ROOT) -> dict:
    import skops.io as sio

    path = _artifact_path(name, root, create=True)
    blob = sio.dumps(model.estimator)
    _layout(blob)
    if len(blob) > MAX_ARCHIVE or set(sio.get_untrusted_types(data=blob)) - set(APPROVED_TYPES):
        raise ValueError("Trained archive contains unexpected types or exceeds size limit")
    path.mkdir(exist_ok=False)
    with (path / "forest.skops").open("xb") as stream:
        stream.write(blob)
    manifest = {"model": model.identity, "serialization": "skops",
                "archive_bytes": len(blob), "archive_sha256": sha256(blob).hexdigest(),
                "diagnostics": model.diagnostics}
    manifest["artifact_fingerprint"] = digest(manifest)
    with (path / "manifest.json").open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(encode(manifest) + "\n")
    return manifest


def load_model(name: str, expected: str, *, root: Path = ROOT, training: TrainingInputs | None = None,
               validated_dataset: dict | None = None) -> FittedModel:
    """Require an independently recorded artifact fingerprint before archive parsing."""
    _fingerprint(expected)
    path = _artifact_path(name, root)
    if {item.name for item in path.iterdir()} != {"manifest.json", "forest.skops"}:
        raise ValueError("Incomplete or unexpected model artifact files")
    manifest_path, archive_path = path / "manifest.json", path / "forest.skops"
    for item, size_limit in ((manifest_path, 1024**2), (archive_path, MAX_ARCHIVE)):
        if (item.is_symlink() or item.is_junction() or not item.is_file()
                or item.stat().st_nlink != 1 or item.stat().st_size > size_limit):
            raise ValueError("Unsafe or oversized model artifact file")
    manifest = read_json(manifest_path)
    _expect_keys(manifest, ("model", "serialization", "archive_bytes", "archive_sha256", "diagnostics",
                            "artifact_fingerprint"))
    content = {key: value for key, value in manifest.items() if key != "artifact_fingerprint"}
    if manifest["artifact_fingerprint"] != expected or digest(content) != expected:
        raise ValueError("Model artifact does not match independently approved fingerprint")
    identity = manifest["model"]
    experiment = _validate_identity(identity)
    if validated_dataset is not None:
        if training is not None:
            raise ValueError("Provide either a validated dataset or prepared training inputs")
        training = _prepare_validated(validated_dataset, experiment)
    if training is not None:
        _match({key: identity[key] for key in training.metadata}, training.metadata,
               "Model does not match validated training dataset or preprocessing")
    _fingerprint(manifest["archive_sha256"])
    with archive_path.open("rb") as stream:
        blob = stream.read(MAX_ARCHIVE + 1)
    if (manifest["serialization"] != "skops" or type(manifest["archive_bytes"]) is not int
            or not 0 < len(blob) <= MAX_ARCHIVE or len(blob) != manifest["archive_bytes"]
            or sha256(blob).hexdigest() != manifest["archive_sha256"]):
        raise ValueError("Model archive integrity mismatch")
    _layout(blob)

    import skops.io as sio
    from sklearn.ensemble import IsolationForest

    if set(sio.get_untrusted_types(data=blob)) - set(APPROVED_TYPES):
        raise ValueError("Model archive contains unapproved types")
    estimator = sio.loads(blob, trusted=list(APPROVED_TYPES))
    if type(estimator) is not IsolationForest:
        raise ValueError("Unexpected estimator type")
    _match(resolved(estimator), identity["resolved"], "Model resolved parameters differ from manifest")
    if state_digest(estimator) != identity["model_fingerprint"]:
        raise ValueError("Model state fingerprint differs from manifest")
    return FittedModel(estimator, identity, manifest["diagnostics"], expected)
