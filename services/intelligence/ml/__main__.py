"""Develop and verify offline authentication Isolation Forest models."""

import argparse
from dataclasses import asdict
from pathlib import Path
import sys
from zipfile import BadZipFile

from ..dataset.artifacts import read_json
from ..dataset.contract import encode
from .artifacts import load_model, write_model
from .contract import DEVELOPMENT_DATASET, Experiment, runtime, schema
from .scoring import ScoringRejected, ScoringRow, score_batch
from .training import _prepare_validated, fit, load_dataset

DEFAULT_DATASET = Path("ml-datasets/011a-development")


def doctor() -> dict:
    info = runtime()
    import numpy as np
    import skops.io as sio
    from sklearn.ensemble import IsolationForest
    from .artifacts import APPROVED_TYPES

    sample = np.array([[0.0, 1.0], [1.0, 0.0], [1.0, 1.0]], dtype=np.float32)
    estimator = IsolationForest(n_estimators=5, random_state=42, n_jobs=1).fit(sample)
    archive = sio.dumps(estimator)
    unknown = sio.get_untrusted_types(data=archive)
    if set(unknown) - set(APPROVED_TYPES):
        raise ValueError("Smoke-test artifact contains unapproved types")
    scores = estimator.score_samples(sample)
    restored = sio.loads(archive, trusted=list(APPROVED_TYPES))
    if not np.isfinite(scores).all() or not np.array_equal(scores, restored.score_samples(sample)):
        raise RuntimeError("Isolation Forest smoke test failed")
    return info | {"smoke_test": "passed", "explicit_archive_types": sorted(unknown)}


def _options(parser) -> None:
    parser.add_argument("--variant", choices=("base", "extended"), default="base")
    parser.add_argument("--cohort", choices=("normal_only", "all_training"), default="normal_only")
    parser.add_argument("--seed", type=int, default=42)


def _dataset(parser) -> None:
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--corpus", type=Path, help="Also verify using Task 011A reference replay")
    parser.add_argument("--dataset-fingerprint", default=DEVELOPMENT_DATASET)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor")
    sub.add_parser("schema")
    describe = sub.add_parser("experiment")
    _options(describe)
    train = sub.add_parser("train")
    train.add_argument("name")
    _options(train)
    _dataset(train)
    for name in ("validate", "score"):
        command = sub.add_parser(name)
        command.add_argument("name")
        command.add_argument("--expected", required=True, help="Independently recorded artifact fingerprint")
        _dataset(command)
        if name == "score":
            command.add_argument("--limit", type=int, default=3, help="Number of verified training rows")
            command.add_argument("--input", type=Path, help="Explicitly approved controlled numerical input JSON")
    demo = sub.add_parser("demo")
    demo.add_argument("--portal", action="store_true", help="Run the genuine fictional disposable portal check")
    benchmark = sub.add_parser("benchmark")
    _options(benchmark)
    _dataset(benchmark)
    benchmark.add_argument("--sizes", type=int, nargs="+", default=[100, 1000])
    benchmark.add_argument("--repetitions", type=int, default=3)
    benchmark.add_argument("--memory", action="store_true")
    args = parser.parse_args()

    failure_status = "rejected"
    try:
        if args.command == "schema":
            result = schema()
        elif args.command == "doctor":
            result = doctor()
        elif args.command == "experiment":
            experiment = Experiment(args.variant, args.cohort, args.seed)
            result = {"experiment": asdict(experiment), "estimator_parameters": experiment.estimator}
        elif args.command == "demo":
            from .demonstrations import demonstrate

            result = demonstrate(portal=args.portal)
            print(encode(result))
            return 0 if all(item["passed"] for item in result.values()) else 1
        elif args.command == "benchmark":
            from .benchmark import benchmark_models

            result = benchmark_models(args.dataset, args.dataset_fingerprint,
                                      Experiment(args.variant, args.cohort, args.seed),
                                      args.sizes, args.repetitions, corpus=args.corpus, memory=args.memory)
        else:
            dataset = load_dataset(args.dataset, corpus=args.corpus, expected=args.dataset_fingerprint)
            if args.command == "train":
                inputs = _prepare_validated(dataset, Experiment(args.variant, args.cohort, args.seed))
                manifest = write_model(args.name, fit(inputs))
                result = {"name": args.name, **manifest}
            else:
                failure_status = "model_unavailable"
                model = load_model(args.name, args.expected, validated_dataset=dataset)
                if args.command == "validate":
                    result = {"valid": True, "artifact_fingerprint": model.artifact_fingerprint,
                              "model_fingerprint": model.identity["model_fingerprint"],
                              "experiment_id": model.identity["experiment_id"]}
                else:
                    failure_status = "invalid_input"
                    contract = model.identity["input"]
                    if args.input is not None:
                        provided = read_json(args.input)
                        if type(provided) is not dict or provided.keys() != {"contract", "rows"}:
                            raise ValueError("Expected scoring input contract and rows")
                        contract = provided["contract"]
                        rows = [ScoringRow(**row) for row in provided["rows"]]
                    else:
                        inputs = _prepare_validated(dataset, Experiment(**model.identity["experiment"]))
                        if not 1 <= args.limit <= len(inputs.rows):
                            raise ValueError("Invalid number of training reference scores")
                        rows = [ScoringRow(values, key, dataset["lineage"][key]["prior_observations"])
                                for key, values in zip(inputs.references[:args.limit], inputs.rows[:args.limit])]
                    result = [asdict(score) for score in score_batch(model, contract, rows)]
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, ImportError, BadZipFile) as error:
        status = error.status if isinstance(error, ScoringRejected) else failure_status
        print(encode({"status": status, "reason": str(error)}), file=sys.stderr)
        return 2
    print(encode(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
