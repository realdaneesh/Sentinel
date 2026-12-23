"""Build and inspect controlled authentication datasets locally."""

import argparse
from dataclasses import asdict, replace
from datetime import datetime
from math import ceil
import os
from pathlib import Path
import platform
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter
import tracemalloc

from ..history_context import utc
from .artifacts import read_corpus, read_dataset, read_json, validate_dataset, write_corpus, write_dataset
from .builder import build, canonical_corpus
from .contract import DatasetConfig, encode, schema
from .corpus import Generation, generate

ROOT = Path("ml-datasets")


def _stamp(text: str) -> datetime:
    return utc(datetime.fromisoformat(text))


def _output(name: str) -> Path:
    if Path(name).name != name or name in ("", ".", "..") or ":" in name:
        raise ValueError("Output must be one name under ml-datasets")
    ROOT.mkdir(exist_ok=True)
    if ROOT.is_symlink() or ROOT.is_junction():
        raise ValueError("Dataset output root must be local")
    return ROOT / name


def _default_boundaries(corpus, warmup_end=None):
    stamps = sorted(item.event.timestamp for item in corpus.observations
                    if warmup_end is None or item.event.timestamp >= warmup_end)
    if len(stamps) < 3:
        raise ValueError("Provide enough observations for all three chronological partitions")
    return stamps[7 * len(stamps) // 10], stamps[85 * len(stamps) // 100]


def _workload(size: int):
    settings = Generation(namespaces=min(3, size // 20), accounts=max(4, min(50, size // 12)), days=90,
                          attempts_per_day=4, scenario_rate=0)
    start = perf_counter()
    corpus = canonical_corpus(generate(settings))
    if size > len(corpus.observations):
        raise ValueError("Requested benchmark size exceeds configured corpus")
    indices = [i * len(corpus.observations) // size for i in range(size)]
    observations = tuple(corpus.observations[index] for index in indices)
    keys = {item.event.event_id for item in observations}
    corpus = replace(corpus, observations=observations,
                     targets=tuple(row for row in corpus.targets if row.event_id in keys),
                     labels=tuple(row for row in corpus.labels if row.event_id in keys),
                     decisions=tuple(row for row in corpus.decisions if row.event_id in keys),
                     generation=corpus.generation | {"benchmark_samples": size})
    return corpus, perf_counter() - start


def benchmark(sizes: list[int], repetitions: int, *, memory: bool = False) -> dict:
    if not sizes or any(not 100 <= size <= 10000 for size in sizes) or repetitions < 1:
        raise ValueError("Benchmark requires sizes from 100 through 10000 and a positive repetition count")
    results = []
    _workload(100)
    for size in sizes:
        samples = []
        for _ in range(repetitions):
            start = perf_counter()
            corpus, generation = _workload(size)
            config = DatasetConfig(*_default_boundaries(corpus))
            phases = {"corpus_generation": generation}
            dataset = build(corpus, config, timings=phases)
            with TemporaryDirectory(prefix="benchmark-", dir=_output("benchmark-root").parent) as directory:
                path = Path(directory) / "dataset"
                phase_start = perf_counter()
                write_dataset(path, dataset)
                phases["serialization"] = perf_counter() - phase_start
                phase_start = perf_counter()
                quality = validate_dataset(read_dataset(path))
                phases["validation"] = perf_counter() - phase_start
            phases["total"] = perf_counter() - start
            phases["retained_rows_per_second"] = quality["retained_targets"] / phases["total"]
            samples.append(phases)
        start = perf_counter()
        reference = build(corpus, config, indexed=False)
        reference_seconds = perf_counter() - start
        peak = None
        if memory:
            tracemalloc.start()
            try:
                build(corpus, config)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        results.append({
            "observations": size, "targets": quality["targets"], "retained": quality["retained_targets"],
            "accounts": quality["accounts"], "namespaces": quality["namespaces"],
            "generation": corpus.generation, "configuration": asdict(config),
            "samples": repetitions, "reference_seconds": reference_seconds,
            "reference_equivalent": reference["manifest"]["dataset_fingerprint"] ==
                                    dataset["manifest"]["dataset_fingerprint"],
            "peak_traced_build_bytes": peak, "database_queries": 0,
            "metrics": {phase: {"median": median(values), "p90": values[ceil(len(values) * .9) - 1],
                                "maximum": values[-1]}
                        for phase in samples[0] if (values := sorted(item[phase] for item in samples))},
        })
    return {"python": platform.python_version(), "platform": platform.platform(),
            "processor": os.environ.get("PROCESSOR_IDENTIFIER") or platform.processor(),
            "logical_cpus": os.cpu_count(), "results": results}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    version = sub.add_parser("schema")
    version.add_argument("--base-only", action="store_true")
    corpus_parser = sub.add_parser("corpus")
    corpus_parser.add_argument("output")
    corpus_parser.add_argument("--preset", choices=("small", "development"), default="small")
    corpus_parser.add_argument("--seed", type=int)
    corpus_parser.add_argument("--config", type=Path, help="JSON Generation field overrides")
    dataset_parser = sub.add_parser("build")
    dataset_parser.add_argument("corpus", type=Path)
    dataset_parser.add_argument("output")
    for field in ("train-end", "validation-end", "warmup-end"):
        dataset_parser.add_argument(f"--{field}", type=_stamp)
    for field in ("embargo-seconds", "label-lookahead-seconds"):
        dataset_parser.add_argument(f"--{field}", type=int, default=0)
    dataset_parser.add_argument("--minimum-partition-rows", type=int, default=1)
    dataset_parser.add_argument("--held-account", action="append", nargs=2, default=[])
    dataset_parser.add_argument("--held-namespace", action="append", default=[])
    dataset_parser.add_argument("--availability", choices=("controlled_as_available", "corrected_event_time"),
                                default="controlled_as_available")
    dataset_parser.add_argument("--cohort", choices=("normal_only", "all_training"), default="normal_only")
    dataset_parser.add_argument("--base-only", action="store_true")
    dataset_parser.add_argument("--reference", action="store_true")
    check = sub.add_parser("validate")
    check.add_argument("dataset", type=Path)
    check.add_argument("--corpus", type=Path, help="Also verify all outputs using canonical reference replay")
    report = sub.add_parser("quality")
    report.add_argument("dataset", type=Path)
    sub.add_parser("demo")
    sub.add_parser("portal")
    bench = sub.add_parser("benchmark")
    bench.add_argument("--sizes", type=int, nargs="+", default=[100, 1000, 5000, 10000])
    bench.add_argument("--repetitions", type=int, default=2)
    bench.add_argument("--memory", action="store_true")
    args = parser.parse_args()
    success = True
    try:
        if args.mode == "schema":
            result = schema(not args.base_only)
        elif args.mode == "corpus":
            settings = {"namespaces": 3, "accounts": 50, "days": 75} if args.preset == "development" else {}
            if args.config:
                settings.update(read_json(args.config))
            if args.seed is not None:
                settings["seed"] = args.seed
            corpus = generate(Generation(**settings))
            path = _output(args.output)
            write_corpus(path, corpus)
            result = {"corpus": corpus.corpus_id, "observations": len(corpus.observations), "path": str(path)}
        elif args.mode == "build":
            corpus = read_corpus(args.corpus)
            if (args.train_end is None) != (args.validation_end is None):
                raise ValueError("Provide both chronological boundaries or let the builder derive both")
            boundaries = (_default_boundaries(corpus, args.warmup_end) if args.train_end is None
                          else (args.train_end, args.validation_end))
            config = DatasetConfig(*boundaries, args.warmup_end, args.embargo_seconds, args.label_lookahead_seconds,
                                   args.minimum_partition_rows, tuple(args.held_account), tuple(args.held_namespace),
                                   args.availability, not args.base_only, args.cohort)
            dataset = build(corpus, config, indexed=not args.reference)
            validate_dataset(dataset)
            path = _output(args.output)
            write_dataset(path, dataset)
            result = {"dataset_fingerprint": dataset["manifest"]["dataset_fingerprint"], "path": str(path),
                      "partition_sizes": dataset["quality"]["partition_sizes"]}
        elif args.mode in ("validate", "quality"):
            dataset = read_dataset(args.dataset)
            corpus = read_corpus(args.corpus) if getattr(args, "corpus", None) else None
            result = validate_dataset(dataset, corpus=corpus)
            if args.mode == "validate":
                result = {"valid": True, "dataset_fingerprint": dataset["manifest"]["dataset_fingerprint"],
                          "reference_replay": corpus is not None}
        elif args.mode == "demo":
            from .demonstrations import demonstrate

            result = demonstrate()
            success = all(item["passed"] for item in result.values())
        elif args.mode == "portal":
            from .portal import verify_portal

            result = verify_portal()
            success = result["passed"]
        else:
            result = benchmark(args.sizes, args.repetitions, memory=args.memory)
            success = all(item["reference_equivalent"] for item in result["results"])
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")
    print(encode(result))
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
