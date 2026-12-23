"""Isolated offline runtime measurements on selected authentication histories."""

from math import ceil
from pathlib import Path
import os
import platform
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter
import tracemalloc

from .artifacts import ROOT, load_model, write_model
from .contract import Experiment, runtime
from .scoring import ScoringRow, score_batch, score_one
from .training import _prepare_validated, fit, load_dataset


def _measure(root, path, expected, experiment, size, corpus):
    start = perf_counter()
    dataset = load_dataset(path, corpus=corpus, expected=expected)
    validated = perf_counter()
    inputs = _prepare_validated(dataset, experiment, limit=size)
    prepared = perf_counter()
    timings = {}
    model = fit(inputs, timings=timings)
    fitted = perf_counter()
    manifest = write_model("benchmark", model, root=root)
    serialized = perf_counter()
    loaded = load_model("benchmark", manifest["artifact_fingerprint"], root=root, training=inputs)
    loaded_at = perf_counter()
    contract = loaded.identity["input"]
    rows = [ScoringRow(row) for row in inputs.rows]
    score_one(loaded, contract, rows[0])
    start_single = perf_counter()
    first = score_one(loaded, contract, rows[0])
    single = perf_counter() - start_single
    start_batch = perf_counter()
    batch = score_batch(loaded, contract, rows)
    duration = perf_counter() - start_batch
    if first.anomaly_score != batch[0].anomaly_score:
        raise ValueError("Benchmark single and batch scores disagree")
    return {"validation": validated - start, "preprocessing": prepared - validated + timings["transform"],
            "estimator_fit": model.diagnostics["fit_seconds"], "serialization": serialized - fitted,
            "loading": loaded_at - serialized, "single_row": single, "batch": duration,
            "batch_rows_per_second": len(rows) / duration, "artifact_bytes": manifest["archive_bytes"],
            "dimensions": [inputs.metadata["raw_dimension"], inputs.metadata["retained_dimension"]]}


def benchmark_models(path: Path, expected: str, experiment: Experiment, sizes: list[int], repetitions: int,
                     *, corpus: Path | None = None, memory: bool = False) -> dict:
    if repetitions < 1:
        raise ValueError("Benchmark repetitions must be positive")
    ROOT.mkdir(exist_ok=True)
    if ROOT.is_symlink() or ROOT.is_junction():
        raise ValueError("Benchmark root cannot be redirected")
    dataset = load_dataset(path, expected=expected)
    inputs = _prepare_validated(dataset, experiment)
    maximum = len(inputs.rows)
    if any(not 1 <= size <= maximum for size in sizes):
        raise ValueError("Benchmark size exceeds the selected training cohort")
    fit(_prepare_validated(dataset, experiment, limit=min(100, maximum)))  # Estimator warm-up.
    results = []
    for size in dict.fromkeys([*sizes, maximum]):
        samples = []
        limit = None if size == maximum else size
        for _ in range(repetitions):
            with TemporaryDirectory(prefix="benchmark-", dir=ROOT) as directory:
                samples.append(_measure(Path(directory), path, expected, experiment, limit, corpus))
        peak = None
        if memory:
            selected = _prepare_validated(dataset, experiment, limit=limit)
            tracemalloc.start()
            try:
                fit(selected)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        metrics = {}
        for key in samples[0]:
            if key != "dimensions":
                values = sorted(sample[key] for sample in samples)
                metrics[key] = {"median": median(values), "p90": values[ceil(len(values) * .9) - 1],
                                "maximum": values[-1]}
        results.append({"training_rows": size, "dimensions": samples[0]["dimensions"], "samples": repetitions,
                        "metrics": metrics, "peak_python_fit_bytes": peak})
    return {"environment": runtime(), "os": platform.platform(), "logical_cpus": os.cpu_count(),
            "processor": os.environ.get("PROCESSOR_IDENTIFIER") or platform.processor(),
            "dataset_fingerprint": expected, "experiment": experiment.variant, "results": results}
