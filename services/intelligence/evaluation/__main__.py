"""Calibrate, freeze and independently evaluate the offline authentication models."""

import argparse
from math import ceil
import os
from pathlib import Path
import platform
from statistics import median
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from zipfile import BadZipFile

from ..dataset.contract import encode
from .artifacts import ROOT, publish, read
from .protocol import PLAN_VERSION, REPORT_VERSION, input_identity, methodology, verify_inputs
from .workflow import calibrate_validation, run_challenge, run_test


def _inputs(parser):
    parser.add_argument("--dataset", type=Path, default=Path("ml-datasets/011a-development"))
    parser.add_argument("--corpus", type=Path, default=Path("ml-datasets/011a-development.json"))


def _approval(parser):
    parser.add_argument("--plan", required=True)
    parser.add_argument("--expected", required=True, help="Independently recorded frozen plan fingerprint")


def _bench(args, plan):
    if args.repetitions < 2:
        raise ValueError("Benchmark requires at least two repetitions")
    ROOT.mkdir(exist_ok=True)
    if ROOT.is_symlink() or ROOT.is_junction():
        raise ValueError("Evaluation benchmark root cannot be redirected")
    samples = []
    for _ in range(args.repetitions):
        timings = {}
        start = perf_counter()
        inputs = verify_inputs(args.dataset, args.corpus, timings=timings)
        validation_times = {}
        candidate, validation = calibrate_validation(*inputs, timings=validation_times)
        if candidate["fingerprint"] != args.expected:
            raise ValueError("Benchmark reproduced a different validation plan")
        test_times = {}
        test = run_test(plan, args.expected, *inputs, timings=test_times)
        challenge_start = perf_counter()
        challenge = run_challenge(plan, args.expected, inputs[0], inputs[2], inputs[3], timings=timings)
        timings["challenge_total"] = perf_counter() - challenge_start
        generation_start = perf_counter()
        with TemporaryDirectory(prefix="benchmark-", dir=ROOT) as output:
            for name, value in zip(("validation", "test", "challenge"), (validation, test, challenge), strict=True):
                publish(name, value, root=Path(output))
        timings["report_publication"] = perf_counter() - generation_start
        timings.update({"validation_" + key if not key.startswith("validation_") else key: value
                        for key, value in validation_times.items()})
        timings.update({"test_" + key if not key.startswith("test_") else key: value
                        for key, value in test_times.items()})
        timings["total"] = perf_counter() - start
        samples.append(timings)
    summary = {}
    for name in samples[0]:
        values = sorted(sample[name] for sample in samples)
        summary[name] = {"median": median(values), "p90": values[ceil(.9 * len(values)) - 1], "max": values[-1]}
    return {"environment": inputs[3], "os": platform.platform(), "logical_cpus": os.cpu_count(),
            "processor": os.environ.get("PROCESSOR_IDENTIFIER") or platform.processor(),
            "samples": args.repetitions, "validation_rows": 711, "test_rows": 714,
            "challenge_rows": challenge["result"]["rows"], "seconds": summary,
            "report_fingerprints": [value["fingerprint"] for value in (validation, test, challenge)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("schema")
    _inputs(commands.add_parser("doctor"))
    calibration = commands.add_parser("calibrate")
    _inputs(calibration)
    calibration.add_argument("name", help="Output plan name. Validation report uses NAME-validation.")
    for command in ("test", "challenge", "benchmark", "demo"):
        sub = commands.add_parser(command)
        _inputs(sub)
        _approval(sub)
        if command in ("test", "challenge"):
            sub.add_argument("name")
        elif command == "benchmark":
            sub.add_argument("--repetitions", type=int, default=3)
        else:
            sub.add_argument("--portal", action="store_true")
    for command in ("inspect", "validate"):
        sub = commands.add_parser(command)
        sub.add_argument("name")
        sub.add_argument("--expected")
    args = parser.parse_args()
    try:
        if args.command == "schema":
            result = {"plan_version": PLAN_VERSION, "report_version": REPORT_VERSION, "protocol": methodology()}
        elif args.command in ("validate", "inspect"):
            content = read(args.name, expected=args.expected)
            result = content if args.command == "inspect" else {"valid": True, "fingerprint": content["fingerprint"]}
        elif args.command == "benchmark":
            result = _bench(args, read(args.plan, expected=args.expected))
        else:
            inputs = verify_inputs(args.dataset, args.corpus)
            if args.command == "doctor":
                result = input_identity(inputs[0], inputs[2], inputs[3])
            elif args.command == "calibrate":
                plan, validation = calibrate_validation(*inputs)
                # Publish the validation report before the plan becomes available to final evaluation.
                publish(args.name + "-validation", validation)
                publish(args.name, plan)
                result = {"plan": plan["fingerprint"], "validation": validation["fingerprint"],
                          "selection": plan["selection"]}
            else:
                plan = read(args.plan, expected=args.expected)
                if args.command == "demo":
                    from .demonstrations import demonstrate
                    result = demonstrate(plan, args.expected, *inputs, portal=args.portal)
                    print(encode(result))
                    return 0 if all(item["passed"] for item in result.values()) else 1
                report = (run_test(plan, args.expected, *inputs) if args.command == "test"
                          else run_challenge(plan, args.expected, inputs[0], inputs[2], inputs[3]))
                publish(args.name, report)
                result = {"partition": report["partition"], "report": report["fingerprint"],
                          "rows": report["result"]["rows"], "plan": args.expected}
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, BadZipFile) as error:
        print(encode({"status": "rejected", "reason": str(error)}), file=sys.stderr)
        return 2
    print(encode(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
