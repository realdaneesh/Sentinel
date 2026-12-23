"""Tie-aware binary metrics and validation-only threshold selection."""

from collections import defaultdict
from fractions import Fraction
from itertools import groupby
from math import isfinite, sqrt
from random import Random

from ..dataset.contract import digest
from .protocol import BOOTSTRAP_REPETITIONS, BOOTSTRAP_SEED, POINTS


def ratio(a: int | float, b: int | float) -> float | None:
    return a / b if b else None


def wilson(success: int, total: int) -> list[float] | None:
    if not total:
        return None
    z = 1.959963984540054
    p = success / total
    center = p + z * z / (2 * total)
    half = z * sqrt((p * (1 - p) + z * z / (4 * total)) / total)
    factor = 1 + z * z / total
    return [max(0.0, (center - half) / factor), min(1.0, (center + half) / factor)]


def metrics(labels: list, decisions: list) -> dict:
    tp = fp = tn = fn = positive = negative = scored = 0
    for label, decision in zip(labels, decisions, strict=True):
        positive += label is True
        negative += label is False
        scored += decision is not None
        if label is None or decision is None:
            continue
        tp += label and decision
        fp += not label and decision
        tn += not label and not decision
        fn += label and not decision
    recall, specificity = ratio(tp, tp + fn), ratio(tn, tn + fp)
    alerted = sum(value is True for value in decisions)
    return {
        "rows": len(labels), "positive": positive, "negative": negative,
        "unknown": len(labels) - positive - negative, "prevalence": ratio(positive, positive + negative),
        "scored": scored, "abstained": len(labels) - scored, "coverage": ratio(scored, len(labels)),
        "known_coverage": ratio(tp + fp + tn + fn, positive + negative),
        "positive_abstentions": positive - tp - fn, "negative_abstentions": negative - fp - tn,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": ratio(tp, tp + fp), "recall": recall, "specificity": specificity,
        "fpr": ratio(fp, fp + tn), "fnr": ratio(fn, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "balanced_accuracy": None if recall is None or specificity is None else (recall + specificity) / 2,
        "overall_recall": ratio(tp, positive), "overall_fpr": ratio(fp, negative),
        "wilson_95": {"precision": wilson(tp, tp + fp), "overall_recall": wilson(tp, positive),
                      "overall_fpr": wilson(fp, negative)},
        "flagged": alerted, "flags_per_1000": ratio(1000 * alerted, len(labels)),
        "unknown_flagged": alerted - tp - fp,
    }


def _sweep(labels: list, scores: list) -> tuple[int, int, list[tuple]]:
    ranked = []
    for label, score in zip(labels, scores, strict=True):
        if score is not None:
            if type(score) not in (int, float) or not isfinite(score):
                raise ValueError("Ranking scores must be finite")
            if label is not None:
                ranked.append((score, label))
    ranked.sort(reverse=True, key=lambda pair: pair[0])
    positive = sum(label for _, label in ranked)
    negative = len(ranked) - positive
    candidates = [(None, 0, 0)]
    tp = fp = 0
    for cut, group in groupby(ranked, key=lambda pair: pair[0]):
        for _, label in group:
            tp += label
            fp += not label
        candidates.append((cut, tp, fp))
    return positive, negative, candidates


def decisions(scores: list, threshold: float | None) -> list:
    return [None if score is None else threshold is not None and score >= threshold for score in scores]


def ranking(labels: list, scores: list) -> dict:
    p, n, candidates = _sweep(labels, scores)
    roc, pr = [], []
    ap = auc = last_recall = last_fpr = 0.0
    for cut, tp, fp in candidates:
        recall, fpr, precision = ratio(tp, p), ratio(fp, n), ratio(tp, tp + fp)
        if p:
            pr.append([cut, recall, 1.0 if cut is None else precision])
            if precision is not None:
                ap += (recall - last_recall) * precision
        if p and n:
            roc.append([cut, fpr, recall])
            auc += (fpr - last_fpr) * (recall + last_recall) / 2
            last_fpr = fpr
        if p:
            last_recall = recall
    return {"evaluated": p + n, "positive": p, "negative": n, "prevalence": ratio(p, p + n),
            "roc_auc": auc if p and n else None, "average_precision": ap if p else None,
            "roc": roc, "precision_recall": pr}


def calibrate(labels: list, scores: list) -> dict:
    p, n, candidates = _sweep(labels, scores)
    result = {}
    for point, budget in POINTS.items():
        cap = n * budget // 100 if budget is not None else None
        if not p or not n:
            selected = candidates[0]
        elif budget is None:
            selected = max(candidates, key=lambda row: (Fraction(2 * row[1], p + row[1] + row[2]),
                                                       row[1], -row[2]))
        else:
            selected = max((row for row in candidates if row[2] <= cap), key=lambda row: (row[1], -row[2]))
        threshold, tp, _ = selected
        entry = {"threshold": threshold, "fpr_budget_percent": budget, "allowed_fp": cap,
                 "no_positive_detection": tp == 0, "validation": metrics(labels, decisions(scores, threshold))}
        entry["threshold_fingerprint"] = digest(entry)
        result[point] = entry
    return result


def paired_bootstrap(labels: list, first: list, second: list, scopes: list) -> dict:
    """Account-cluster paired operational recall and FPR differences (second minus first)."""
    counts = defaultdict(lambda: [0, 0, 0, 0])
    for label, a, b, scope in zip(labels, first, second, scopes, strict=True):
        fields = counts[scope]
        if label is not None:
            i = 0 if label else 2
            fields[i] += 1
            fields[i + 1] += (b is True) - (a is True)
    groups = [counts[key] for key in sorted(counts) if counts[key][0] or counts[key][2]]
    rng = Random(BOOTSTRAP_SEED)
    values = [[], []]
    if len(groups) >= 2:
        for _ in range(BOOTSTRAP_REPETITIONS):
            sampled = rng.choices(groups, k=len(groups))
            p, dp, n, dn = map(sum, zip(*sampled))
            if p:
                values[0].append(dp / p)
            if n:
                values[1].append(dn / n)
    intervals = {}
    for name, samples in zip(("recall_delta", "fpr_delta"), values, strict=True):
        samples.sort()
        intervals[name] = {"percentile_95": [samples[int((len(samples) - 1) * q)] for q in (.025, .975)]
                           if samples else None, "undefined_repetitions": BOOTSTRAP_REPETITIONS - len(samples)}
    return {"groups": len(groups), "seed": BOOTSTRAP_SEED, "repetitions": BOOTSTRAP_REPETITIONS,
            "unit": "scoped_account", **intervals}
