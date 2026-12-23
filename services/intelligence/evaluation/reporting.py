"""Native, common-population, paired, episode and error reports."""

from collections import Counter, defaultdict
from datetime import datetime
from statistics import median

from ..dataset.contract import columns, digest
from .metrics import decisions, metrics, paired_bootstrap, ranking, ratio
from .protocol import OBJECTIVES, RANK_NAMES, RULE_NAMES, SLICES, STAT_NAMES, objective_label


def row_labels(rows, objective):
    return [objective_label(row.annotation, objective) for row in rows]


def _feature_values(row) -> dict:
    return {col.name: value for col, value in zip(columns(True), row.values, strict=True)}


def _slices(row) -> set[str]:
    values = _feature_values(row)
    evidence = row.evidence["B"]
    novel = row.baseline["unfamiliar_device"] or row.baseline["unfamiliar_ip"]
    candidate = {
        "established_seen": (row.lineage["generalization"] == "represented_in_training"
                             and values["observed_hour_mass"] is not None),
        "held_out_account": row.lineage["generalization"] == "held_out_account",
        "held_out_namespace": row.lineage["generalization"] == "held_out_namespace",
        "cold_start": evidence["cold_start"] is True,
        "missing_browser": not evidence["browser_present"],
        "missing_ip": not evidence["ip_present"],
        "missing_both": not evidence["browser_present"] and not evidence["ip_present"],
        "stat_available": evidence["statistical_measurements"] == "available",
        "stat_unavailable": evidence["statistical_measurements"] != "available",
        "familiar": values["device_success_frequency_prev_30d"] not in (None, 0)
                    and values["ip_success_frequency_prev_30d"] not in (None, 0),
        "unfamiliar": novel,
        "legitimate_change": row.annotation["scenario"].startswith("legitimate_"),
        "security_scenario": row.annotation["category"] == "security_scenario",
        "compromise_mimic": row.annotation["scenario"] == "compromise_mimic",
    }
    return {key for key, active in candidate.items() if active}


def _episode_results(rows, labels, flags, onsets):
    groups = defaultdict(list)
    for row, label, flag in zip(rows, labels, flags, strict=True):
        episode = row.annotation["episode"]
        if episode is not None:
            timestamp = row.lineage["timestamp"]
            stamp = datetime.fromisoformat(timestamp) if isinstance(timestamp, str) else timestamp
            groups[episode].append((stamp, label, flag))
    detected, positive, legitimate_flagged, negative, unknown, duplicate_flags = 0, 0, 0, 0, 0, 0
    delays, flags_per_detected = [], []
    for episode, members in groups.items():
        flagged = [stamp for stamp, _, flag in members if flag is True]
        duplicate_flags += max(0, len(flagged) - 1)
        if any(label is True for _, label, _ in members):
            positive += 1
            if flagged:
                detected += 1
                flags_per_detected.append(len(flagged))
                delays.append((min(flagged) - onsets[episode]).total_seconds())
        elif all(label is False for _, label, _ in members):
            negative += 1
            legitimate_flagged += bool(flagged)
        else:
            unknown += 1
    return {"positive_episodes": positive, "detected_positive_episodes": detected,
            "episode_recall": ratio(detected, positive), "negative_episodes": negative,
            "negative_episodes_flagged": legitimate_flagged, "unknown_episodes": unknown,
            "duplicate_flags_in_annotated_episodes": duplicate_flags,
            "flags_per_detected_episode": flags_per_detected, "seconds_to_first_flag": sorted(delays)}


def _examples(rows, labels, selections):
    result = defaultdict(list)
    selected = selections["B"]
    for row, label, flag in zip(rows, labels, selected, strict=True):
        keys = []
        if label is not None:
            keys.append(("true_" if label == flag else "false_") + ("positive" if flag else "negative"))
        if row.baseline["any_stat"] is None:
            keys.append("statistical_abstention")
        if flag != row.baseline["any_rule"]:
            keys.append("ml_rule_disagreement")
        for key in keys:
            if len(result[key]) < 2:
                result[key].append({"reference": row.key, "scenario": row.annotation["scenario"],
                                    "category": row.annotation["category"], "objective_label": label,
                                    "operating_decision": flag, "scores": row.scores,
                                    "evidence": row.evidence["B"], "rules": row.baseline["rule_findings"],
                                    "statistics": row.baseline["stat_status"], "features": _feature_values(row)})
    return dict(result)


def _overlap(labels, rule, stat, ml):
    patterns = Counter()
    incremental_tp = incremental_fp = lost_tp = 0
    for label, r, s, m in zip(labels, rule, stat, ml, strict=True):
        policies = [name for name, active in (("rule", r), ("stat", s), ("ml", m)) if active]
        patterns["+".join(policies) or "none"] += 1
        incremental_tp += label is True and m is True and r is not True
        incremental_fp += label is False and m is True and r is not True
        lost_tp += label is True and r is True and m is not True
    return {"overlap": dict(patterns), "ml_extra_known_positives_vs_any_rule": incremental_tp,
            "ml_extra_known_negatives_vs_any_rule": incremental_fp, "rule_known_positives_missed_by_ml": lost_tp}


def _subset(items, indices):
    return [items[index] for index in indices]


def build_report(rows, thresholds, onsets, *, timelines: dict | None = None) -> dict:
    from time import perf_counter

    start = perf_counter()
    native = {key: [row.baseline[key] for row in rows] for key in (*RULE_NAMES, *STAT_NAMES)}
    rank_values = {key: [row.baseline[key + "_rank" if key in STAT_NAMES else key] for row in rows]
                   for key in RANK_NAMES if key not in ("A", "B", "C")}
    rank_values.update({key: [row.scores[key] for row in rows] for key in ("A", "B", "C")})
    common = [index for index, row in enumerate(rows)
              if row.baseline["stat_hour"] is not None and row.baseline["stat_frequency"] is not None]
    grouped = defaultdict(list)
    for index, row in enumerate(rows):
        for name in _slices(row):
            grouped[name].append(index)
        grouped["scenario/" + row.annotation["scenario"]].append(index)
    scopes = [(row.lineage["namespace_id"], row.lineage["account_id"]) for row in rows]
    results = {}
    bootstrap_time = 0.0
    for objective in OBJECTIVES:
        labels = row_labels(rows, objective)
        ml_flags = {key: {point: decisions(rank_values[key], frozen["threshold"]) for point, frozen in points.items()}
                    for key, points in thresholds[objective].items()}
        primary = {key: points["fpr_05"] for key, points in ml_flags.items()}
        primary_detectors = native | primary
        report = {
            "baselines": {key: metrics(labels, flags) for key, flags in native.items()},
            "models": {key: {point: metrics(labels, flags) | {
                "threshold": thresholds[objective][key][point]["threshold"],
                "threshold_fingerprint": thresholds[objective][key][point]["threshold_fingerprint"],
            } for point, flags in points.items()} for key, points in ml_flags.items()},
            "ranking": {key: ranking(labels, scores) for key, scores in rank_values.items()},
            "common": {"rows": len(common),
                       "operating_points": {key: metrics(_subset(labels, common), _subset(flags, common))
                                            for key, flags in primary_detectors.items()},
                       "ranking": {key: ranking(_subset(labels, common), _subset(scores, common))
                                   for key, scores in rank_values.items()}},
            "slices": {name: {key: metrics(_subset(labels, grouped[name]), _subset(flags, grouped[name]))
                              for key, flags in primary_detectors.items()}
                       for name in dict.fromkeys((*SLICES, *sorted(grouped)))},
            "episodes": {key: _episode_results(rows, labels, flags, onsets)
                         for key, flags in primary_detectors.items()},
            "overlap": {key: _overlap(labels, native["any_rule"], native["any_stat"], flags)
                        for key, flags in primary.items()},
            "examples": _examples(rows, labels, primary),
        }
        uncertainty_start = perf_counter()
        report["paired_uncertainty"] = {f"{a}_to_{b}": paired_bootstrap(
            labels, primary_detectors[a], primary_detectors[b], scopes,
        ) for a, b in (("A", "B"), ("B", "C"), ("any_rule", "A"), ("any_rule", "B"))}
        bootstrap_time += perf_counter() - uncertainty_start
        results[objective] = report
    if timelines is not None:
        timelines.update(metrics=perf_counter() - start - bootstrap_time, uncertainty=bootstrap_time)
    return {
        "rows": len(rows), "membership_fingerprint": digest([row.key for row in rows]),
        "objectives": results,
        "score_distributions": {key: {"min": min(values), "median": median(values), "max": max(values)}
                                for key, values in rank_values.items() if key in ("A", "B", "C")},
        "statistical_states": {"hour": dict(Counter(row.baseline["stat_status"][0] for row in rows)),
                               "frequency": dict(Counter(row.baseline["stat_status"][1] for row in rows))},
    }
