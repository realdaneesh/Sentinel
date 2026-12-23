"""Replay the existing detectors against scoped canonical history."""

from bisect import bisect_right
from collections import defaultdict
from dataclasses import asdict, dataclass
from time import perf_counter

from ...detection.risk_scoring import score_risk
from ...detection.rules import WINDOW, detect_failed_login_burst, detect_unfamiliar_login_event
from ..dataset.artifacts import configuration
from ..dataset.builder import ReplayIndex, _vector, evidence_lineage, sources, visible_history
from ..dataset.contract import Corpus, DatasetConfig, columns
from ..history_context import HistoryContext
from ..ml.scoring import ScoringRow, score_batch
from ..statistical_detector import evaluate_statistical_anomalies
from .protocol import RULE_MIN_HISTORY


@dataclass(frozen=True, slots=True)
class EvidenceRow:
    key: str
    annotation: dict
    lineage: dict
    values: list
    baseline: dict
    scores: dict
    evidence: dict


def _adapt(event):
    values = {"identity": event.account_id, "event_type": event.event_type, "timestamp": event.timestamp}
    values.update({key: getattr(event, key) for key in ("device_id", "ip_address") if getattr(event, key) is not None})
    return values


def deterministic(event, history, timestamp_peers=()) -> dict:
    adapted = _adapt(event)
    prior = [_adapt(item) for item in history]
    burst_window = [item for item in prior if item["timestamp"] >= event.timestamp - WINDOW]
    burst = detect_failed_login_burst([*burst_window, adapted, *map(_adapt, timestamp_peers)],
                                      event.account_id, now=event.timestamp)
    signals = [burst["rule_id"]] if burst["triggered"] else []
    if event.success:
        novelty = detect_unfamiliar_login_event(prior, adapted, event.account_id, now=event.timestamp,
                                                min_history=RULE_MIN_HISTORY)
        signals.extend(novelty["triggered_signals"])
    result = score_risk(signals)
    return {"failed_login_burst": burst["triggered"], "unfamiliar_device": "unfamiliar_device" in signals,
            "unfamiliar_ip": "unfamiliar_ip" in signals, "any_rule": bool(signals),
            "risk_score": result["risk_score"], "risk_medium": result["severity"] != "LOW",
            "risk_high": result["severity"] in ("HIGH", "CRITICAL"), "risk_critical": result["severity"] == "CRITICAL",
            "rule_findings": result["triggered_signals"]}


def statistics(event, history, config, eligibility) -> dict:
    evaluation = evaluate_statistical_anomalies(event, history, config=config.statistical,
                                                profile_config=config.profile, eligibility_policy=config.eligibility,
                                                decisions=eligibility)
    hour, frequency = (item.comparison for item in evaluation.findings)
    flags = [item.status == "ANOMALOUS" if item.available else None for item in (hour, frequency)]
    mass = hour.evidence.observed_hour_mass
    tail = frequency.evidence.empirical_upper_tail
    return {"stat_hour": flags[0], "stat_frequency": flags[1],
            "any_stat": None if flags == [None, None] else any(flags),
            "stat_hour_rank": None if mass is None else -mass,
            "stat_frequency_rank": None if tail is None else -tail,
            "stat_status": [hour.status, frequency.status],
            "stat_reasons": [hour.abstention_reason, frequency.abstention_reason]}


class Replay:
    def __init__(self, corpus: Corpus, config: DatasetConfig):
        self.config = config
        observations = sources(corpus)
        self.index = ReplayIndex(observations)
        self.sources = {item.event_id: item for item in observations}
        self.events = {item.event.event_id: item.event for item in corpus.observations}
        self.targets = {item.event_id: item for item in corpus.targets}
        self.corpus = corpus
        self.eligibility = defaultdict(list)
        for decision in corpus.decisions:
            self.eligibility[(decision.account.namespace_id, decision.account.account_id)].append(decision)

    def annotations(self, keys):
        references = set(keys)
        return {item.event_id: asdict(item) for item in self.corpus.labels if item.event_id in references}

    def episode_onsets(self, rows):
        # Source membership supplies the onset even when the first event was
        # excluded from evaluation. Crossing episodes do not enter either split.
        episodes = {row.annotation["episode"] for row in rows if row.annotation["episode"] is not None}
        onsets = {}
        for label in self.corpus.labels:
            if label.episode in episodes:
                stamp = self.sources[label.event_id].timestamp
                onsets[label.episode] = min(stamp, onsets.get(label.episode, stamp))
        return onsets

    def snapshot(self, key: str):
        item, target = self.sources[key], self.targets[key]
        scoped = self.index.prior(item, target)
        prior = visible_history(scoped, item, self.config)
        history = HistoryContext(tuple(self.events[row.event_id] for row in prior),
                                 target.complete_available_history, target.coverage_start)
        return item, target, prior, history

    def baseline(self, key: str, item, history: HistoryContext) -> dict:
        # The live event result uses the complete available account stream for rules
        # and includes available timestamp peers in the inclusive burst window.
        events, stamps = self.index.scopes[item.scope], self.index.timestamps[item.scope]
        inclusive = visible_history(events[:bisect_right(stamps, item.timestamp)], item, self.config)
        rule_prior = [self.events[row.event_id] for row in inclusive if row.timestamp < item.timestamp]
        peers = [self.events[row.event_id] for row in inclusive
                 if row.timestamp == item.timestamp and row.event_id != key]
        event = self.events[key]
        return deterministic(event, rule_prior, peers) | statistics(event, history, self.config,
                                                                    self.eligibility[item.scope])


def _score(rows: list[EvidenceRow], models: dict) -> None:
    names = [col.name for col in columns(True)]
    for key, model in models.items():
        contract = model.identity["input"]
        positions = [names.index(col["name"]) for col in contract["feature_manifest"]]
        batch = [ScoringRow([row.values[index] for index in positions], row.key, row.lineage["prior_observations"])
                 for row in rows]
        for row, scored in zip(rows, score_batch(model, contract, batch), strict=True):
            row.scores[key] = scored.anomaly_score
            row.evidence[key] = scored.evidence


def evaluate_partition(dataset: dict, replay: Replay, models: dict, partition: str,
                       *, timings: dict | None = None) -> list[EvidenceRow]:
    if partition not in ("validation", "test"):
        raise ValueError("Only frozen evaluation partitions are supported")
    start = perf_counter()
    rows = []
    keys = dataset["row_order"][partition]
    annotations = replay.annotations(keys)
    for key, values in zip(keys, dataset["features"][partition], strict=True):
        item, _, _, history = replay.snapshot(key)
        baseline = replay.baseline(key, item, history)
        rows.append(EvidenceRow(key, annotations[key], dataset["lineage"][key], values, baseline, {}, {}))
    baseline_at = perf_counter()
    _score(rows, models)
    if timings is not None:
        timings[f"{partition}_baseline_replay"] = baseline_at - start
        timings[f"{partition}_scoring"] = perf_counter() - baseline_at
    return rows


def evaluate_challenge(corpus: Corpus, dataset: dict, models: dict) -> tuple[list[EvidenceRow], dict]:
    config = configuration(dataset["manifest"]["configuration"])
    replay = Replay(corpus, config)
    annotations = replay.annotations(replay.targets)
    rows = []
    for key in replay.targets:
        item, target, prior, history = replay.snapshot(key)
        vector, _ = _vector(replay.events[key], history, config, tuple(replay.eligibility[item.scope]))
        lineage = evidence_lineage(prior, target, item, config) | {"generalization": "challenge"}
        rows.append(EvidenceRow(key, annotations[key], lineage, vector, replay.baseline(key, item, history), {}, {}))
    _score(rows, models)
    return rows, replay.episode_onsets(rows)
