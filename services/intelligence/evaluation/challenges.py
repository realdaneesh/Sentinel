"""Predeclared fictional cold-start and telemetry evidence challenges."""

from datetime import datetime, timedelta, timezone
from random import Random

from ..dataset.builder import canonical_corpus
from ..dataset.contract import Corpus, Label, Observation, Target
from ..history_context import AuthenticationEvent
from .protocol import CHALLENGE_SEED

IDENTICAL_PAIR = ("cold-identical-normal", "cold-identical-security")


def challenge_corpus() -> Corpus:
    rng = Random(CHALLENGE_SEED)
    stamp = datetime(2026, 4, 6, 9, rng.randrange(60), tzinfo=timezone.utc)
    observations, targets, labels = [], [], []
    span = timedelta(days=40)

    def add(key, scope, when, *, scenario=None, category="normal", browser="fictional-browser",
            ip="192.0.2.8", success=True, coverage=stamp - span, episode=None):
        event = AuthenticationEvent(key, "fictional-challenge", scope, when,
                                    "LOGIN_SUCCESS" if success else "LOGIN_FAILURE", browser, ip)
        observations.append(Observation(event, when))
        if scenario is not None:
            targets.append(Target(key, coverage))
            labels.append(Label(key, scenario, episode, category, when + timedelta(hours=1)))

    add("cold-ordinary", "new-a", stamp, scenario="cold_ordinary")
    add("cold-missing-browser", "new-b", stamp, scenario="cold_missing_browser", browser=None)
    add("cold-missing-ip", "new-c", stamp, scenario="cold_missing_ip", ip=None)
    add("cold-prior-success", "new-d", stamp - timedelta(hours=2))
    add("cold-limited-success", "new-d", stamp, scenario="cold_limited_success")
    add("cold-early-change", "new-d", stamp + timedelta(days=1), scenario="legitimate_browser_replacement",
        browser="fictional replacement")
    add("cold-prior-failure", "new-e", stamp - timedelta(minutes=20), success=False)
    add("cold-limited-failure", "new-e", stamp, scenario="cold_limited_failure")
    add("cold-security-deviation", "new-f", stamp, scenario="cold_security_deviation", category="security_scenario")
    for index in range(5):
        add(f"cold-episode-{index}", "new-episode", stamp + timedelta(seconds=index),
            scenario="cold_failure_episode", category="security_scenario", success=False, episode="cold-episode")
    add(IDENTICAL_PAIR[0], "new-pair", stamp, scenario="cold_ordinary")
    add(IDENTICAL_PAIR[1], "new-pair", stamp, scenario="compromise_mimic", category="security_scenario")
    for day in range(1, 36):
        add(f"telemetry-history-{day}", "telemetry-account", stamp - timedelta(days=day))
    add("telemetry-control", "telemetry-account", stamp, scenario="challenge_routine")
    add("telemetry-browser", "telemetry-account", stamp, scenario="missing_browser", browser=None)
    add("telemetry-ip", "telemetry-account", stamp, scenario="missing_ip", ip=None)
    add("telemetry-both", "telemetry-account", stamp, scenario="missing_both", browser=None, ip=None)
    add("telemetry-no-baselines", "telemetry-account", stamp, scenario="unsupported_baselines",
        coverage=stamp - timedelta(days=1))
    add("telemetry-coverage-unknown", "telemetry-account", stamp, scenario="coverage_unknown", coverage=None)
    return canonical_corpus(Corpus("fictional-evaluation-challenge", {"seed": CHALLENGE_SEED},
                                   tuple(observations), tuple(targets), tuple(labels)))
