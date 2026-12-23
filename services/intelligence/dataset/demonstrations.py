"""Auditable fictional demonstrations for dataset boundaries and feature semantics."""

from dataclasses import replace
from datetime import timedelta

from ..history_context import AuthenticationEvent
from ..profile_eligibility import AccountContext, EligibilityDecision
from .builder import build, prepare
from .contract import Corpus, DatasetConfig, Label, Observation, Target, columns
from .corpus import START


def fixture() -> tuple[Corpus, DatasetConfig]:
    observations, targets, labels = [], [], []

    def event(key, day, hour=9, minute=0, *, browser="browser-a", ip="192.0.2.10", success=True,
              account="shared-external-id", namespace="fictional-a", delay=0, category="normal",
              episode=None, target=True):
        instant = START + timedelta(days=day, hours=hour, minutes=minute)
        observations.append(Observation(AuthenticationEvent(
            key, namespace, account, instant, "LOGIN_SUCCESS" if success else "LOGIN_FAILURE", browser, ip,
        ), instant + timedelta(hours=delay)))
        if target:
            targets.append(Target(key, START))
            labels.append(Label(key, key, episode, category, instant + timedelta(hours=1)))

    for day in range(35):
        event(f"history-{day}", day, target=day in (10, 11))
    event("episode-left", 19, 23, 59, episode="crossing")
    event("episode-right", 20, 0, episode="crossing")
    event("established", 35)
    event("legitimate-browser", 35, browser="browser-b")
    event("legitimate-schedule", 35, 13)
    event("unusual-hour", 35, 2, category="security_scenario")
    for minute in (1, 2, 3):
        event(f"burst-{minute}", 36, 10, minute, success=False, episode="controlled-burst",
              category="behavioural_deviation")
    event("burst-target", 36, 10, 4, episode="controlled-burst", category="behavioural_deviation")
    event("combined", 36, 22, browser="browser-b", ip="203.0.113.10", category="security_scenario")
    event("mimic", 35, category="security_scenario")
    event("cold", 36, account="cold", category="unknown")
    event("missing", 36, browser=None, ip=None, category="unknown")
    event("late", 35, 8, 45, success=False, delay=4, target=False)
    event("other-scope", 35, namespace="fictional-b")
    event("held-history", 8, account="held")
    event("held-target", 38, account="held")
    event("test-target", 41)
    decision = EligibilityDecision(AccountContext("fictional-a", "shared-external-id"), "history-0",
                                   START + timedelta(days=38), "exclude", "controlled_review")
    config = DatasetConfig(START + timedelta(days=20), START + timedelta(days=37),
                           held_accounts=(("fictional-a", "held"),))
    return Corpus("fictional-demonstrations", {"seed": None}, tuple(observations), tuple(targets), tuple(labels),
                  (decision,)), config


def row(dataset: dict, key: str) -> list:
    part = dataset["membership"][key]["partition"]
    return dataset["features"][part][dataset["row_order"][part].index(key)]


def demonstrate() -> dict:
    corpus, config = fixture()
    built = build(corpus, config)
    corrected = build(corpus, replace(config, availability="corrected_event_time"))
    without_exclusion = build(replace(corpus, decisions=()), config)
    duplicate = build(replace(corpus, observations=(*corpus.observations, corpus.observations[0])), config)
    conflict = replace(corpus.observations[0], event=replace(corpus.observations[0].event, device_id="conflict"))
    try:
        build(replace(corpus, observations=(*corpus.observations, conflict)), config)
    except ValueError as error:
        rejected = str(error) == "Conflicting duplicate authentication event"
    else:
        rejected = False
    positions = {column.name: index for index, column in enumerate(columns(True))}
    categories = {item.event_id: item.category for item in corpus.labels}

    def values(dataset, key, *names):
        return [row(dataset, key)[positions[name]] for name in names]

    def result(expected, actual):
        return {"expected": expected, "actual": actual, "passed": expected == actual}

    modified = {**built["features"], "test": [[None] * len(positions)]}
    preprocessed, _ = prepare(modified, built["row_order"], {label.event_id: label for label in corpus.labels}, config)
    fingerprint = built["manifest"]["dataset_fingerprint"]
    return {
        "A_established_familiarity": result([1.0, 1.0], values(built, "established",
                                          "device_success_frequency_prev_30d", "ip_success_frequency_prev_30d")),
        "B_legitimate_browser": result([0.0, "normal"], values(built, "legitimate-browser",
                                                             "device_success_frequency_prev_30d")
                                       + [categories["legitimate-browser"]]),
        "C_legitimate_schedule": result([13, "normal"],
                                       [built["lineage"]["legitimate-schedule"]["timestamp"].hour,
                                        categories["legitimate-schedule"]]),
        "D_unusual_hour": result([2, "security_scenario"], [built["lineage"]["unusual-hour"]["timestamp"].hour,
                                                           categories["unusual-hour"]]),
        "E_burst": result([3, "behavioural_deviation"], values(built, "burst-target", "failed_logins_prev_5m")
                          + [categories["burst-target"]]),
        "F_combined": result([0.0, "security_scenario"], values(built, "combined", "ip_success_frequency_prev_30d")
                             + [categories["combined"]]),
        "G_mimic": result([True, "security_scenario"], [row(built, "established") == row(built, "mimic"),
                                                      categories["mimic"]]),
        "H_cold_start": result(True, built["lineage"]["cold"]["cold_start"]),
        "I_missing_identifiers": result([0, 0, None, None], values(built, "missing", "device_id_available",
                                         "ip_address_available", "device_success_frequency_prev_30d",
                                         "ip_success_frequency_prev_30d")),
        "J_late_observation": result([0], values(built, "established", "auth_attempts_prev_60m")),
        "K_corrected_observation": result([1], values(corrected, "established", "auth_attempts_prev_60m")),
        "L_later_eligibility": result([True, True], [built["lineage"]["established"] ==
                                                    without_exclusion["lineage"]["established"],
                                                    built["lineage"]["test-target"]["diagnostics"] !=
                                                    without_exclusion["lineage"]["test-target"]["diagnostics"]]),
        "M_simultaneous_targets": result([True, 0.0], [built["lineage"]["established"]["prior_fingerprint"] ==
                                                      built["lineage"]["legitimate-browser"]["prior_fingerprint"],
                                                      row(built, "legitimate-browser")[positions[
                                                          "device_success_frequency_prev_30d"]]]),
        "N_exact_duplicate": result(fingerprint, duplicate["manifest"]["dataset_fingerprint"]),
        "O_conflicting_duplicate": result(True, rejected),
        "P_namespace_isolation": result(0, built["lineage"]["other-scope"]["prior_observations"]),
        "Q_crossing_episode": result(["episode_crosses_boundary"] * 2,
                                    [built["membership"][key]["exclusion"] for key in
                                     ("episode-left", "episode-right")]),
        "R_held_out_account": result(["training_holdout", "held_out_account", 1],
                                    [built["membership"]["held-history"]["exclusion"],
                                     built["lineage"]["held-target"]["generalization"],
                                     built["lineage"]["held-target"]["prior_observations"]]),
        "S_training_only": result(True, preprocessed == built["preprocessing"]),
        "T_deterministic_replay": result(fingerprint, build(corpus, config, indexed=False)["manifest"][
            "dataset_fingerprint"]),
    }
