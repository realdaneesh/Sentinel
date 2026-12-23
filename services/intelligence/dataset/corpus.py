"""Fictional canonical authentication histories and independent scenario annotations."""

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from math import isfinite
from random import Random

from ..history_context import AuthenticationEvent
from ..profile_eligibility import AccountContext, EligibilityDecision
from .contract import Corpus, Label, Observation, Target, digest

START = datetime(2026, 1, 5, tzinfo=timezone.utc)
DAY = timedelta(days=1)
SCENARIOS = (
    "unusual_hour", "unexpected_browser", "unexpected_ip", "high_frequency", "failed_burst",
    "combined", "compromise_mimic", "low_evidence", "delayed_telemetry",
)
SECURITY = frozenset(("unusual_hour", "combined", "compromise_mimic"))
UNKNOWN = frozenset(("low_evidence", "delayed_telemetry"))


@dataclass(frozen=True, slots=True)
class Generation:
    seed: int = 11
    namespaces: int = 2
    accounts: int = 8
    days: int = 35
    attempts_per_day: int = 2
    schedules: tuple[str, ...] = ("day", "night", "multi", "irregular", "weekend", "sparse")
    familiar_browser_rate: float = 0.96
    familiar_ip_rate: float = 0.96
    missing_device_rate: float = 0.04
    missing_ip_rate: float = 0.04
    delay_rate: float = 0.03
    eligibility_rate: float = 0.02
    coverage_outages: bool = True
    scenario_rate: float = 0.10
    scenario_weights: tuple[int, ...] = (1,) * len(SCENARIOS)

    def __post_init__(self) -> None:
        integers = (self.seed, self.namespaces, self.accounts, self.days, self.attempts_per_day)
        if any(type(value) is not int for value in integers) or not (
            1 <= self.namespaces <= self.accounts <= 5000 and 7 <= self.days <= 3650
            and 1 <= self.attempts_per_day <= 24
        ):
            raise ValueError("Invalid fictional corpus size")
        rates = (self.familiar_browser_rate, self.familiar_ip_rate, self.missing_device_rate,
                 self.missing_ip_rate, self.delay_rate, self.eligibility_rate, self.scenario_rate)
        if any(type(rate) not in (float, int) or not isfinite(rate) or not 0 <= rate <= 1 for rate in rates):
            raise ValueError("Invalid fictional corpus rate")
        if (type(self.coverage_outages) is not bool or not self.schedules
                or set(self.schedules) - {"day", "night", "multi", "irregular", "weekend", "sparse"}):
            raise ValueError("Invalid schedule or coverage configuration")
        if (len(self.scenario_weights) != len(SCENARIOS)
                or any(type(weight) is not int or weight < 0 for weight in self.scenario_weights)
                or not sum(self.scenario_weights)):
            raise ValueError("Expected nonnegative scenario weights with positive total support")


def _hour(schedule: str, slot: int, rng: Random) -> int:
    if schedule == "irregular":
        return rng.randrange(24)
    return {"day": 9, "night": 1, "multi": (8 if slot % 2 == 0 else 17),
            "weekend": 11, "sparse": 14}[schedule]


def generate(config: Generation = Generation()) -> Corpus:
    rng = Random(config.seed)
    observations, targets, labels, decisions = [], [], [], []
    corpus_id = "fictional-" + digest(asdict(config))[:20]
    for index in range(config.accounts):
        scope = AccountContext(f"fictional-ns-{index % config.namespaces}",
                               f"fictional-account-{index // config.namespaces}")
        schedule = config.schedules[index % len(config.schedules)]
        # Some accounts only begin during evaluation.
        first_day = config.days * 4 // 5 if index and index % 11 == 0 else 0
        outage = config.days // 2 if config.coverage_outages and index % 5 == 0 else -1
        for day in range(first_day, config.days):
            weekday = day % 7 < 5
            if day == outage or (schedule == "day" and not weekday and rng.random() < .85):
                continue
            if (schedule == "sparse" and rng.random() < .8
                    or schedule == "weekend" and weekday and rng.random() < .8):
                continue
            coverage = START + max(first_day, outage + 1 if day > outage >= 0 else 0) * DAY
            frequency = max(1, config.attempts_per_day + index % 3 - 1)
            for slot in range(frequency):
                hour = _hour(schedule, slot, rng)
                scenario = "routine"
                if index % 4 == 0 and day >= config.days // 2:
                    scenario, hour = "legitimate_schedule_change", (hour + 4) % 24
                stamp = START + day * DAY + timedelta(hours=hour, minutes=rng.randrange(60), seconds=slot)
                browser = "fictional-browser-primary" if rng.random() < config.familiar_browser_rate else (
                    f"fictional-browser-replacement-{day}"
                )
                ip = "192.0.2.10" if rng.random() < config.familiar_ip_rate else "198.51.100.10"
                if scenario == "routine" and browser != "fictional-browser-primary":
                    scenario = "legitimate_browser_replacement"
                elif scenario == "routine" and ip != "192.0.2.10":
                    scenario = "legitimate_ip_change"
                if rng.random() < config.scenario_rate:
                    scenario = rng.choices(SCENARIOS, weights=config.scenario_weights, k=1)[0]
                if scenario in ("unusual_hour", "combined"):
                    stamp = stamp.replace(hour=(hour + 12) % 24)
                if scenario in ("unexpected_browser", "combined"):
                    browser = f"fictional-browser-unexpected-{day}"
                if scenario in ("unexpected_ip", "combined"):
                    ip = "203.0.113.10"
                if rng.random() < config.missing_device_rate or scenario == "low_evidence":
                    browser = None
                if rng.random() < config.missing_ip_rate or scenario == "low_evidence":
                    ip = None
                count = 5 if scenario in ("failed_burst", "high_frequency", "combined") else 1
                episode = f"{scope.namespace_id}:{scope.account_id}:{day}:{slot}" if count > 1 else None
                for member in range(count):
                    # Millisecond spacing keeps scripted episodes inside their UTC day.
                    instant = stamp + timedelta(milliseconds=member * 250)
                    fail = scenario == "failed_burst" or (scenario == "combined" and member < count - 1)
                    if count == 1 and scenario == "routine" and rng.random() < .04:
                        fail, scenario = True, "legitimate_incorrect_password"
                    outcome = "LOGIN_FAILURE" if fail else "LOGIN_SUCCESS"
                    event_id = "fictional-" + digest((corpus_id, index, day, slot, member, instant,
                                                      outcome, browser, ip))[:32]
                    event = AuthenticationEvent(event_id, scope.namespace_id, scope.account_id, instant,
                                                outcome, browser, ip)
                    delayed = rng.random() < config.delay_rate or scenario == "delayed_telemetry"
                    available = instant + timedelta(hours=6) if delayed else instant
                    observations.append(Observation(event, available))
                    targets.append(Target(event_id, coverage))
                    category = ("security_scenario" if scenario in SECURITY else
                                "unknown" if scenario in UNKNOWN else
                                "behavioural_deviation" if scenario in SCENARIOS else "normal")
                    labels.append(Label(event_id, scenario, episode, category, available + timedelta(hours=1)))
                    if event.success and rng.random() < config.eligibility_rate:
                        for hours, action in ((1, "hold"), (18, "exclude"), (72, "admit")):
                            decisions.append(EligibilityDecision(scope, event_id, available + timedelta(hours=hours),
                                                                 action, "controlled_review"))
    return Corpus(corpus_id, {"generator": "fictional_schedules_v1", **asdict(config), "start": START},
                  tuple(observations), tuple(targets), tuple(labels), tuple(decisions))
