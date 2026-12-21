"""Versioned development policy for admitting candidate successes."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from .history_context import utc

POLICY_VERSION = "candidate_eligibility_v1"
DecisionAction = Literal["admit", "exclude", "hold"]


@dataclass(frozen=True, slots=True)
class AccountContext:
    namespace_id: str
    account_id: str
    quarantined: bool = False

    def __post_init__(self) -> None:
        if not self.namespace_id or not self.account_id:
            raise ValueError("Internal account and namespace IDs are required")
        if self.quarantined:
            raise ValueError("Quarantined accounts cannot have behavioural profiles")


@dataclass(frozen=True, slots=True)
class EligibilityDecision:
    """Trusted, scope-bound decision with its actual recorded availability time."""

    account: AccountContext
    event_id: str
    recorded_at: datetime
    action: DecisionAction
    reason_code: str

    def __post_init__(self) -> None:
        if not self.event_id or self.action not in ("admit", "exclude", "hold"):
            raise ValueError("Invalid eligibility decision")
        if not self.reason_code or len(self.reason_code) > 64 or not all(
            ch.isascii() and (ch.isalnum() or ch in "_-") for ch in self.reason_code
        ):
            raise ValueError("Eligibility requires a short reason code")
        object.__setattr__(self, "recorded_at", utc(self.recorded_at))


@dataclass(frozen=True, slots=True)
class EligibilityPolicy:
    mode: Literal["candidate_successes", "explicit_admission"] = "candidate_successes"
    version: str = POLICY_VERSION

    def __post_init__(self) -> None:
        if self.version != POLICY_VERSION or self.mode not in (
            "candidate_successes", "explicit_admission",
        ):
            raise ValueError("Unsupported development eligibility policy")


def effective_decisions(
    decisions: tuple[EligibilityDecision, ...],
    account: AccountContext,
    observed_success_ids: set[str],
    cutoff: datetime,
) -> dict[str, EligibilityDecision]:
    """Resolve latest available decisions, rejecting ambiguous concurrent changes."""
    seen: dict[tuple[str, datetime], EligibilityDecision] = {}
    effective: dict[str, EligibilityDecision] = {}
    for decision in decisions:
        if (decision.account != account or decision.recorded_at > cutoff
                or decision.event_id not in observed_success_ids):
            continue
        key = decision.event_id, decision.recorded_at
        if seen.setdefault(key, decision) != decision:
            raise ValueError("Conflicting eligibility decisions at the same recorded time")
        previous = effective.get(decision.event_id)
        if previous is None or previous.recorded_at < decision.recorded_at:
            effective[decision.event_id] = decision
    return effective
