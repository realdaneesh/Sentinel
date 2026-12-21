"""Pure profile reconstruction over reusable, scoped authentication snapshots."""

from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import groupby
from typing import Iterable

from .feature_schema import IDENTIFIER_WINDOWS, WINDOWS
from .history_context import AuthenticationEvent, HistoryContext, scoped_unique_events, utc, utc_text
from .profile_eligibility import AccountContext, EligibilityDecision, EligibilityPolicy, effective_decisions
from .profile_schema import (
    BehaviouralProfile, EligibilitySummary, IdentifierProfile, IdentifierUsage, Maturity,
    MaturityLevel, ProfileConfig, ProfileCoverage, ProfileLineage, ProfileMaturity, ProfileQuality,
    RollingCounts, TimingProfile, fingerprint,
)
from .profile_statistics import activity_statistics, circular_hours, distribution

DEFAULT_CONFIG = ProfileConfig()
DEFAULT_POLICY = EligibilityPolicy()


@dataclass(frozen=True, slots=True, init=False)
class ProfileHistory:
    """Immutable, sorted observations with a caller-attested exclusive upper bound."""

    account: AccountContext
    observed_through: datetime
    _history: HistoryContext
    _events: tuple[AuthenticationEvent, ...]
    _timestamps: tuple[datetime, ...]

    def __init__(self, account: AccountContext, history: HistoryContext, *, observed_through: datetime):
        end = utc(observed_through)
        start = history.coverage_start
        if start is not None and start > end:
            raise ValueError("History coverage starts after the snapshot boundary")
        scoped = scoped_unique_events(history.events, account.namespace_id, account.account_id)
        events = tuple(sorted(
            (event for event in scoped.values()
             if event.timestamp < end and (start is None or event.timestamp >= start)),
            key=lambda event: (event.timestamp, event.event_id),
        ))
        object.__setattr__(self, "account", account)
        object.__setattr__(self, "observed_through", end)
        object.__setattr__(self, "_events", events)
        object.__setattr__(self, "_timestamps", tuple(event.timestamp for event in events))
        object.__setattr__(self, "_history", HistoryContext(
            events, history.complete_available_history, start, history.receipt_cutoff,
        ))

    def with_observations(self, observations: Iterable[AuthenticationEvent]) -> "ProfileHistory":
        """Return corrected state. Receipt-limited snapshots require a fresh authoritative read."""
        if self._history.receipt_cutoff is not None:
            raise ValueError("Refresh a receipt-limited snapshot from authoritative storage")
        return ProfileHistory(
            self.account, HistoryContext(
                (*self._events, *observations), self._history.complete_available_history,
                self._history.coverage_start,
            ), observed_through=self.observed_through,
        )

    def evaluate(
        self,
        as_of: datetime,
        *,
        config: ProfileConfig = DEFAULT_CONFIG,
        eligibility_policy: EligibilityPolicy = DEFAULT_POLICY,
        decisions: Iterable[EligibilityDecision] = (),
        eligibility_cutoff: datetime | None = None,
    ) -> BehaviouralProfile:
        stamp = utc(as_of)
        if (stamp > self.observed_through
                or (self._history.coverage_start is not None and stamp < self._history.coverage_start)):
            raise ValueError("Evaluation timestamp is outside the supplied snapshot")
        cutoff = utc(eligibility_cutoff) if eligibility_cutoff is not None else stamp
        events = self._events[:bisect_left(self._timestamps, stamp)]
        return _evaluate(self.account, events, self._history, stamp, config, eligibility_policy,
                         tuple(decisions), cutoff)


def build_profile(
    account_context: AccountContext,
    history: HistoryContext,
    as_of: datetime,
    *,
    config: ProfileConfig = DEFAULT_CONFIG,
    eligibility_policy: EligibilityPolicy = DEFAULT_POLICY,
    decisions: Iterable[EligibilityDecision] = (),
    eligibility_cutoff: datetime | None = None,
) -> BehaviouralProfile:
    """One-shot profile construction from canonical observations."""
    return ProfileHistory(account_context, history, observed_through=as_of).evaluate(
        as_of, config=config, eligibility_policy=eligibility_policy, decisions=decisions,
        eligibility_cutoff=eligibility_cutoff,
    )


def _rolling(events: Iterable[AuthenticationEvent], as_of: datetime, covered: tuple[str, ...]) -> RollingCounts:
    counts = dict.fromkeys(covered, 0)
    for event in events:
        age = as_of - event.timestamp
        for window in covered:
            if age <= WINDOWS[window]:
                counts[window] += 1
    return RollingCounts(*(counts.get(window) for window in IDENTIFIER_WINDOWS))


def _identifiers(
    candidates: list[AuthenticationEvent], field: str, as_of: datetime, covered: tuple[str, ...],
) -> tuple[IdentifierProfile, list[AuthenticationEvent]]:
    groups: dict[str, list[AuthenticationEvent]] = {}
    usable: list[AuthenticationEvent] = []
    for event in candidates:
        identifier = getattr(event, field)
        if identifier is not None:
            groups.setdefault(identifier, []).append(event)
            usable.append(event)
    usage = tuple(
        IdentifierUsage(
            key, len(group), utc_text(group[0].timestamp), utc_text(group[-1].timestamp),
            len(group) / len(usable), _rolling(group, as_of, covered),
        )
        for key, group in sorted(groups.items())
    )
    mode = max(usage, key=lambda entry: entry.successful_authentications).identifier if usage else None
    return IdentifierProfile(len(groups), len(usable), len(candidates) - len(usable), mode, bool(usable), usage), usable


def _maturity(
    observations: list[AuthenticationEvent], config: ProfileConfig, history: HistoryContext, stamp: datetime,
) -> Maturity:
    count = len(observations)
    days = len({event.timestamp.date() for event in observations})
    duration = observations[-1].timestamp - observations[0].timestamp if count else None
    level: MaturityLevel
    if count == 0:
        level = "EMPTY"
    elif count < config.minimum_observations or history.coverage == "unknown":
        level = "INSUFFICIENT_HISTORY"
    elif (count >= config.established_observations and days >= config.established_days
          and duration is not None and duration >= timedelta(days=config.established_span_days)
          and history.covers(stamp, timedelta(days=config.established_span_days))):
        level = "ESTABLISHED"
    else:
        level = "DEVELOPING"
    return Maturity(level, count, days, duration.total_seconds() if duration is not None else None)


def _evaluate(
    account: AccountContext, events: tuple[AuthenticationEvent, ...], history: HistoryContext,
    stamp: datetime, config: ProfileConfig, policy: EligibilityPolicy,
    decisions: tuple[EligibilityDecision, ...], cutoff: datetime,
) -> BehaviouralProfile:
    successes = [event for event in events if event.success]
    effective = effective_decisions(decisions, account, {event.event_id for event in successes}, cutoff)
    reasons: Counter[str] = Counter()
    excluded = held = 0
    candidates: list[AuthenticationEvent] = []
    for event in successes:
        decision = effective.get(event.event_id)
        if decision is not None:
            reasons[f"{decision.action}:{decision.reason_code}"] += 1
            if decision.action == "exclude":
                excluded += 1
            elif decision.action == "hold":
                held += 1
            else:
                candidates.append(event)
        elif policy.mode == "explicit_admission":
            held += 1
            reasons["hold:admission_required"] += 1
        else:
            candidates.append(event)
            reasons["candidate:observed_success"] += 1
    failures = len(events) - len(successes)
    if failures:
        reasons["attempt_only:observed_failure"] = failures
    covered = tuple(window for window in IDENTIFIER_WINDOWS if history.covers(stamp, WINDOWS[window]))
    browsers, browser_events = _identifiers(candidates, "device_id", stamp, covered)
    ips, ip_events = _identifiers(candidates, "ip_address", stamp, covered)
    weekdays = distribution((event.timestamp.weekday() for event in candidates), 7)
    weekend = sum(weekdays.counts[5:]) / weekdays.observations if weekdays.observations else None
    mean, concentration = circular_hours(candidates)
    activity = activity_statistics(events, history.coverage_start, stamp, known_gaps=history.coverage != "unknown")
    first = utc_text(events[0].timestamp) if events else None
    last = utc_text(events[-1].timestamp) if events else None
    stamp_text = utc_text(stamp)
    return BehaviouralProfile(
        config.schema_version, config.fingerprint, account, stamp_text,
        ProfileCoverage(
            history.coverage, utc_text(history.coverage_start) if history.coverage_start else None,
            stamp_text, covered, first, last, len(events) if history.complete_available_history else None,
        ),
        EligibilitySummary(len(events), len(successes), failures, len(candidates),
                           excluded, held, 0, tuple(sorted(reasons.items()))),
        ProfileQuality(
            sum(event.device_id is None for event in successes),
            sum(event.ip_address is None for event in successes),
            sum(1 for _, group in groupby(events, key=lambda event: event.timestamp)
                if sum(1 for _ in group) > 1),
        ),
        ProfileMaturity(*(_maturity(items, config, history, stamp) for items in (candidates, browser_events, ip_events))),
        browsers, ips,
        TimingProfile(
            distribution((event.timestamp.hour for event in candidates), 24), weekdays,
            1 - weekend if weekend is not None else None, weekend, mean, concentration,
        ),
        activity, _rolling(events, stamp, covered),
        ProfileLineage(
            policy.version, policy.mode, utc_text(cutoff),
            utc_text(history.receipt_cutoff) if history.receipt_cutoff else None,
            fingerprint([(event.event_id, utc_text(event.timestamp), event.event_type, event.device_id,
                          event.ip_address, event.payload_hash) for event in events]),
            fingerprint([(key, utc_text(value.recorded_at), value.action, value.reason_code)
                         for key, value in sorted(effective.items())]),
        ),
    )
