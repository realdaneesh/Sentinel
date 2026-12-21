"""UTC profile distributions and exact descriptive statistics."""

from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import accumulate
from math import atan2, cos, floor, fsum, hypot, sin, sqrt, tau
from typing import Iterable

from .history_context import AuthenticationEvent


@dataclass(frozen=True, slots=True)
class Summary:
    n: int
    minimum: float | None
    maximum: float | None
    mean: float | None
    median: float | None
    population_stddev: float | None
    p25: float | None
    p75: float | None
    p90: float | None
    median_absolute_deviation: float | None


def _positions(weights: Counter) -> tuple[list, list[int]]:
    values = sorted(weights)
    return values, list(accumulate(weights[value] for value in values))


def _quantile(values: list, cumulative: list[int], probability: float) -> float:
    position = (cumulative[-1] - 1) * probability
    lower = floor(position)
    fraction = position - lower
    low = values[bisect_right(cumulative, lower)]
    high = values[bisect_right(cumulative, min(lower + 1, cumulative[-1] - 1))]
    return low + fraction * (high - low)


def summarize(samples: Iterable[float], *, zero_intervals: int = 0) -> Summary:
    """Summarize weighted samples without materializing idle calendar intervals."""
    weights = Counter(samples)
    if zero_intervals:
        weights[0] += zero_intervals
    if not weights:
        return Summary(0, None, None, None, None, None, None, None, None, None)
    values, cumulative = _positions(weights)
    size = cumulative[-1]
    mean = fsum(value * weights[value] for value in values) / size
    median = _quantile(values, cumulative, 0.5)
    deviations: Counter = Counter()
    for value in values:
        deviations[abs(value - median)] += weights[value]
    deviation_values, deviation_cumulative = _positions(deviations)
    return Summary(
        size, values[0], values[-1], mean, median,
        sqrt(fsum((value - mean) ** 2 * weights[value] for value in values) / size),
        _quantile(values, cumulative, 0.25), _quantile(values, cumulative, 0.75),
        _quantile(values, cumulative, 0.90), _quantile(deviation_values, deviation_cumulative, 0.5),
    )


@dataclass(frozen=True, slots=True)
class Distribution:
    counts: tuple[int, ...]
    relative_frequencies: tuple[float | None, ...]
    mode: int | None
    observations: int


def distribution(samples: Iterable[int], buckets: int) -> Distribution:
    counts = Counter(samples)
    total = counts.total()
    return Distribution(
        tuple(counts[i] for i in range(buckets)),
        tuple(counts[i] / total if total else None for i in range(buckets)),
        max(range(buckets), key=counts.__getitem__) if total else None,
        total,
    )


def circular_hours(events: list[AuthenticationEvent]) -> tuple[float | None, float | None]:
    if not events:
        return None, None
    angles = [
        tau * (event.timestamp.hour * 3600 + event.timestamp.minute * 60 + event.timestamp.second
               + event.timestamp.microsecond / 1_000_000) / 86400
        for event in events
    ]
    x = fsum(cos(angle) for angle in angles) / len(angles)
    y = fsum(sin(angle) for angle in angles) / len(angles)
    concentration = min(1.0, hypot(x, y))
    if concentration <= 1e-12:
        return None, 0.0
    hour = atan2(y, x) * 24 / tau % 24
    return (0.0 if min(hour, 24 - hour) <= 1e-12 else hour), concentration


@dataclass(frozen=True, slots=True)
class ActivityStatistics:
    calendar_sample: str
    hourly_attempts: Summary
    daily_attempts: Summary
    daily_successes: Summary
    daily_failures: Summary
    daily_failure_ratio: Summary
    attempt_gap_seconds: Summary
    success_gap_seconds: Summary


def _gaps(events: Iterable[AuthenticationEvent]) -> Iterable[float]:
    latest = None
    for event in events:
        if latest is not None and latest != event.timestamp:
            yield (event.timestamp - latest).total_seconds()
        latest = event.timestamp


def _bucket(value: datetime, *, daily: bool) -> datetime:
    return value.replace(hour=0 if daily else value.hour, minute=0, second=0, microsecond=0)


def activity_statistics(
    events: tuple[AuthenticationEvent, ...],
    start: datetime | None,
    end: datetime,
    *,
    known_gaps: bool,
) -> ActivityStatistics:
    hours: Counter = Counter()
    days: dict[datetime, list[int]] = {}
    for event in events:
        hours[_bucket(event.timestamp, daily=False)] += 1
        counts = days.setdefault(_bucket(event.timestamp, daily=True), [0, 0])
        counts[int(not event.success)] += 1
    idle_hours = idle_days = 0
    if start is not None:
        # A bounded assertion is the explicit evidence for idle calendar intervals.
        for daily, counts in ((False, hours), (True, days)):
            step = timedelta(days=1) if daily else timedelta(hours=1)
            first, last = _bucket(start, daily=daily), _bucket(end, daily=daily)
            if first < start:
                if first == last:
                    counts.clear()
                    continue
                first += step
            for bucket in (_bucket(start, daily=daily), last):
                if bucket < first or bucket >= last:
                    counts.pop(bucket, None)
            idle = max(0, (last - first) // step) - len(counts)
            if daily:
                idle_days = idle
            else:
                idle_hours = idle
    return ActivityStatistics(
        "covered_whole_buckets" if start is not None else "observed_buckets_only",
        summarize(hours.values(), zero_intervals=idle_hours),
        summarize((sum(counts) for counts in days.values()), zero_intervals=idle_days),
        summarize((counts[0] for counts in days.values()), zero_intervals=idle_days),
        summarize((counts[1] for counts in days.values()), zero_intervals=idle_days),
        summarize(failures / (successes + failures) for successes, failures in days.values()),
        summarize(_gaps(events) if known_gaps else ()),
        summarize(_gaps(event for event in events if event.success) if known_gaps else ()),
    )
