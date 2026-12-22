# Statistical anomaly schema

`statistical_anomaly_v1` evaluates strictly prior authentication evidence for an individual internal namespace-scoped account. It combines the [Task 010A feature vector](BEHAVIOURAL_FEATURE_SCHEMA.md) and [Task 010B profile](BEHAVIOURAL_PROFILE_SCHEMA.md) with comparable covered activity intervals. Statistical deviations describe observations relative to a development reference. They confer no calibrated probability of compromise.

## Result and findings

| Field | Meaning |
| --- | --- |
| `schema_version`, `configuration_fingerprint` | Version and SHA-256 hex of compact JSON over the ordered configuration. Integer/float spellings of the same real-valued threshold normalize to a float before hashing. |
| `target`, `evaluation_timestamp_utc` | Target event ID, internal account, namespace, outcome and original UTC timestamp. Evaluation boundary equals the original target instant. |
| `feature_schema_version`, `feature_content_fingerprint` | Expected Task 010A version and SHA-256 hex of its deterministic JSON. |
| `profile_schema_version`, `profile_content_fingerprint` | Expected Task 010B version and its content fingerprint. |
| `coverage`, `lineage` | Profile coverage class and boundaries, observed bounds and complete available count where applicable. Includes source-history and effective-decision fingerprints, decision and receipt cutoffs, and eligibility mode/version. |
| `availability` | AVAILABLE when both comparisons ran, PARTIAL when one ran, UNAVAILABLE when neither ran. |
| `data_quality_limitations` | Codes for stored receipt approximation or corrected event time, unknown coverage, and missing identifier observations where applicable. Browser and IP identity are outside these comparisons. |
| `findings` | Ordered pair, unusual UTC hour then high authentication frequency. Each item contains a machine-readable comparison and a rendered explanation. |

A comparison has `finding_id`, `detector_version`, `status`, `method`, `direction`, typed `evidence`, `limitations` and nullable `abstention_reason`. The runtime emits finite JSON numbers and null when a statistic is unavailable. It includes no combined score or confidence percentage.

| Status | Meaning |
| --- | --- |
| ANOMALOUS | The comparison ran and the observation met all development deviation criteria. |
| NOT_ANOMALOUS | The comparison ran with sufficient evidence and its criteria were unmet. |
| INSUFFICIENT_HISTORY | Too few candidates, sampled days, established timing evidence or active historical frequency intervals. |
| INSUFFICIENT_COVERAGE | The required temporal coverage is unknown or there are too few fully observed reference hours. |
| MISSING_DATA | A required current activity count is unavailable after the reference coverage and sample gates. |
| NOT_APPLICABLE | The timing comparison applies to successful target authentications. Failed targets still receive activity comparisons. |

An abstention is an unavailable comparison. Treat it separately in metrics and data preparation.

## Personalized authentication timing

`statistical_unusual_hour` uses the candidate-success profile's marginal UTC hour distribution. Let `c[h]` count eligible successes at UTC hour `h`, and let `N` be their total. With indices modulo 24, define:

```text
k[h] = 0.25 c[h-1] + 0.50 c[h] + 0.25 c[h+1]
p[h] = (k[h] + alpha) / (N + 24 alpha)
```

All contributions sum to `N` once, so the 24 masses sum to one up to floating-point rounding. The neighbours on either side of midnight are adjacent, and a uniform distribution stays uniform. A three-bucket kernel accommodates adjacent-hour variation while preserving distinct modes. Positive smoothing avoids zero mass. If a positive mass underflows, the implementation uses the smallest positive floating-point value for that bucket. The output contains the observed hour, all historical raw counts, masses when evaluated, the observed hour mass, eligible success count, observed days, maturity and the applicable threshold. A finding is anomalous when the observed mass is strictly below the threshold.

The development defaults require 20 candidates across five UTC days and ESTABLISHED timing maturity from Task 010B. These gates separate low evidence from uncommon timing, leaving browser and IP maturity independent. `alpha=0.5` is a small symmetric prior, and `0.015` flags a low-mass band below the uniform mass `1/24`. Neither default is calibrated for actual employee behaviour.

Weekday variants are deferred because Task 010B's marginal hour and weekday distributions do not encode joint counts. Every available comparison uses the same overall-hour method, including weekends. UTC hour and weekday can differ from employee-working calendars. A genuine shift change can trigger a deviation.

## High authentication frequency

`statistical_high_frequency` observes Task 010A `auth_attempts_prev_60m` and reports `failed_logins_prev_60m` as context. The observation counts all outcomes in `[T−W,T)` with `W=3600` seconds. The historical reference is up to 168 preceding non-overlapping windows `[T−(i+2)W,T−(i+1)W)`, indexed newest first with `i=0` for the interval immediately preceding the observed window. These are equal-length rolling windows aligned to the target's clock phase. All lower edges are inclusive and all upper edges exclusive. The target contributes only the anchor. No event is double-counted within the reference and observed windows.

A trusted, bounded, contiguous coverage assertion is required to count idle historical hours. A complete-available retained-history label by itself establishes rows, not idle observation intervals. The reference contains covered zero-activity intervals and excludes partial edges. The development default requires 48 covered historical windows and at least four windows with activity. These gates provide multiple days of measurements and enforce some account-level evidence without selecting only active windows. Non-overlapping bins limit direct sample overlap. Adjacent counts can still be correlated, including by work schedules and delivery gaps.

For observed count `x` and reference counts `r[j]`:

```text
m     = median(r)
MAD   = median(abs(r[j] - m))
P90   = interpolated 90th percentile of r
z     = 0.67448975 (x - m) / MAD, if MAD > 0
tail  = (1 + count(r[j] >= x)) / (1 + length(r))
```

P90 uses the existing linear interpolation at sorted index `(n−1)p`. MAD is unscaled median absolute deviation. The constant is the conventional normal-distribution MAD scaling, and this comparison uses it as a descriptive robust deviation without assuming Gaussian counts. The rank tail includes ties and a one-count correction. At zero MAD, `z` is null, and the remaining empirical conditions apply. Tiny counts alone cannot produce a finding merely due to zero dispersion.

The default flags an upper deviation only if `x−m >= 3`, `x > P90`, `tail <= 0.05`, and, for positive MAD, `z >= 3.5`. The excess check screens small changes, and the rank and deviation conditions screen a sparsely supported tail or a modest movement relative to spread. Low activity yields no security finding. The result includes the reference sequence and sample sizes, observed attempts and failures, median, P90, MAD, robust deviation and tail where evaluated, and each applied threshold. `overlapping_rule: failed_login_burst` marks potential correlated evidence for later integration. It does not indicate that the deterministic rule fired.

## Identity, time, eligibility and availability

Only canonical projections with the matching namespace and internal account may contribute. The target, simultaneous rows, future rows, exact duplicate deliveries and quarantined histories follow Task 010A and 010B boundaries. Conflicting duplicate records raise an error. Any optional supplied features and profile must agree with recomputation from the same target and history, including eligibility and cutoffs. UTC normalization follows the event projection.

The read-only adapter captures target, authorized scope and prior authentication records in one database statement. A receipt cutoff uses row creation time, with a bounded interval attested separately by the trusted caller. Stored creation time cannot establish committed visibility at an earlier decision. Corrected history can change as delayed rows become available. When evaluating older targets, pass only decision and receipt cutoffs at or before the target, with the original eligibility decision availability times. Exact historical decision reconstruction requires separate availability provenance. A pure caller must pre-filter projections to its asserted receipt cutoff because the projection omits creation timestamps.

Task 010B candidate eligibility policies apply to timing. Explicitly held and excluded observations stay in observed activity. Reversals only take effect when their recorded time reaches the permitted decision cutoff. Ordinary candidate successes can be contaminated by valid credentials used by someone else. Explicit admission is only as reliable as its authorized source. Statistical outcomes never admit or exclude profile candidates automatically.

## Interpretation and future datasets

Example evidence includes a successful 02:00 UTC target with a low smoothed hour mass for one account and a normal result at the same hour for a night-shift account. Twelve prior failures can support a high activity result while failed logins stay outside timing-candidate history. The [Task 010C handover](010C_STATISTICAL_ANOMALY_HANDOVER.md) gives the measured examples and threshold comparison.

Continuous hour mass, reference median/P90, robust deviation and empirical tail could be evaluated as later model inputs, with availability masks and frozen feature, profile and configuration definitions. Statuses are threshold-dependent derived findings. Timing measurements depend on eligibility and are often unavailable at cold start. Chronological datasets need snapshot-aware joins and clear observation, decision and label cutoffs. Keep rule outcomes and these statuses out of ground-truth attack labels. Avoid counting overlapping temporal or burst evidence twice. Store and export derived authentication patterns only within approved access and retention boundaries.
