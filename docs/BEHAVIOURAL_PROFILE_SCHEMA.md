# Behavioural profile schema

`behavioural_profile_v1` summarizes one internal namespace-scoped account's observed authentication history. Candidate baselines use successful authentications under the development eligibility policy. Each output is descriptive context for later comparisons. [Task 010A numerical feature schema](BEHAVIOURAL_FEATURE_SCHEMA.md)

## Profile envelope

| Field | Type and meaning |
| --- | --- |
| `schema_version` | String, fixed to `behavioural_profile_v1`. Version changes are required for incompatible semantics. |
| `configuration_fingerprint` | SHA-256 hex over compact JSON of the schema version and four configuration thresholds in field order. |
| `account` | Internal `namespace_id` and `account_id`, with the active projection's `quarantined` flag false. External employee identifiers and producer credentials are outside the profile. |
| `as_of_utc` | Original authentication evaluation boundary, ISO 8601 UTC ending in `Z`. Every observed event must be strictly earlier. |
| `coverage` | `kind`, `start_utc`, exclusive `end_utc`, `covered_windows`, first and last observed authentication UTC, and `complete_available_observation_count`. |
| `eligibility` | Observed attempts, observed successes, observed failures, candidate successes, explicitly excluded successes, held successes, independently verified count, and a sorted list of reason-code/count pairs. |
| `quality` | Counts of observed successes missing browser or IP and the number of timestamp groups containing multiple events. |
| `maturity` | Independent timing, browser and IP maturity. Each contains level, usable observations, distinct observation UTC days and candidate observation span in seconds. |
| `browsers`, `ips` | Identifier usage summaries. Identifier strings remain sensitive and belong to internal profile context. |
| `timing` | UTC distributions and circular statistics of eligible candidate successes. |
| `activity` | Calendar attempt summaries and elapsed interval summaries of observed activity. |
| `observed_rolling_attempts` | Counts for the previous 24 hours, 7 days and 30 days, null if the relevant duration is uncovered. |
| `lineage` | Eligibility policy version and mode, decision cutoff UTC, optional stored receipt cutoff UTC, source history fingerprint and effective decisions fingerprint. |
| `content_fingerprint` | SHA-256 hex of the compact profile content without this field. Generation time, database row ID and operational metadata are outside the digest. |

JSON uses fixed field order, ASCII escapes and finite numbers. Unknown or undefined statistics appear as null. A count of zero in an available sample means zero. Observed sample sizes, missingness and held/excluded counts always describe the supplied observations. No raw event list or full payload is serialized.

## Scope, coverage and availability

- Namespace ID and internal account ID together form the profile scope. Different employees sharing a browser or IP stay independent. Multiple authorized producers and rotations continue through the existing account mapping. The read adapter checks the existing legacy namespace boundary. Unapproved legacy observations are excluded.
- Original authentication timestamps are normalized to UTC. The evaluation boundary excludes simultaneous and future events, including the target. Identical observations collapse by canonical event ID. Conflicting scoped duplicates raise an error. Simultaneous history contributes individual counts, and time gaps use distinct instants to avoid invented ordering.
- `complete_available` means every eligible row available from the supplied source snapshot and cutoff. Its count does not imply lifetime completeness, delivery completeness or account creation. `bounded` asserts contiguous coverage from a caller-attested inclusive lower bound. `unknown` asserts no complete interval. A bounded or unknown profile leaves the complete-available count null.
- The fixed rolling windows are `[T − w, T)` with durations of 24 hours, 7 days and 30 days, reused from Task 010A. A window must be covered to emit an exact count. Identifier frequencies and first/last times are for the supplied candidate sample, and bounded/unknown samples describe only the evidence present.
- The default profile is a corrected event-time view. The optional inclusive receipt filter uses stored `created_at` set before durable ingestion commits. It approximates historical receipt and cannot establish decision-time visibility or order. Scope and observations within one adapter call come from a single SQL statement snapshot. Keep an authoritative decision snapshot or committed watermark if exact original-decision reconstruction is required.
- Source lineage hashes sorted scoped observations including event ID, UTC event time, outcome, canonical browser/IP and optional payload equality token. Decision lineage hashes the latest effective decision for each affected candidate, in event ID order. The envelope records cutoff, filter semantics and scope. Exact reconstruction requires retained source observations and the applicable external decision history. Retention can make a prior digest unverifiable.

## Eligibility and contamination

`candidate_eligibility_v1` supports two development modes. `candidate_successes` admits ordinary successes as candidates. `explicit_admission` holds ordinary successes until a trusted scoped decision admits them. A decision carries the exact scope and event ID, recorded availability time, action and short non-sensitive reason code. With the default decision cutoff equal to the evaluation timestamp, only decisions recorded on or before the cutoff apply. Explicitly supplying a later cutoff produces a corrected eligibility view. Feed contemporaneous decisions from a trusted source and retain their original recorded time.

The latest effective `admit`, `hold` or `exclude` wins. Conflicting decisions at the same recorded instant raise an error. Later decisions can reverse earlier ones. Exclusion or hold removes the observation from browser, IP and temporal candidates while preserving observed attempt, success, failure and recency statistics. Failed attempts are observations only. Independently verified count is always zero because the current contract carries no independent identity evidence. Incident membership, scores, acknowledgements and dispositions are excluded from this policy. Acknowledgements and dispositions serve operational investigation and require an approved semantic and availability contract before eligibility use.

Default admission can be influenced by successful use of valid credentials. Explicit admission demonstrates a conservative alternative but needs an authorized source and review workflow. Usage frequency and familiarity are observations and cannot establish who authenticated. No empirical trust thresholds are implied.

## Statistical definitions

### Browser and IP

Each family reports observed distinct identifiers, usable and missing candidate observations, availability, a mode and sorted identifier rows. Each row includes candidate success count, first and last success UTC, frequency equal to its count divided by total usable candidates in that family, and coverage-qualified rolling success counts. There is no division when the usable count is zero. The mode chooses the lexicographically first identifier among equal top counts. Browser IDs use the canonical case-sensitive value. IPs use Task 010A normalization, so equivalent IPv6 spellings coalesce and IPv4-mapped IPv6 remains distinct from IPv4. Failed logins, held successes and excluded successes cannot establish identifier familiarity.

### Candidate timing

Hours have 24 buckets indexed 0–23. Weekdays have seven buckets with Monday 0 and Sunday 6. Each distribution includes counts, relative frequencies, mode and observation count. Frequencies divide counts by the number of candidates, and all frequencies and mode are null for an empty sample. Numerically first bucket wins ties. Weekday and weekend fractions count Monday–Friday and Saturday–Sunday respectively. These UTC buckets can differ from employee-local working hours and weekdays.

For each fractional UTC hour `h`, map to angle `θ = 2πh/24`. Compute mean cosine `x`, mean sine `y`, concentration `R = hypot(x, y)`, and mean hour `(atan2(y, x) × 24 / (2π)) mod 24`. An empty sample has null mean and concentration. A resultant at or below `1e-12` is treated as numerically zero, with null mean. A sparse or multimodal sample may have a mean that describes no mode. The histogram and maturity accompany the circular summary. Equal 23:00 and 01:00 observations produce a mean at midnight and concentration approximately 0.966.

### Observed activity

| Statistic | Sample and semantics |
| --- | --- |
| `hourly_attempts` | Per calendar-aligned UTC hour, any outcome. |
| `daily_attempts`, `daily_successes`, `daily_failures` | Per calendar-aligned UTC day, observed outcomes before eligibility policy. |
| `daily_failure_ratio` | One ratio per sample day with attempts, failures divided by attempts for that day. Idle days contribute no ratio. |
| `attempt_gap_seconds`, `success_gap_seconds` | Positive differences between successive distinct observed timestamps, using all attempts or observed successes respectively. Unknown coverage omits gap estimates. Bounded gaps describe events inside the supplied range. |

With bounded coverage, calendar statistics use only complete calendar buckets inside the range, including idle hours and days. In a complete-available or unknown snapshot with no attested lower observation bound, calendar statistics are explicitly marked `observed_buckets_only`. They summarize nonempty buckets, including partial boundary buckets, and do not imply that intervening time was observed to be idle. Rolling statistics are separate from calendar statistics.

Each summary contains `n`, minimum, maximum, mean, median, population standard deviation, P25, P75, P90 and unscaled median absolute deviation. The population variance divides the summed squared deviations from the mean by `n`. Standard deviation is its square root. Quantiles linearly interpolate between the zero-based sorted indices around `(n − 1)p`. MAD is the median of absolute deviations from the sample median. Empty samples have `n=0` and null statistics. A single observed sample has zero population standard deviation and MAD. These values describe a sample and do not establish statistical reliability at low counts.

### Maturity

Defaults are 3 observations to develop, 10 observations to establish, at least 4 distinct UTC days and at least 7 days spanning first to last candidate observation, with coverage of at least that duration. `EMPTY` has no usable candidates. `INSUFFICIENT_HISTORY` has too few or unknown coverage. `DEVELOPING` meets the minimum with known coverage but lacks at least one evidence requirement. `ESTABLISHED` satisfies all development requirements. Timing uses all candidates and each identifier family uses only its usable candidates. Availability reports a nonempty sample independently of maturity. These configurable defaults are unvalidated development criteria and confer no security risk.

## Example and handling requirements

The fictional established profile has 10 candidate successes over 10 days, with 8 observations for its leading browser and 7 for its leading IP. The strongest UTC hour bucket is 09:00. Its cold-start counterpart has empty distributions with null frequencies and `EMPTY` maturity. The local utility prints complete examples and scenario comparisons. [Task 010B verification handover](010B_BEHAVIOURAL_PROFILES_HANDOVER.md)

Profiles reveal account routines and identifier histories. Restrict access and exports to approved purposes and people. Human approval is required for real employee use, notice, retention, deletion, review and correction workflows. This task creates no profile endpoint, persistent profile table or retention job.
