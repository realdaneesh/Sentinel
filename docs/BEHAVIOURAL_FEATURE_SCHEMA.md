# Behavioural feature schema

`behavioural_features_v1` defines 56 numerical inputs for on-demand authentication feature extraction. The dictionary is in vector order. The `FeatureConfig` fingerprint is SHA-256 over the compact JSON configuration containing schema version, fixed window lengths in seconds and feature order. The v1 fingerprint is `45b259eddf79311802aed7c7f65e257c7d71180472d5003501ccc81a0098cb66`. Changes to names, order, durations or semantics require a new schema version. Configuration accepts the v1 version only.

## Event time and coverage

`HistoryContext` freezes its supplied projected observations when constructed. Reuse the context across feature, profile and statistical calls to keep all consumers on the same rows. Use a fresh context for newly arrived observations.

- `T` is the target's original authentication instant in UTC. A window of duration `w` covers `[T − w, T)`. Windows are 300, 900, 3600, 86400, 604800 and 2592000 seconds. The target, future events and equal-time peers are excluded from every historical calculation.
- `A(w)`, `S(w)` and `F(w)` count eligible attempts, successes and failures in a window. `O(field, w)` counts successes with a usable identifier for that field. `M(field, w)` counts the subset of those successes whose identifier matches the target.
- Complete coverage means all available eligible rows at the selected storage snapshot or receipt cutoff. Bounded coverage asserts a contiguous range from the supplied lower bound to the target. A window is covered when the lower bound reaches its lower edge or available history is complete. Unknown coverage allows observed positive evidence and observed age, while leaving counts, last-seen gaps, streak and negative familiarity claims unavailable. Late delivery, retention or omitted sources can limit what any supplied snapshot represents.
- Event histories are keyed by the internal account ID and namespace ID. External employee IDs, producer credentials and source aliases never define the aggregation boundary. Migration-approved historical events inherit their mapped scope. Unmapped legacy accounts are quarantined. Historical incident, alert and analyst data stay outside feature extraction.
- The canonical event ID is used to collapse identical records. Conflicting projections within the scope raise an error. A caller with canonical payload equality information can provide the stored payload hash for stricter comparison. A valid future or simultaneous observation cannot affect the result. Mixed-outcome prior timestamp groups stop the failure streak and contribute zero failures to it, while regular counts include each unique eligible event.
- The default backend view is corrected event time. The optional inclusive receipt cutoff filters on stored `created_at`, which approximates receipt and has no guarantee of commit order or visibility at a particular decision. Earlier events arriving after a decision may change corrected features. For future ML dataset preparation, capture or reconstruct actual availability at each decision with versioned snapshots or a trustworthy commit/processing watermark. Do not use revised profiles or later adjudications as information available at the earlier instant.
- Browser recognition identifies a browser state. Cookie deletion, rotation, shared browsers and browser privacy features can change its relationship to people and physical devices. IPs are parsed and compressed with Python's `ipaddress`, as in existing novelty comparisons. Equivalent IPv6 strings match. IPv4-mapped IPv6 remains distinct from IPv4. Dynamic addressing, VPNs and shared egress can affect familiarity. Failed logins never establish familiarity.
- UTC authentication hours can differ from an employee's local working hours. Fractional hour includes minutes, seconds and microseconds. Hour encoding wraps continuously across midnight. Weekdays are discrete, and Sunday and Monday are adjacent in the cyclic representation.
- Every missing feature is Python `None` and JSON `null`. Zero records in a covered window produce a zero count. Missing denominators, absent comparators and insufficient coverage produce null where the dictionary specifies evidence. Familiarity requires at least one usable prior success to declare a current identifier novel. Novelty describes a first observation only.

## Complete feature dictionary

The target column marks whether the target supplies data. “ID” indicates a comparator taken from the target. Historical fields also use target time to establish their cutoff. The evidence column defines availability. If the evidence is missing the value is null. Flags marked “Always” describe observed data and metadata can qualify a zero. All history features inherit the coverage and identifier limitations above. Recency and age measure elapsed observation time. Account creation date is outside this schema.

| Feature | Type | Range | Unit | Window | Formula | Minimum evidence and missing policy | Target |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `auth_attempts_prev_5m` | int | ≥0 | count | 5m | A(5m) | Covered 5m | No |
| `auth_attempts_prev_15m` | int | ≥0 | count | 15m | A(15m) | Covered 15m | No |
| `auth_attempts_prev_60m` | int | ≥0 | count | 60m | A(60m) | Covered 60m | No |
| `auth_attempts_prev_24h` | int | ≥0 | count | 24h | A(24h) | Covered 24h | No |
| `successful_logins_prev_15m` | int | ≥0 | count | 15m | S(15m) | Covered 15m | No |
| `successful_logins_prev_60m` | int | ≥0 | count | 60m | S(60m) | Covered 60m | No |
| `successful_logins_prev_24h` | int | ≥0 | count | 24h | S(24h) | Covered 24h | No |
| `failed_logins_prev_5m` | int | ≥0 | count | 5m | F(5m) | Covered 5m | No |
| `failed_logins_prev_15m` | int | ≥0 | count | 15m | F(15m) | Covered 15m | No |
| `failed_logins_prev_60m` | int | ≥0 | count | 60m | F(60m) | Covered 60m | No |
| `failed_logins_prev_24h` | int | ≥0 | count | 24h | F(24h) | Covered 24h | No |
| `failure_ratio_prev_15m` | float | [0, 1] | fraction | 15m | F(15m) / A(15m) | Covered 15m and A(15m) > 0 | No |
| `failure_ratio_prev_60m` | float | [0, 1] | fraction | 60m | F(60m) / A(60m) | Covered 60m and A(60m) > 0 | No |
| `failure_ratio_prev_24h` | float | [0, 1] | fraction | 24h | F(24h) / A(24h) | Covered 24h and A(24h) > 0 | No |
| `consecutive_failures_before_event` | int | ≥0 | count | All prior | Count failures in trailing failure-only timestamp groups, stopping at a group with a success | Complete history, or bounded coverage with a terminating success. Mixed group contributes zero failures. | No |
| `current_event_is_failure` | int | 0 or 1 | indicator | Target | 1 for LOGIN_FAILURE, 0 for LOGIN_SUCCESS | Always | Yes |
| `seconds_since_previous_authentication` | float | >0 | seconds | Supplied prior | T minus the timestamp of the latest eligible event | Complete or bounded coverage with a matching observation | No |
| `seconds_since_previous_success` | float | >0 | seconds | Supplied prior | T minus the timestamp of the latest eligible success | Complete or bounded coverage with a matching observation | No |
| `seconds_since_previous_failure` | float | >0 | seconds | Supplied prior | T minus the timestamp of the latest eligible failure | Complete or bounded coverage with a matching observation | No |
| `device_id_available` | int | 0 or 1 | indicator | Target | 1 if target has a usable device_id | Always | Yes |
| `device_history_available` | int | 0 or 1 | indicator | Supplied prior | 1 if any observed success has a usable device_id | Always | No |
| `device_seen_before` | int | 0 or 1 | indicator | All prior | 1 if any prior success matches the target device_id, otherwise 0 with complete history | Current ID and a match, or current ID and ≥1 usable observation in complete history | ID |
| `device_is_novel` | int | 0 or 1 | indicator | All prior | 1 minus device_seen_before | Same as seen_before | ID |
| `device_success_count_prev_30d` | int | ≥0 | count | 30d | M(device, 30d) | Current ID, covered 30d and a usable success | ID |
| `device_success_frequency_prev_30d` | float | [0, 1] | fraction | 30d | M(device, 30d) / O(device, 30d) | Current ID, covered 30d and a usable success | ID |
| `distinct_devices_prev_24h` | int | ≥0 | count | 24h | Number of unique usable device IDs on successes in 24h | Covered 24h | No |
| `distinct_devices_prev_7d` | int | ≥0 | count | 7d | Number of unique usable device IDs on successes in 7d | Covered 7d | No |
| `distinct_devices_prev_30d` | int | ≥0 | count | 30d | Number of unique usable device IDs on successes in 30d | Covered 30d | No |
| `seconds_since_device_last_success` | float | >0 | seconds | Supplied prior | T minus timestamp of last successful authentication matching the target device_id | Complete or bounded coverage with a matching observation | ID |
| `ip_address_available` | int | 0 or 1 | indicator | Target | 1 if target has a usable ip_address | Always | Yes |
| `ip_history_available` | int | 0 or 1 | indicator | Supplied prior | 1 if any observed success has a usable ip_address | Always | No |
| `ip_seen_before` | int | 0 or 1 | indicator | All prior | 1 if any prior success matches the target ip_address, otherwise 0 with complete history | Current ID and a match, or current ID and ≥1 usable observation in complete history | ID |
| `ip_is_novel` | int | 0 or 1 | indicator | All prior | 1 minus ip_seen_before | Same as seen_before | ID |
| `ip_success_count_prev_30d` | int | ≥0 | count | 30d | M(ip, 30d) | Current ID, covered 30d and a usable success | ID |
| `ip_success_frequency_prev_30d` | float | [0, 1] | fraction | 30d | M(ip, 30d) / O(ip, 30d) | Current ID, covered 30d and a usable success | ID |
| `distinct_ips_prev_24h` | int | ≥0 | count | 24h | Number of unique usable ip IDs on successes in 24h | Covered 24h | No |
| `distinct_ips_prev_7d` | int | ≥0 | count | 7d | Number of unique usable ip IDs on successes in 7d | Covered 7d | No |
| `distinct_ips_prev_30d` | int | ≥0 | count | 30d | Number of unique usable ip IDs on successes in 30d | Covered 30d | No |
| `seconds_since_ip_last_success` | float | >0 | seconds | Supplied prior | T minus timestamp of last successful authentication matching the target ip_address | Complete or bounded coverage with a matching observation | ID |
| `login_hour_utc` | int | 0–23 | hour | Target | UTC clock hour, truncated | Always | Yes |
| `login_day_of_week_utc` | int | 0–6 | weekday | Target | UTC weekday, Monday = 0 | Always | Yes |
| `is_weekend_utc` | int | 0 or 1 | indicator | Target | 1 for UTC Saturday or Sunday | Always | Yes |
| `hour_sin` | float | [−1, 1] | unitless | Target | sin(2π × fractional_hour / 24) | Always | Yes |
| `hour_cos` | float | [−1, 1] | unitless | Target | cos(2π × fractional_hour / 24) | Always | Yes |
| `weekday_sin` | float | [−1, 1] | unitless | Target | sin(2π × weekday / 7) | Always | Yes |
| `weekday_cos` | float | [−1, 1] | unitless | Target | cos(2π × weekday / 7) | Always | Yes |
| `prior_authentication_count` | int | ≥0 | count | All prior | Number of eligible events | Complete history | No |
| `prior_successful_login_count` | int | ≥0 | count | All prior | Number of eligible successes | Complete history | No |
| `prior_failed_login_count` | int | ≥0 | count | All prior | Number of eligible failures | Complete history | No |
| `prior_successful_logins_30d` | int | ≥0 | count | 30d | S(30d) | Covered 30d | No |
| `prior_device_observations_30d` | int | ≥0 | count | 30d | O(device, 30d) | Covered 30d | No |
| `prior_ip_observations_30d` | int | ≥0 | count | 30d | O(IP, 30d) | Covered 30d | No |
| `observed_history_age_seconds` | float | >0 | seconds | Supplied prior | T minus oldest eligible observation | At least one observation. Lower bound when coverage is incomplete. | No |
| `has_prior_successful_login` | int | 0 or 1 | indicator | All prior | 1 for an observed success, 0 for zero successes with complete history | An observed success or complete history | No |
| `device_baseline_available` | int | 0 or 1 | indicator | 30d | 1 if 30d is covered and O(device, 30d) > 0 | Always | No |
| `ip_baseline_available` | int | 0 or 1 | indicator | 30d | 1 if 30d is covered and O(ip, 30d) > 0 | Always | No |

## Result envelope and examples

`features` contains the numerical values only, ordered by the dictionary. The envelope carries `feature_order`, the version and fingerprint, target event ID, outcome and UTC timestamp, internal namespace and account IDs, coverage type and UTC lower bound, the covered windows, the optional receipt cutoff, and the eligible row count. Quality metadata counts prior successful events missing each identifier and marks whether a mixed timestamp terminated the streak. Target identifiers are context metadata. Browser and IP strings are excluded from the serialized result. Treat the envelope and derived features as sensitive authentication data.

See the [Task 010A handover](010A_FEATURE_ENGINEERING_HANDOVER.md) for actual fictional vectors and reproduction commands. `python -m services.intelligence demo` prints complete JSON vectors and expected-versus-actual checks. The case with recent failures and unfamiliar identifiers has five earlier failures in five minutes, a 15-minute failure ratio of 1, and both novelty indicators set to 1. The cold-start case has zero prior attempts and null familiarity.
