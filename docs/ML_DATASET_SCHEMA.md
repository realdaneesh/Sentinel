# Offline authentication dataset schema

`authentication_ml_dataset_v1` represents post-authentication assessment after the credential check produces a success or failure. The canonical outcome is observable at this stage. Pre-authentication use requires its own feature contract and validation. The manifest records the [canonical event](EVENT_SCHEMA.md), [feature](BEHAVIOURAL_FEATURE_SCHEMA.md), [profile](BEHAVIOURAL_PROFILE_SCHEMA.md) and [statistical](STATISTICAL_ANOMALY_SCHEMA.md) versions, their applicable configuration fingerprints, eligibility policy, corpus identity and seed, exact partition boundaries and content fingerprints.

## Ordered numerical manifest

The table gives array order. The first 19 entries form the base. The three statistical measurements are optional and follow the base. The builder appends a binary integer mask named `<measurement>__available` for each entry marked nullable, in the same measurement order. A mask of 1 indicates a present value, including measured zero. A mask of 0 accompanies JSON null. Source fields have the column name unless qualified in the table. The CLI's `schema` command prints the exact ordered types.

| Column | Type, units and range | Historical dependencies and nulls | Transformation and purpose |
| --- | --- | --- | --- |
| `auth_attempts_prev_60m` | Integer count ≥0 | Covered trailing hour. Nullable. | `log1p`. Captures activity volume. Overlaps the shorter failure count and statistical activity tail. |
| `failed_logins_prev_5m` | Integer count ≥0 | Covered trailing five minutes. Nullable. | `log1p`. Captures short failure bursts. Overlaps streak and ratio. |
| `consecutive_failures_before_event` | Integer count ≥0 | Known coverage and a resolved streak. A mixed timestamp group ends the streak conservatively. Nullable. | `log1p`. Captures ordering beyond fixed windows. |
| `failure_ratio_prev_15m` | Float fraction [0,1] | Covered trailing 15 minutes and nonzero attempt denominator. Nullable. | Identity. Captures failure concentration. |
| `current_event_is_failure` | Integer binary | Canonical target outcome. | Identity. Captures an observed outcome, which would leak the outcome if used before authentication. |
| `seconds_since_previous_authentication` | Float seconds ≥0 | Known coverage and a prior attempt. Nullable. | `log1p`. Captures recency of overall activity. |
| `seconds_since_previous_success` | Float seconds ≥0 | Known coverage and a prior success. Nullable. | `log1p`. Captures successful activity recency. Correlates with overall recency. |
| `seconds_since_previous_failure` | Float seconds ≥0 | Known coverage and a prior failure. Nullable. | `log1p`. Captures failed activity recency. Correlates with recent failure count. |
| `device_id_available` | Integer binary | Present current browser identifier. | Identity. Distinguishes absent telemetry from missing historical support. |
| `device_baseline_available` | Integer binary | Covered 30 days and a usable observed-success browser. | Identity. Measures browser support and correlates with frequency availability. |
| `device_success_frequency_prev_30d` | Float fraction [0,1] | Successful uses of this browser divided by usable observed successes in covered 30 days. Missing current identifier or support yields null. | Identity. Represents browser familiarity without the identifier. |
| `ip_address_available` | Integer binary | Present current IP. | Identity. Distinguishes absent network telemetry from missing history. |
| `ip_baseline_available` | Integer binary | Covered 30 days and a usable observed-success IP. | Identity. Measures IP support and correlates with browser support. |
| `ip_success_frequency_prev_30d` | Float fraction [0,1] | Successful uses of this IP divided by usable observed successes in covered 30 days. Missing current IP or support yields null. | Identity. Represents network familiarity without the address. |
| `hour_sin` | Float unitless [-1,1] | Current UTC time of day. | Identity. Preserves cyclic ordering with its cosine. |
| `hour_cos` | Float unitless [-1,1] | Current UTC time of day. | Identity. Completes the cyclical hour pair. |
| `weekday_sin` | Float unitless [-1,1] | Current UTC weekday, Monday 0. | Identity. Preserves cyclic ordering with its cosine. |
| `weekday_cos` | Float unitless [-1,1] | Current UTC weekday, Monday 0. | Identity. Completes the weekday pair. |
| `coverage_known` | Integer binary | 1 for a bounded or complete-available `FeatureResult.history.coverage`. | Identity. Distinguishes unknown coverage from observed inactivity. |
| `observed_hour_mass` | `HourEvidence.observed_hour_mass`, float fraction [0,1] | Smoothed mass from 010B candidate successes with established timing maturity. Null on failures or insufficient evidence. | Identity. Adds personal context to cyclical hour. |
| `empirical_upper_tail` | `FrequencyEvidence.empirical_upper_tail`, float fraction [0,1] | Covered nonoverlapping reference hours before the current rolling hour. Null with inadequate coverage, active intervals or rolling activity evidence. | Identity. Gives account-relative activity evidence and remains defined at zero MAD when other gates pass. |
| `reference_intervals` | `FrequencyEvidence.reference_intervals`, integer count ≥0 | Covered reference intervals, capped by the statistical configuration. Zero means no covered reference intervals. | `log1p`. Records tail resolution and support. |

All prior inputs are restricted by scoped identity, original event time, coverage and selected availability. The base familiarity measures use 010A observed successes and are independent of profile eligibility. The extension's hour mass uses eligibility-filtered 010B candidate successes. The activity extension uses observed attempts. Output masks and temporal components may correlate with account schedules and sources. Other overlapping windows, derived success counts, raw calendar fields, history-age proxies, identifier cardinalities, profile histograms and zero-MAD-prone robust deviation are omitted for the initial ablation. Raw identifiers, exact timestamps, rule outputs, risk scores, severity, incident or analyst outcomes, labels, statistical threshold decisions and future-derived values are excluded from the numerical contract. Covered windows and statistical abstention reasons remain diagnostic metadata. The source feature definitions account for zero denominators, absent identifiers, missing prior observations and inadequate baseline maturity.

## Availability and coverage

In `controlled_as_available`, every observation carries an explicit fictional UTC availability instant. The scoring boundary is the original target instant. A target received later is retained as possible history and excluded as an example in this mode. Prior observations must be available at or before scoring and have strictly earlier original event times. Availability ties are inclusive within the same batch. Original timestamp peers always remain excluded. Exact duplicates collapse to the earliest attested delivery. Conflicting payloads and ambiguous same-instant eligibility updates are rejected.

In `corrected_event_time`, earlier original observations can contribute regardless of late or unknown availability. Both modes restrict decisions to scoped visible successes and `recorded_at <= target.timestamp`. Each dataset and retained lineage row declare one availability mode. Stored receipt approximations and exact historical production replay are unsupported.

Complete available history covers all selected observation windows. Bounded coverage is contiguous from its declared inclusive start to the exclusive target instant. Unknown coverage carries observations without attesting inactivity or full windows. After a simulated outage the bounded coverage interval starts afresh. Current browser and IP presence can remain known even when historical coverage is unknown.

## Labels, partitions and training

`controlled_authentication_label_v1` records the target event, scenario, optional corpus-wide episode ID, category, availability instant, method and optional description. A known category requires a controlled construction annotation with an availability instant. Categories are normal, behavioural deviation, controlled security scenario and unknown. An absent annotation becomes explicitly unannotated and unknown. Labels express fictional construction intent. The pipeline has no source of adjudicated real-world attack labels.

Targets are ordered first by original UTC timestamp and then by canonical event ID. Training ends before `train_end`, validation begins there and ends before `validation_end`, and test begins at `validation_end`. The CLI defaults to source time quantiles 70% and 85% after any warm-up. Explicit cutoffs can freeze an experiment. An episode crossing a split or warm-up boundary is excluded as a group. An optional embargo removes rows at the start of validation and test, and the label-lookahead purge removes rows whose horizon reaches the next split. Earlier observations may serve as later historical context even if excluded as training examples. Rolling and unbounded personal histories can overlap between partitions, so sequential examples are dependent.

Declared account and namespace holdouts supply no training targets. Their scoped personal history remains eligible, and lineage distinguishes training representation from held-out and otherwise unrepresented accounts. Cold start means zero prior observations in the retained snapshot. A small slice can have too few rows for evaluation.

`normal_only` selects normal labels available strictly before the training cutoff. `all_training` keeps every eligible training target. Cohort reporting distinguishes known deviations, security scenarios and unknowns at that cutoff. Fixed transforms use identity or `log1p`. The fitter drops all-null and constant columns using the selected training cohort, retains independently varying masks and fits medians after fixed transforms. It records selected training rows' values and identity in a fingerprint, along with configuration, imputation, disposition and column order. Later transforms use these frozen parameters and require finite output. A very small cohort can yield zero retained columns. Isolation Forest does not inherently require standardized feature scaling.

## Artifacts and validation

Corpus JSON is separate and contains fictional canonical projections. A dataset directory contains nine files. A numerical row joins to the corresponding element at the same zero-based partition offset in `row_order.json`.

| File | Content |
| --- | --- |
| `manifest.json` | Version, ordered column definitions, scoring stage, source and generation configuration, schema and configuration digests, dataset digest and per-file content digests. Written last. |
| `features.json` | Ordered raw numerical arrays for train, validation and test. |
| `row_order.json` | Parallel reference arrays in each numerical partition. |
| `membership.json` | A partition or exclusion reason for every requested target. |
| `lineage.json` | Retained row scope, timestamp, availability mode, coverage, prior count and fingerprint, diagnostics, holdout and cold-start metadata. |
| `labels.json` | Label provenance in chronological target order, including excluded targets. |
| `source.json` | Observation references, scoped times, availability and target coverage used to reconstruct snapshot eligibility. |
| `preprocessing.json` | Frozen parameters and training provenance. |
| `quality.json` | Cohort, partition, scenario, coverage, availability and per-partition missingness, constant/all-null and median summaries. |

SHA-256 covers compact, key-sorted UTF-8 JSON with ordered arrays. The normalized corpus digest covers canonical observations, decisions, labels and generation settings. The dataset digest covers the manifest with its own fingerprint field removed. JSON preserves nulls and rejects nonfinite tokens and duplicate keys. Validation checks types, allowed ranges, masks, alignment, ordered partitions, episode separation, scoped history lineage, checksums and training-only preparation. Supplying the original corpus additionally verifies every artifact against independent reference replay. Fingerprints detect content changes and establish reproducibility. Access controls still govern untrusted files.

Use ignored local storage and the approved fictional lab for this workflow. Derived patterns and scope references can be sensitive. [Access and retention policy](SECURITY.md#offline-authentication-datasets) · [Verified commands](011A_ML_DATASET_HANDOVER.md#verified-powershell-commands)
