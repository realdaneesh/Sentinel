# Behavioural intelligence architecture

Proposed pipeline: authentication history → behavioural profiles → numerical feature extraction → statistical detection and ML inference → hybrid risk assessment → explainable evidence. The present backend uses deterministic burst and novelty rules and heuristic scoring. This design adds new evidence after source-scoped identity and real website telemetry are verified. See the [telemetry architecture](AUTHENTICATION_TELEMETRY_ARCHITECTURE.md).

## Profiles and features

Task 010A implements [the v1 feature schema](BEHAVIOURAL_FEATURE_SCHEMA.md) as pure computation over scoped event histories, with a read-only backend adapter for on-demand extraction. Its exact-IP and browser frequencies use unsmoothed successful-authentication counts, and its temporal features use UTC. The profile and detector designs below describe subsequent tasks. See the [implementation handover](010A_FEATURE_ENGINEERING_HANDOVER.md) for coverage, replay and benchmark results.

Task 010B implements [the v1 historical profile](BEHAVIOURAL_PROFILE_SCHEMA.md) with scoped read snapshots and in-memory replay. Ordinary successes can be candidates under the default development policy. Explicit admission, holds and reversible exclusions are available to trusted callers. Per-family maturity describes available evidence. Persistent profiles and organization-local hour distributions remain future design work. The internal statistical comparisons are described below. [Task 010B handover](010B_BEHAVIOURAL_PROFILES_HANDOVER.md)

Maintain one versioned profile per scoped Sentinel account. Build habitual distributions from prior eligible successful authentications. Maintain separate recent-attempt counters for successes and failures so bursts can be scored without teaching them as normal. Use bounded observation windows, counts, first and last seen timestamps, and coverage metadata. Define event time, ingest time, time-zone provenance, and observation availability for every feature. A configured organization time zone is sufficient for the first portal. Keep UTC storage, handle daylight-saving folds explicitly, and make working days configurable.

| Feature | As-of computation |
| --- | --- |
| Browser and IP novelty | Compare a present browser identifier or normalized IP against known eligible values. Record available, unseen and insufficient-history states independently. |
| Browser usage frequency | Smoothed prior successes with this browser divided by successes with an observed browser. |
| Network usage frequency | Same conditional frequency for an approved network grouping, such as configured IP prefixes. Exact IP novelty and network rarity are correlated evidence. |
| Login hour frequency | Prior success histogram by local hour. Use smoothed frequencies and consider circular neighbours near midnight. |
| Recent failed authentication count | Count strictly earlier failures over versioned rolling windows. Keep existing burst rule semantics as a separate source of evidence. |
| Recent authentication frequency | Count earlier attempts over configured windows and compare with the account's observed frequency distribution. |
| Time since previous authentication | Difference from the last qualifying prior attempt. Include availability and specify whether the feature counts any attempt or only successful logins. |
| Working day patterns | Smoothed day-of-week and workday/non-workday proportions under the configured calendar. |
| Baseline maturity | Prior success count, covered days, recency and observation completeness. Report these to analysts. |
| Optional geographical deviation | Compare coarse regions or distances with approved prior observations only when accuracy and network context support it. Omit when provider, accuracy, VPN or missing IP makes it unreliable. |

## Point-in-time computation and profile protection

Score each event using a history snapshot strictly before its event time and observable before its scoring cutoff. Exclude simultaneous timestamps from each other's history in the initial design and use stable IDs for deterministic replay ordering. Track receipt time and version replay separately from the original as-observed score. Late events may amend the current profile and produce a versioned replay, while evaluation of live performance reconstructs the original history available at decision time. Store historical snapshots or reconstruct incrementally from ordered eligible events. Fit imputers, clipping thresholds and model parameters on training data only. Use chronological training, calibration and untouched test windows with purge gaps where overlapping windows or incidents would contaminate comparisons. Group related episode records together. Where useful, hold out entire sources or identities to measure transfer.

Cold-start accounts continue to get existing rule coverage. Gate maturity-dependent signals on measured profile coverage and record an abstention reason when insufficient history makes an inference unreliable. Use explicit presence masks and training-fitted imputers for applicable features, and preserve the distinction between missing, unknown, zero and observed novelty. Use separate evaluation slices for partial data, new accounts, shifts, VPNs, shared browsers and source changes.

Compute features before profile updates. Admit habitual observations only after a configurable eligibility window and a controlled policy check. Quarantine suspected compromise and review or reverse updates when analyst labels arrive. Limit per-identity influence with rolling/window bounds and cap repetitive activity in summary and training data. Screen known attack/simulation periods, duplicate deliveries and poor-coverage records. Measure contamination sensitivity, since unlabelled successful attacks can enter training and excluding every rare legitimate pattern can bias the model.

## Statistical baseline and model

Task 010C implements internal UTC hour and high-activity comparisons with explicit abstention. Timing uses a smoothed circular hour histogram from candidate successes. Activity uses equal-length, covered windows disjoint from the observed hour. Conditional weekday comparisons and integration into risk decisions remain future work. [Statistical schema](STATISTICAL_ANOMALY_SCHEMA.md) · [Verification handover](010C_STATISTICAL_ANOMALY_HANDOVER.md)

Start with transparent smoothed hour/browser frequencies, recent-count quantiles or robust median deviations, and interpretable minimum-history gates. Shadow-test a shared Isolation Forest over per-account numerical deviation features. Use a shared model within an approved training boundary to pool data while each account supplies its own expected behaviour. Exclude raw account identifiers, cookie values and IP strings from the model vector. Per-account models would need more data and operational support. A single global raw-behaviour baseline would lose account context. Local Outlier Factor in novelty mode is an optional held-out comparison. Autoencoders are a future extension if meaningful improvement justifies their complexity. See [scikit-learn novelty and outlier detection](https://scikit-learn.org/stable/modules/outlier_detection.html).

Use shared versioned feature logic for offline replay and inference. Store feature schema, dataset window and eligibility policy, model version, calibration and threshold separately. Map anomaly scores to a documented orientation. Treat model scores as relative anomaly indicators. Validate alert rate, recall on adjudicated/replayed incidents and precision on reviewed cases where labels support those claims, plus coverage, detection delay and latency. Report label uncertainty and slice metrics. Choose thresholds against impact and analyst capacity. Fix no ML accuracy targets or hybrid weights before evaluation.

## Integration, explanations and lifecycle

Keep the deterministic rule path independently executable. Run statistical and ML paths after scoped feature construction and publish them in shadow before changing incident priority. A strong rule detection sets a severity or action floor under the approved policy. Missing features, model outages, invalid output and uncertainty leave the rule path intact. Track duplicate evidence, such as IP novelty appearing in both rules and model features, during calibration. Use an additive versioned evidence response for Tanish's dashboard and preserve existing event/incident references and explanations.

Expose observed values and contextual counts or ranges in human terms, plus timestamps, recent window and version. A statement such as “This was the first observed browser in 21 eligible sign-ins” can be justified by profile evidence. Report model output and its availability separately from explanatory deviations and avoid claiming that a feature caused the model score without validated attribution. Restrict raw evidence to authorized analyst views.

Capture bounded analyst feedback with reason, actor, timestamp, scoped subject and model/evidence version. Treat false-positive, confirmed and inconclusive dispositions as provisional observations with an audit trail. Monitor drift, missing-feature rates, alert volume and subgroup performance. Retrain only from an approved versioned dataset with documented exclusions and quality checks. Compare candidates against current rules, statistics and the champion model, shadow evaluate, review, approve, and keep a rollback to the last approved artifact or rules only. Ingestion never triggers automatic model promotion.
