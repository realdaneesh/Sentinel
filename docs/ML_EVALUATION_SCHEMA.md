# Offline authentication model evaluation

Task 011C evaluates three frozen Isolation Forest artifacts over the original controlled dataset. The plan uses `authentication_ml_evaluation_plan_v1` and each report uses `authentication_ml_evaluation_v1`. The CLI verifies the dataset, canonical corpus and independently recorded 011B model fingerprints before scoring. There is no fitting step or live detection integration. [Dataset schema](ML_DATASET_SCHEMA.md) · [Model schema](ML_MODEL_SCHEMA.md)

## Independent objectives

| Objective | Positive | Negative | Unknown |
| --- | --- | --- | --- |
| Behavioural anomaly | Annotated unusual hour, unexpected browser or IP, high frequency, failed burst, combined deviations and predeclared challenge deviations with a matching behaviour or security category. | Routine activity and routine incorrect-password attempts, plus explicitly ordinary challenge conditions. | Compromise mimics, legitimate context changes without an independent abnormality judgement, low evidence, incomplete telemetry and unmapped annotations. |
| Controlled security scenario | Generator or challenge security intent. | Independently constructed normal scenarios, including legitimate context changes. | Behavioural deviations without an independent security annotation, unannotated targets and explicit unknowns. |

Objectives use scenario annotations rather than detector output. The behavioural objective leaves legitimate context changes unjudged where the corpus records a change without independently judging it abnormal. It also excludes mimics whose security intent supplies no independent unusualness judgement. Unknown rows contribute to workload and coverage, and are excluded from supervised counts.

## Scoring and baselines

Models A and B share the normal-only fitting cohort, and C uses the separately fitted all-training cohort. Each model uses its own frozen preprocessing and ordered 011A columns. Higher `-score_samples` means greater numerical unusualness, with technical availability kept separate from personal-history and telemetry support.

Rule replay calls the existing event-level burst, successful-login novelty and risk functions. It scopes history to one namespace/account and applies the controlled availability cutoff. The inclusive burst rule sees the target and other available timestamp peers. Novelty requires earlier successful evidence. As in the live adapter, the rule path reads visible scoped history and reports the existing medium, high and critical boundaries. A rule with insufficient history emits no signal and remains an operationally evaluated rule decision. Replay does not reconcile incidents.

Statistical replay calls 010C with its default configurations and the compatible 011A coverage and eligibility snapshot. The combined statistical decision is positive for any available positive, negative if at least one applicable comparison is negative with neither positive, and abstains when both are unavailable. Lower hour mass and lower empirical activity tail are oriented as higher anomaly rank. The common population requires both components to be applicable. Native and common-population comparisons are both exported. [Statistical schema](STATISTICAL_ANOMALY_SCHEMA.md)

## Thresholds and independent execution

Calibration separately selects empirical validation FPR caps of 1%, 5% and 10%, plus maximum validation F1, for all three models and both objectives. Each finite candidate is a distinct labelled, scored validation value. A row flags at score greater than or equal to that value, so tied scores move together. The null threshold represents no alerts. Caps use the floor of the percentage times the count of eligible labelled validation negatives. Constrained points maximize recall, minimize false positives on a recall tie and select the highest threshold on a remaining tie. Maximum F1 resolves ties by recall, fewer false positives and the highest threshold. Undefined calibration populations yield no alerts.

Only validation drives selection. The security 5% point ranks A/B by recall, lower FPR, precision, coverage and fewer retained features. A candidate must meet the predeclared 10% recall floor for further evaluation. Model C is a sensitivity check. The floor is an experimental screening choice. The test and challenge commands require the independently recorded plan fingerprint and never recalibrate. Dataset integrity validation may process the full artifact's structure. Calibration scoring and outcome materialization use only validation membership. This is controlled experimental separation.

## Metrics and uncertainty

Reports include supervised confusion counts, native covered precision/recall/specificity/F1/FPR/FNR/balanced accuracy, overall recall and FPR using all objective-eligible rows, abstentions split by truth class, prevalence, unknown labels and operational alert rates. Undefined divisions are JSON null. ROC-AUC and curves need both classes. Average precision is the non-interpolated sum of changes in recall weighted by precision. A positive-only slice can have AP but has no ROC-AUC. Scores on unknown labels still contribute to operational flags. [Scikit-learn metrics reference](https://scikit-learn.org/stable/modules/model_evaluation.html)

Wilson 95% intervals for key proportions describe row-level uncertainty and do not account for shared histories. Paired cluster bootstrap resamples namespace/account groups with replacement, retaining within-account dependencies and detector pairing. It uses seed 1103, 300 samples and empirical 2.5th and 97.5th percentiles. The report includes group counts and undefined samples. This does not establish tenant-level independence. [NIST Wilson interval guidance](https://www.itl.nist.gov/div898/handbook/prc/section2/prc241.htm)

Episode summaries use independent episode IDs and the earliest annotated original event as onset, including excluded early members when the episode remains evaluable. They report flags, time to first flag, duplicate flags and positive episode recall. Incomplete negative episode annotation prevents general episode precision. Slice definitions and challenge construction are fixed in the plan. The cold-start and telemetry challenges are separate canonical histories, scored with the original fitted preprocessors.

## Publication and retention

The manifest is published last in each new directory under ignored `ml-evaluations/`. All content is strict JSON. Compact, sorted UTF-8 JSON is hashed with SHA-256 excluding the containing fingerprint field. The plan binds the frozen input and output membership digests, model, feature and preprocessing identities, policy, thresholds with independent fingerprints, validation selection and challenge corpus fingerprint. Each report binds its partition, plan fingerprint, dataset and model identities, objective results and membership. Timings are separate. Loading a plan with an independently recorded fingerprint prevents an edited threshold from silently entering the final run.

Restrict access to detailed outputs and retain them only for the approved controlled experiment. Reference IDs and derived behaviour remain sensitive. Delete named local evaluation artifacts under the approved retention policy. External export, real employee data and real cross-tenant evaluation require separate owner approval. [Security policy](SECURITY.md#offline-model-evaluation) · [Evaluation handover](011C_MODEL_EVALUATION_HANDOVER.md)
