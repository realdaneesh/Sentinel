# Task 011C evaluation handover

Task 011C implements offline validation calibration and independent test evaluation of the original Isolation Forest artifacts. Model A passed the controlled evaluation at its frozen security 5% validation point. The evidence supports shadow-only integration in Task 012. [Comparative results](ML_DETECTION_EFFECTIVENESS_REPORT.md) · [Integration recommendation](HYBRID_DETECTION_READINESS.md)

## Verified baseline

The workspace began clean except for untracked `burst.json`. The branch was `feat/ml-anomaly-detection` at `ab12ff3976232940b251b971b4c6d47c8b346d3c`. Local and live tracking refs matched. Main stayed at `ba6d9f5`. The cumulative branch diff contained 31 files. All required ancestors were verified, including `6bfd530`, `ba6d9f5`, `d6074d1`, `0fbe9f8`, `a542af8` and `eece368`.

The installed CPython 3.14.2 Windows AMD64 environment matched `requirements-ml.txt`. NumPy 2.5.5, SciPy 1.18.1, scikit-learn 1.10.0 and Skops 0.16.0 were exercised. `pip check` passed. No dependency declarations changed.

The original 5,547 observations, 50 accounts, three namespaces and 75-day dataset passed independent corpus reference replay with fingerprint `3d2e080053de47d11094bab97f9c680e6777081fcf39fba66086b3a607b44211`. The original train/validation/test counts were 1,991 / 711 / 714. Train ended before 2026-03-01 17:11:01 UTC, and test began at 2026-03-11 14:02:01.250000 UTC. The held-out account was `fictional-ns-0/fictional-account-0`, and the held-out namespace was `fictional-ns-2`. The original warm-up, embargo, purge and episode grouping were preserved.

The trusted 011B loader verified all three approved artifacts with their independently recorded fingerprints, logical forests, experiment identities, training rows, feature dimensions and preprocessing. A and B used the same 1,599 normal training rows and retained 25 and 30 columns. C retained 30 columns and used 1,991 rows, including 222 known deviations, 159 controlled security scenarios and 11 unknowns. No model was retrained. [Original model identities](011B_ISOLATION_FOREST_HANDOVER.md#implementation-and-frozen-experiments)

## Implementation, calibration and frozen outputs

`protocol.py` defines frozen identities, independent objective labels, eligibility, slices and operating-point policy. `replay.py` calls the existing deterministic and statistical implementations and the original ML scoring contract. `metrics.py` handles tied ranks and thresholds, conditional and overall denominators, Wilson intervals and paired grouped bootstrap. `workflow.py` separates calibration from the approved test and challenge paths. `reporting.py` generates native and common-population summaries, episodes, errors and alert overlap. The remaining modules provide canonical challenge fixtures, strict JSON artifact publication, demonstrations and CLI operations.

Validation selected A because it detected 38 of 53 controlled security observations versus B's 37 at the 5% cap. A flagged 21 of 548 known legitimate rows and B flagged one. The recall-first policy and 10% development screening floor were chosen before test. The frozen primary security thresholds were 0.5792263264688742 for A, 0.6191666613259141 for B and 0.5629329546743091 for C. All remaining points and both independent objectives appear in the comparative report. No threshold, model, feature or selection policy changed after viewing test outcomes.

| Artifact | Fingerprint |
| --- | --- |
| `011c-plan` | `5e536b80422d80c0306fb561e7f9bdbd7519783238118b1085382369dd81ede9` |
| `011c-plan-validation` | `1256f770552cb542f27ca556e97eeb822ed9a0c8d71b98adc7d708886cefe4e0` |
| `011c-test` | `ec7e8eabce5fb53a00fcc040f458b0215c800f5f589599ea75876fdc9f4c0afe` |
| `011c-challenge` | `b43e53a069c9712c3641946b810b2c67854f376ab2273d2c71bc1d6f0b95d225` |
| Original test membership | `93cebf95b0afc90be85033cfa8aa53063079edc3bf5d993c2e495b47d771e284` |
| Seed-110301 canonical challenge | `14db684e335cd745a9ef75ca897a11ce65a77d748240413504f2686033b707ab` |

The initial implementation materialized all annotations from already validated input in the replay object. It only used validation entries for calibration, but the boundary was tightened to materialize outcomes for the current scored partition only. Earlier artifacts were preserved. Fresh separate calibration and test executions reproduced both original fingerprints exactly. The challenge fingerprint also reproduced.

## Results and limits

Model A found 53 of 65 security-labelled test rows with 22 false positives among 554 eligible legitimate rows. B found 48 with five false positives. C found 49 with 12 false positives and lower AP than B. A's original selection remains fixed. B's statistical extension changes the recall and workload trade-off. C's different cohort also changes imputation, so its comparison is descriptive.

Rules detected 11 of 65 security-labelled test rows and all 11 annotated security episodes. A detected every grouped positive episode, improved median elapsed time on that controlled group, and repeated flags within episodes. A's overlap with existing rules supports possible additional event-level evidence without measured incremental episode coverage. Statistics performed competitively on the common population. The separate challenge confirmed technical scoring availability, limited cold-history support, and exact identical-evidence equivalence. [Native and common results, uncertainty, error examples and slice denominators](ML_DETECTION_EFFECTIVENESS_REPORT.md)

## Demonstrations and regression

| Cases | Expected and observed |
| --- | --- |
| A–F | Three frozen models verified. An incorrect artifact fingerprint failed. Objective-specific mapping and unknown exclusion agreed with independent expectations. The hand-counted confusion matrix was 1/1/1/1 and an undefined recall was null. |
| G–N | Score orientation matched the frozen contract. Calibration reproduced from validation only, handled tied values as a group, enforced the integer FPR cap and emitted no alerts when necessary. The plan validated and rejected a threshold edit. A poisoned in-memory test value did not affect calibration. |
| O–S | The offline event replay matched a live adapter fixture at risk score 75 and existing critical severity. Statistical abstention survived, both fitted variants were comparable, C retained its distinct cohort and held-out history stayed scoped. |
| T–X | Cold history and missing telemetry yielded explicit diagnostics. Identical evidence produced identical scores and decisions. The annotated cold episode aggregated once and its challenge result fingerprint reproduced. |
| Y–Z | Pure schema inspection worked without optional imports. A disposable fictional portal run preserved seven detection results, one incident, one alert and their evidence links across offline evaluation. |

All 26 new demonstrations passed. The existing 20 model, 20 dataset and 41 Phase 010 demonstrations also passed. The complete Sentinel suite passed 535 with eight opt-in skips and eight existing warnings, including 21 new evaluation tests. With NumPy, SciPy, scikit-learn and Skops imports blocked and the optional model test module omitted, 515 passed with nine skips and eight existing warnings. The standalone employee portal suite passed 51 tests. PostgreSQL 16 passed 31 disposable tests and shut down normally.

## Performance

Windows 11 build 26100, Intel64 family 6 model 186, 12 logical CPUs, CPython 3.14.2 and the pinned 011B dependencies. Three repeated offline runs evaluated 711 validation rows, 714 test rows and 20 challenge rows. P90 is nearest rank and equals the maximum with three samples. These are offline workflow timings.

| Phase | Median seconds | P90 | Max |
| --- | ---: | ---: | ---: |
| Dataset validation and corpus verification | 1.958 | 2.334 | 2.334 |
| Three approved model loads | 1.693 | 5.096 | 5.096 |
| Validation baseline replay | 2.955 | 3.040 | 3.040 |
| Validation scoring | 0.242 | 0.251 | 0.251 |
| Threshold calibration | 0.028 | 0.028 | 0.028 |
| Test baseline replay | 3.110 | 3.143 | 3.143 |
| Test scoring | 0.221 | 0.223 | 0.223 |
| Validation and test metric calculation, respectively | 0.096 / 0.097 | 0.100 / 0.106 | 0.100 / 0.106 |
| Validation and test uncertainty, respectively | 0.027 / 0.027 | 0.030 / 0.027 | 0.030 / 0.027 |
| Challenge generation | 0.001 | 0.001 | 0.001 |
| Complete challenge | 0.164 | 0.166 | 0.166 |
| Report publication | 0.289 | 0.416 | 0.416 |
| Total | 11.353 | 15.111 | 15.111 |

## Verified PowerShell commands

Run from the repository root. Use fresh output names when the named directories already exist. Record the calibrate command's plan fingerprint independently before running test or challenge.

```powershell
$python = '.\.venv\Scripts\python.exe'
& $python -m pip check
& $python -m services.intelligence.ml doctor
& $python -S -m services.intelligence.dataset validate ml-datasets/011a-development --corpus ml-datasets/011a-development.json
& $python -m services.intelligence.evaluation doctor
& $python -S -m services.intelligence.evaluation schema
& $python -m services.intelligence.evaluation calibrate 011c-plan
$approved = '5e536b80422d80c0306fb561e7f9bdbd7519783238118b1085382369dd81ede9'
& $python -m services.intelligence.evaluation inspect 011c-plan --expected $approved
& $python -m services.intelligence.evaluation test 011c-test --plan 011c-plan --expected $approved
& $python -m services.intelligence.evaluation challenge 011c-challenge --plan 011c-plan --expected $approved
& $python -m services.intelligence.evaluation validate 011c-test --expected ec7e8eabce5fb53a00fcc040f458b0215c800f5f589599ea75876fdc9f4c0afe
& $python -m services.intelligence.evaluation benchmark --plan 011c-plan --expected $approved --repetitions 3

& $python -m pytest tests --basetemp ('sentinel-pytest/011c-full-' + [guid]::NewGuid().ToString('N')) -p no:cacheprovider
foreach ($mode in 'demo','profile-demo','statistical-demo') {
    & $python -S -m services.intelligence $mode
}
& $python -S -m services.intelligence.dataset demo
$env:DATABASE_URL = 'sqlite:///:memory:'
$env:ENVIRONMENT = 'development'
$env:DEBUG = 'false'
$env:SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
& $python -m services.intelligence.ml demo --portal
& $python -m services.intelligence.evaluation demo --portal --plan 011c-plan --expected $approved

$env:PORTAL_SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$env:PORTAL_DEBUG = '1'
$env:PORTAL_DB_NAME = '011c-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
Push-Location demo_apps/employee_portal
try {
    .\.venv\Scripts\python.exe manage.py test
    .\.venv\Scripts\python.exe -m pip check
} finally {
    Pop-Location
}
```

For PostgreSQL, use the [disposable cluster setup](010A_FEATURE_ENGINEERING_HANDOVER.md#verified-windows-powershell-commands) with the [31-test suite listed in the 011A handover](011A_ML_DATASET_HANDOVER.md#verified-powershell-commands). Review local evaluation output names before cleanup. Delete only the applicable generated evaluation directories and reports under `ml-evaluations/`. The disposable portal verification creates separate lab files with the `011c-evaluation-` prefix. [Access and retention policy](SECURITY.md#offline-model-evaluation)

## Final repository and owner decisions

HEAD stayed at `ab12ff3`, the index stayed empty, and all 960 original SHA-256 records matched, including database sidecars, the original generated datasets and model artifacts, and untracked `burst.json`. Generated detailed evaluation reports and benchmarks are ignored. Whitespace checks passed for modified and new files, and 253 local documentation links resolved across 44 Markdown files. Task 012 may implement controlled shadow observation using this evidence. Owner decisions still include real data authorization, independent label policy, a review budget, evidence gating, and thresholds on representative data before any operational effect.

Exact recommended staging inventory

```text
.gitignore
README.md
docs/011C_MODEL_EVALUATION_HANDOVER.md
docs/ARCHITECTURE.md
docs/BEHAVIOURAL_INTELLIGENCE_ARCHITECTURE.md
docs/DEVELOPMENT_ROADMAP.md
docs/HYBRID_DETECTION_READINESS.md
docs/ML_DATASET_READINESS.md
docs/ML_DETECTION_EFFECTIVENESS_REPORT.md
docs/ML_EVALUATION_SCHEMA.md
docs/PROJECT_SPEC.md
docs/SECURITY.md
services/intelligence/evaluation/__init__.py
services/intelligence/evaluation/__main__.py
services/intelligence/evaluation/artifacts.py
services/intelligence/evaluation/challenges.py
services/intelligence/evaluation/demonstrations.py
services/intelligence/evaluation/metrics.py
services/intelligence/evaluation/protocol.py
services/intelligence/evaluation/replay.py
services/intelligence/evaluation/reporting.py
services/intelligence/evaluation/workflow.py
tests/intelligence/test_ml_evaluation.py
```

Proposed commit message

```text
feat(intelligence): evaluate Isolation Forest models and calibrate anomaly thresholds
```

READY FOR TASK 012 WITH DOCUMENTED LIMITATIONS
