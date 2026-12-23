# Task 011B Isolation Forest handover

Task 011B provides offline Isolation Forest training, continuous scoring and trusted local artifact loading. The model contract is `authentication_isolation_forest_v1` and the result contract is `authentication_ml_score_v1`. Both primary experiments are frozen for independent Task 011C evaluation. [Model schema](ML_MODEL_SCHEMA.md)

## Baseline and environment

The work started on a clean tracked tree and empty index at `6bfd530ee9be50f36a3aca5ede4c8378267fe7e7` on `feat/ml-anomaly-detection`. The live branch and remote-tracking ref matched. Both live and local main remained at `ba6d9f5`. All required ancestors were verified, including `d6074d1`, `0fbe9f8`, `a542af8` and `eece368`. Only `burst.json` was initially untracked.

Verified on Windows x86-64 with CPython 3.14.2. NumPy 2.5.5, SciPy 1.18.1 and scikit-learn 1.10.0 resolved to CPython 3.14 Windows AMD64 wheels. Skops 0.16.0 resolves to a universal Python wheel. The optional requirements file pins transitive dependencies, including the backend's existing Packaging 26.3, without making them backend requirements. The fitted and reloaded smoke forest returned exactly equal scores. Backend and portal `pip check` passed. [Scikit-learn release files](https://pypi.org/project/scikit-learn/1.10.0/#files) · [Skops release files](https://pypi.org/project/skops/0.16.0/#files)

The initial download into the workspace hit a Windows permission error. Downloading the same binary dependencies to a system temporary wheelhouse succeeded. The first serialization smoke test identified the native tree type required by Skops. The final loader accepts that explicit type for independently approved local artifacts and rejects extra types. The first portal command inherited a non-boolean `DEBUG`; rerunning with the explicit development settings below worked.

## Implementation and frozen experiments

`contract.py` declares supported variants, dependencies, score conventions and feature compatibility. `training.py` validates the 011A artifact, selects only training rows, verifies or refits 011A preprocessing, and fits scikit-learn. `scoring.py` checks exact feature order and returns evidence alongside the continuous score. `artifacts.py` validates independently approved manifest receipts, local paths, model bytes, type allowlist, dependency versions and state. `demonstrations.py` and `benchmark.py` exercise the controlled paths. `__main__.py` exposes the offline CLI without optional dependencies for schema and configuration inspection.

Independent canonical-corpus replay verified the existing development fingerprint `3d2e080053de47d11094bab97f9c680e6777081fcf39fba66086b3a607b44211`. Its 5,547 observations cover 50 fictional accounts, three namespaces and 75 days. The existing outputs were reused. The shared fitting cohort excludes the held-out scope and keeps 1,599 normal rows with labels available before the training cutoff. The extended all-training experiment retains all 1,991 eligible rows, including 222 known deviations, 159 known security scenarios and 11 unknown labels.

The base variant starts from 19 measurements and nine masks. Extended starts from 22 measurements and eleven masks. The exact 011A feature order is frozen in each artifact. The base refits its preprocessing from the same normal cohort. Extended reuses the validated frozen 011A preprocessing. The contamination experiment refits on its own training rows. All three dropped training-constant coverage fields `coverage_known`, `auth_attempts_prev_60m__available` and `failed_logins_prev_5m__available`. The retained dimensions are 25, 30 and 30, respectively. The manifest includes exact imputation values, transforms, column dispositions and fingerprinted training provenance.

All three fits used 200 trees, seed 42, a single job, no bootstrap, all retained features, automatic contamination, and automatic sampling resolved to 256 observations per tree with an estimator offset of -0.5. That offset is retained as model provenance. The score is `-score_samples` and carries the availability of input evidence. The workflow does not interpret the offset as a security threshold.

| Local experiment | Experiment ID | Logical forest fingerprint |
| --- | --- | --- |
| `011b-base` | `50252fa6b18f55b1f81b7963821040bc7c63c1930f4c8b9b978761292227e64d` | `e8babc6780a73be763704c77b9b7db0fb0330a6263fa49dda98ac1dbae121803` |
| `011b-extended` | `618e6d3ecd89b256edcde9cf1887322e0c379aaf41485da31768276bbb25e099` | `e1c31b3bb07572302b622cd872055e4809c6b32943130b3ab07925e828472d2a` |
| `011b-contamination` | `f221dd2c0bef2819d54e49ba797403b935495c4b7252f8b364fa1028039d29e3` | `0d5d664530efbe54ef5000e4ee902b5f2e6f15b6e2f72ef8eaf25c2ea0a9ec79` |

| Experiment | Preprocessing fingerprint | Training values and references fingerprint |
| --- | --- | --- |
| Base | `c3c5a2718def3bbf6415fc60d927496dc17c96dd887e9e3014ed1e9f1b6e8158` | `4e94601b7e44bc44371716f2f9cb0cad6915666c2db35c6fef0a7e42c2b6a6f2` |
| Extended | `2f38df295f93c20799f5b1e6906cdb86e01ddb10d5580c5b0f19042b6f5e8236` | `5c3247885a7837dd1d56e2109dfa956ead418ff48308f2ebbcb9232ea3a74d14` |
| Contamination | `a69cc53cf08e6d8975bc604f7a5375486d8b713836b650e8fe10b44857b5d49f` | `28089c9fa7f16d35647d6ff754750157ea50efe4cbc147092fdb28e5cc9a9ca6` |

The shared primary training reference digest is `e20cd47728fe266a8c65920753e86d1cc30d757dc2892b44b5ed359edec38e9b`. The separate contamination reference digest is `ccb0bd0945134d607fd1a054c8dbf7d52e49dc940981770f04f850d4eed9de74`.

| Experiment | Independently recorded artifact fingerprint | Archive bytes |
| --- | --- | ---: |
| Base | `662982775a87e1ba8861b86b2056689c7c5dbe5498f5b7d42635c0c21d050af4` | 7,139,079 |
| Extended | `9a79fa41548359316989109ae9fdb5545ecf089d840266cbbd1751d09c4c3139` | 7,131,561 |
| Contamination | `54dcc5f0e0ee76121de42f7398fdbee153f45aed2018711eae40c6c283e6047a` | 7,536,469 |

| Fit | Estimator fit seconds | Min | P05 | P25 | Median | P75 | P95 | Max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Base | 0.547 | 0.3875 | 0.3961 | 0.4172 | 0.4436 | 0.4783 | 0.5509 | 0.6317 |
| Extended | 0.554 | 0.3862 | 0.3940 | 0.4135 | 0.4409 | 0.4789 | 0.5414 | 0.6293 |
| Contamination | 0.574 | 0.3858 | 0.3930 | 0.4125 | 0.4434 | 0.4910 | 0.5949 | 0.6914 |

All training scores were finite. These distributions describe the fitting cohorts. Repeated primary fits matched their respective experiment IDs, training and preprocessing fingerprints, logical forest fingerprints, resolved parameters, and all twelve verification scores exactly. Seed 43 preserved preprocessing and changed the forest fingerprint and all twelve scores for the fixed base verification rows. The correspondence of logical state and scores was exact in this environment. Serialized checksums differ because archive bytes and run diagnostics are separate from logical identity.

## Demonstrations and regression

All 20 demonstrations matched their expected outcomes.

| Case | Expected and observed |
| --- | --- |
| A, B | Base and extended fitted 200 trees from 28 and 33 raw columns. |
| C, D | Both small primary fits used the same 236 normal rows. The separate all-training fit included known contamination. |
| E, F, G | The exact 011A feature order was preserved. A finite oriented score of 0.5891992468270763 matched between single and batch scoring. |
| H, I | Repeat training reproduced exact scores and logical identity. Reloaded models matched pre-serialization scores exactly. |
| J, K, L | An appended corruption probe, reversed manifest and invalid Boolean numerical value were each rejected. |
| M, N | Absent browser and IP were reported separately. The cold fixture scored with zero prior observations and unavailable statistics. |
| O | A normal login and a controlled security scenario with identical numerical evidence had identical scores. |
| P, Q | Modified evaluation values left training preprocessing and forest state unchanged. |
| R | The held-out account stayed outside fitting and retained one scoped prior observation. The other namespace saw none. |
| S | Existing intelligence and dataset schema commands ran with optional dependencies unavailable. |
| T | Genuine fictional portal activity persisted seven outcomes, one incident, one alert and related evidence links. Offline fitting and scoring left those records equal. |

The Sentinel baseline was 495 tests passed, eight PostgreSQL opt-in skips and eight existing warnings. With the optional stack installed, 514 passed, eight skipped and eight warnings remained. All 19 new model tests passed. Blocking NumPy, SciPy, scikit-learn and Skops imports in a separate non-ML regression reproduced the 495-test baseline. The existing 20 dataset demonstrations and 41 Phase 010 demonstrations passed. The separately launched employee portal suite passed 51 tests. PostgreSQL 16 passed 31 disposable-cluster tests with three existing warnings and the cluster shut down cleanly. Both primary artifacts and the contamination artifact loaded through the CLI using independently recorded fingerprints and the validated dataset.

## Performance

Windows 11 build 26100, Intel64 family 6 model 186, 12 logical CPUs and the pinned CPython 3.14.2 environment. The extended experiment benchmarked 100 and 1,000 deterministic samples of eligible authentication-derived training rows and all 1,599 eligible normal training rows. Three samples followed estimator and single-score warm-up. The table reports median/P90/maximum in seconds. P90 is the largest of three samples.

| Rows / raw → retained | Dataset validation | Preprocessing | Estimator fit | Serialization | Loading | Single score | Batch score |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 100 / 33 → 27 | 1.519/1.611/1.611 | 0.083/0.085/0.085 | 0.338/0.396/0.396 | 0.444/1.983/1.983 | 0.565/0.569/0.569 | 0.020/0.022/0.022 | 0.029/0.040/0.040 |
| 1,000 / 33 → 30 | 1.394/1.613/1.613 | 0.186/0.225/0.225 | 0.361/0.369/0.369 | 0.497/0.541/0.541 | 0.598/0.606/0.606 | 0.022/0.039/0.039 | 0.113/0.128/0.128 |
| 1,599 / 33 → 30 | 1.458/1.484/1.484 | 0.154/0.178/0.178 | 0.388/0.476/0.476 | 0.442/0.567/0.567 | 0.589/0.594/0.594 | 0.027/0.034/0.034 | 0.191/0.213/0.213 |

| Training rows | Batch rows/sec median/P90/max | Serialized forest bytes | Peak Python-traced fitting bytes |
| --- | --- | ---: | ---: |
| 100 | 3,398 / 3,632 / 3,632 | 5,854,862 | 3,619,846 |
| 1,000 | 8,828 / 9,666 / 9,666 | 7,112,600 | 5,793,395 |
| 1,599 | 8,383 / 9,320 / 9,320 | 7,131,561 | 5,902,203 |

Dataset validation is timed separately. Preprocessing includes cohort preparation and transformation. Memory is a separate Python-traced fit and excludes native allocations that are outside tracing. The frozen dataset supplies 1,599 normal training rows, so the measured benchmark stops there. The CLI supports larger samples when supplied a validated dataset with more eligible fitting rows. These results describe offline local construction and scoring.

## Task 011C evaluation

Training ends at 2026-03-01 17:11:01 UTC. Test begins at 2026-03-11 14:02:01.250000 UTC. The held-out account is `fictional-ns-0/fictional-account-0`, and the held-out namespace is `fictional-ns-2`. The existing seven-day warm-up and one-hour embargo and lookahead purge remain fixed. This task accessed validation and test only for structural integrity, independent dataset replay and slice availability counts. Verification scores came from fitting rows and separate controlled smoke fixtures. No model choice or calibration used final test outcomes.

| Split | Rows | Normal | Behavioural deviation | Security scenario | Unknown | Missing browser | Missing IP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Train | 1,991 | 1,599 | 222 | 159 | 11 | 89 | 65 |
| Validation | 711 | 548 | 104 | 53 | 6 | 32 | 32 |
| Test | 714 | 554 | 84 | 65 | 11 | 32 | 35 |

For Task 011C, separate established accounts, held-out accounts, held-out namespaces, missing telemetry, legitimate changes, controlled security scenarios and scenarios resembling normal behaviour. The existing independent test has zero cold-start rows. Use a separate controlled cold-start challenge before drawing conclusions for that slice. The identical-evidence demonstration shows why feature availability and scenario intent must be reported beside comparative results. Fixture labels express construction intent. Exact production decision-time reconstruction remains unavailable, and real employee use, external artifact transfer and cross-tenant pooling need separate owner approval.

## Verified PowerShell commands

Run from the repository root. Use fresh model names for reruns and record the returned artifact fingerprint independently. The fingerprints published above apply to the particular local artifacts produced during Task 011B.

```powershell
$python = '.\.venv\Scripts\python.exe'
$wheelhouse = Join-Path ([IO.Path]::GetTempPath()) 'sentinel-011b-wheels'
& $python -m pip download --only-binary=:all: --index-url https://pypi.org/simple --dest $wheelhouse -r requirements-ml.txt
& $python -m pip install --no-index --only-binary=:all: --find-links $wheelhouse -r requirements-ml.txt
& $python -m pip check
& $python -m services.intelligence.ml doctor
& $python -S -m services.intelligence.ml schema
& $python -m services.intelligence.ml experiment --variant extended --cohort all_training
& $python -S -m services.intelligence.dataset validate ml-datasets/011a-development --corpus ml-datasets/011a-development.json

& $python -m services.intelligence.ml train 011b-base --variant base
& $python -m services.intelligence.ml train 011b-extended --variant extended
& $python -m services.intelligence.ml train 011b-contamination --variant extended --cohort all_training
& $python -m services.intelligence.ml train 011b-base-repeat --variant base
& $python -m services.intelligence.ml train 011b-extended-repeat --variant extended
& $python -m services.intelligence.ml train 011b-base-seed43 --variant base --seed 43
$artifact = '662982775a87e1ba8861b86b2056689c7c5dbe5498f5b7d42635c0c21d050af4'
& $python -m services.intelligence.ml validate 011b-base --expected $artifact
& $python -m services.intelligence.ml score 011b-base --expected $artifact --limit 12
& $python -m services.intelligence.ml benchmark --variant extended --repetitions 3 --memory

& $python -S -m services.intelligence.dataset demo
foreach ($mode in 'demo','profile-demo','statistical-demo') {
    & $python -S -m services.intelligence $mode
}
& $python -m pytest tests --basetemp ('sentinel-pytest/011b-full-' + [guid]::NewGuid().ToString('N')) -p no:cacheprovider
& $python -m pytest tests/intelligence/test_ml_model.py --basetemp ('sentinel-pytest/011b-final-model-' + [guid]::NewGuid().ToString('N')) -p no:cacheprovider

$env:DATABASE_URL = 'sqlite:///:memory:'
$env:ENVIRONMENT = 'development'
$env:DEBUG = 'false'
$env:SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
& $python -m services.intelligence.ml demo --portal

$env:PORTAL_SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$env:PORTAL_DEBUG = '1'
$env:PORTAL_DB_NAME = '011b-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
Push-Location demo_apps/employee_portal
try {
    .\.venv\Scripts\python.exe manage.py test
    .\.venv\Scripts\python.exe -m pip check
} finally {
    Pop-Location
}
git diff --check
git diff --cached --name-only
git status --short --branch -uall
```

Follow the [disposable PostgreSQL setup](010A_FEATURE_ENGINEERING_HANDOVER.md#verified-windows-powershell-commands) and run the 31-test PostgreSQL command from the [011A handover](011A_ML_DATASET_HANDOVER.md#verified-powershell-commands) before stopping the database in the documented `finally` block. The PostgreSQL regression runs separately from model benchmarks.

The store refuses overwrites and is ignored by Git. At the end of retention, inspect the exact experiment name under `ml-models/` and delete only the approved named experiment and reports. The portal demo uses uniquely named `011b-model-` databases in the existing disposable lab directories. Preserve the separate 011A dataset artifacts. [Model artifact policy](SECURITY.md#offline-model-artifacts)

## Final repository verification

HEAD stayed at the starting commit and the Git index stayed empty. All 788 protected database, sidecar and `burst.json` hashes matched. All 56 original generated dataset file hashes matched. `burst.json` stayed untracked with SHA-256 `39a2bd359c1bbe0ce12037d7393a51f4eee579bafc24282e37c70cfc2251c652`. Generated models and reports stayed ignored. Backend and portal dependency declarations remain unchanged. The link check verified 228 local references across 40 Markdown files, and whitespace checks passed for modified and new files.

Exact recommended staging inventory

```text
.gitignore
README.md
docs/011B_ISOLATION_FOREST_HANDOVER.md
docs/ARCHITECTURE.md
docs/BEHAVIOURAL_INTELLIGENCE_ARCHITECTURE.md
docs/DEVELOPMENT_ROADMAP.md
docs/ML_DATASET_READINESS.md
docs/ML_MODEL_SCHEMA.md
docs/PROJECT_SPEC.md
docs/SECURITY.md
requirements-ml.txt
services/intelligence/ml/__init__.py
services/intelligence/ml/__main__.py
services/intelligence/ml/artifacts.py
services/intelligence/ml/benchmark.py
services/intelligence/ml/contract.py
services/intelligence/ml/demonstrations.py
services/intelligence/ml/scoring.py
services/intelligence/ml/training.py
tests/intelligence/test_ml_model.py
```

Proposed commit message

```text
feat(intelligence): implement reproducible Isolation Forest training and scoring
```

READY FOR TASK 011C WITH DOCUMENTED LIMITATIONS
