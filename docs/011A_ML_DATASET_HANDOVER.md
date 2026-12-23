# Task 011A handover

Task 011A implements `authentication_ml_dataset_v1` for offline post-authentication experimentation. It provides validated raw numerical rows and frozen training-only preprocessing for the next task. [Dataset schema](ML_DATASET_SCHEMA.md)

## Baseline and implementation

The workspace was on `feat/ml-anomaly-detection` at `ba6d9f559065666938654d4b3f48d69a4724ce65`, the merge of PR #13. Local main, both remote-tracking refs and both live GitHub branches matched. The verified ancestors were `d6074d1`, `0fbe9f8`, `a542af8` and `eece368`. The initial index and tracked working tree were clean and `burst.json` was untracked. The first live-ref query hit the workspace network restriction. The read-only retry returned the expected refs.

- `contract.py` defines the 19 base inputs and three optional continuous statistical measurements, with nine base masks and eleven extended masks. The base covers recent activity, failure concentration and streak, post-authentication outcome, three recencies, browser and IP presence and familiarity, UTC cyclic features and coverage. The extension adds smoothed hour mass, empirical activity tail and reference counts. The schema records per-column sources, definitions, exclusions and possible redundancy.
- `corpus.py` generates scoped canonical authentication projections before deriving features. It adds multi-week fictional schedules and explicit availability, eligibility and coverage to the short wire-level scenarios covered by the existing simulator. Seed, account and namespace counts, work patterns, frequencies, outages, familiarity, missingness, delays, review decisions and scenario weights are configurable. Defaults include six schedule patterns, differing activity levels, weekend work, sparse or recently activated accounts and legitimate schedule, browser and IP changes. Default browser and IP familiarity rates are 96%, missingness rates are 4%, generic delays 3%, controlled reviews 2% of successes, and injected scenario selection 10% before episode expansion.
- `builder.py` constructs one scoped snapshot per target and calls the existing 010A, 010B and 010C computations. Strict event-time exclusion removes the target and simultaneous peers. A separate inclusive visibility boundary admits only available prior observations. Review decisions are filtered by availability. The base uses observed successes for familiarity. The statistical hour mass uses eligible candidate successes. Corrected replay can include late observations and is separately named.
- The indexed path uses sorted per-account prefixes and coverage bounds. Reference replay independently scans all observations for the same scoped snapshot and applies the same feature equations. Tests cover late observations, simultaneous targets, visibility ties, eligibility holds/exclusions/reversals, missing identifiers, coverage, expiry, duplicates and namespace isolation.
- Partitioning uses chronological cutoffs, warm-up, an episode exclusion policy, an optional embargo and a label-lookahead purge. Held-out accounts and namespaces stay outside fitting. Their own available history is still usable. Cohort selection uses separate fictional construction labels with explicit unknowns. Normal-only requires labels available at the training cutoff. All-training retains controlled contamination and reports it. Preprocessing uses fixed transforms and freezes training-only imputation and column dispositions.
- `artifacts.py` implements strict JSON validation and content fingerprints. `__main__.py` provides the local CLI. `demonstrations.py` contains the controlled scenarios. `portal.py` uses disposable fictional portal telemetry and checks the read-only dataset path. Files are written to ignored `ml-datasets/`, with raw values, position-aligned row references, lineage, independent labels, membership, preparation and quality in separate artifacts. The manifest is written last. Existing destinations are refused.

## Dataset results

| Seed 11 preset | Accounts / namespaces | Days | Observations / targets | Train / validation / test | Fitted normal-only rows | Retained unknown labels |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Small | 8 / 2 | 35 | 421 / 421 | 286 / 56 / 62 | 236 | 4 |
| Development | 50 / 3 | 75 | 5,547 / 5,547 | 1,991 / 711 / 714 | 1,599 | 28 |

Small excluded 12 unavailable targets and five targets in crossing episodes. Development used a seven-day warm-up, one-hour embargo and lookahead purge, one held-out account and one held-out namespace. The cutoffs were 2026-03-01 17:11:01 UTC and 2026-03-11 14:02:01.250 UTC. It excluded 529 warm-up, 196 unavailable, 1,379 training-holdout, eight embargo, 14 lookahead and five crossing-episode rows. It had 220 delayed observations. Test included 381 rows from training-represented accounts, seven from the held-out account, 313 from the held-out namespace and 13 from other unrepresented accounts. There were five observed cold starts in training, four in validation and zero in test. Validation/test had 572/572 available hour masses and 651/626 available empirical activity tails. The development training cohort excluded 222 known deviations, 159 known security scenarios and 11 unknowns. The fitter dropped three constant coverage indicators and retained 30 columns. The quality JSON records per-partition nulls, constants, medians and statistical availability.

The small indexed, reference and fixed-seed regenerated builds shared fingerprint `6878f67299cda4e87463af4978841628dbfff92af8796595ad82e242ca37647a`. The development dataset fingerprint was `3d2e080053de47d11094bab97f9c680e6777081fcf39fba66086b3a607b44211`.

## Controlled demonstrations

All 20 passed. The CLI emits each expected and observed value.

| Case | Expected and observed |
| --- | --- |
| A | Established browser and IP frequencies were both 1.0. |
| B | Legitimate browser replacement had frequency 0.0 and a normal label. |
| C | Legitimate schedule change at 13:00 UTC remained normal. |
| D | Unusual-hour controlled security scenario occurred at 02:00 UTC. |
| E | Three failures in five minutes preceded a labelled deviation. |
| F | Combined deviation had IP frequency 0.0 and a security scenario label. |
| G | A controlled security mimic and a normal target had identical numerical arrays. |
| H | A first observation was marked cold start. |
| I | Missing browser and IP yielded zero presence indicators and null frequencies. |
| J | A late earlier event was excluded, leaving zero hourly attempts. |
| K | Corrected replay admitted that event, giving one hourly attempt. |
| L | Later eligibility exclusion preserved earlier lineage and changed later evidence. |
| M | Simultaneous targets shared the prior fingerprint and excluded each other. |
| N | Exact duplicate delivery preserved the dataset fingerprint. |
| O | Conflicting duplicate delivery was rejected. |
| P | A second namespace with the same external account identifier had zero prior history. |
| Q | Both members of a crossing episode were excluded. |
| R | A held-out account's evaluation target saw one prior observation and had no training target. |
| S | Changing evaluation inputs left the training fit unchanged. |
| T | Indexed and reference paths produced the same fingerprint. |

## Regression and genuine portal verification

| Check | Result |
| --- | --- |
| Sentinel baseline | 466 passed, eight PostgreSQL opt-in skips, eight existing warnings |
| Sentinel final | 495 passed, eight skips, eight warnings |
| Targeted dataset suite | 29 passed |
| Disposable PostgreSQL 16 | 31 passed, three existing warnings, cluster stopped |
| Employee portal regression | 51 passed |
| Existing intelligence | 41 controlled demonstrations, 13 fictional portal checks and the threshold study completed |
| New portal dataset compatibility | Five actual fictional portal outcomes in two scoped accounts. Failure flags were 0, 0, 1, 0, 0. Prior counts were 0, 1, 2, 3, 0. The familiar browser matched and the fresh browser was unseen in the lab snapshot. Long-window features remained unavailable in the bounded dataset. Persisted detection results, incidents, alerts and event links compared equal before and after preparation. |
| Dependencies | Both backend and portal `pip check` passed. Offline dataset operations worked with `-S` under Python 3.14.2. No dependencies were added. |

The initial corruption test surfaced an ordering diagnostic, now checked before comparing annotation timestamps. The initial new portal run exposed two incorrect primary-key names in its evidence query. The corrected run passed. Its lab did not capture committed visibility and therefore used corrected event-time reconstruction. The initial PostgreSQL sandbox start failed on Windows restricted-token errors 87 and 3. A fresh temporary cluster under the ordinary Windows user passed.

## Performance

Windows 11 build 26100, Intel64 family 6 model 186, 12 logical CPUs, Python 3.14.2. Each seed-11 workload sampled 90-day fictional histories across three namespaces, with four configured authentications per day before per-account adjustments and no injected episode scenarios. All observations were requested as targets. Two indexed samples per size followed generator warm-up. There was one reference build per size. P90 uses nearest rank and equals maximum with two samples. Times are seconds.

| Observations / accounts | Retained | Corpus median | Features median | Partition median | Serialize median | Validate median | Total median / P90 / max | Rows/s median | Reference build |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 / 8 | 98 | 0.085 | 0.082 | <0.001 | 0.030 | 0.038 | 0.275 / 0.278 / 0.278 | 357 | 0.105 |
| 1,000 / 50 | 975 | 0.500 | 0.940 | 0.003 | 0.075 | 0.297 | 2.056 / 2.101 / 2.101 | 474 | 1.350 |
| 5,000 / 50 | 4,827 | 0.561 | 12.490 | 0.022 | 0.315 | 2.044 | 17.023 / 17.648 / 17.648 | 284 | 18.225 |
| 10,000 / 50 | 9,676 | 0.625 | 34.881 | 0.036 | 0.546 | 4.262 | 43.523 / 47.195 / 47.195 | 224 | 70.734 |

All four reference fingerprints matched. Offline preparation performed zero database queries. Separate traced indexed builds peaked at 626,361 bytes for 100 observations and 5,655,883 bytes for 1,000. Larger traced runs were omitted to constrain measurement cost. The command emits per-stage median, P90 and maximum. The index avoids full-corpus scans per target, but rebuilding each scoped prefix still produces quadratic cumulative history work as one dense account grows. The measurements describe local offline preparation.

## Verified PowerShell commands

Run from the repository root. Use fresh output names if a destination exists.

```powershell
$python = '.\.venv\Scripts\python.exe'
& $python -m pip check
& $python -S -m services.intelligence.dataset schema
& $python -S -m services.intelligence.dataset demo
& $python -S -m services.intelligence.dataset corpus 011a-small.json --seed 11
& $python -S -m services.intelligence.dataset build ml-datasets/011a-small.json 011a-small
& $python -S -m services.intelligence.dataset validate ml-datasets/011a-small --corpus ml-datasets/011a-small.json
& $python -S -m services.intelligence.dataset corpus 011a-regenerated.json --seed 11
& $python -S -m services.intelligence.dataset build ml-datasets/011a-regenerated.json 011a-regenerated --reference

& $python -S -m services.intelligence.dataset corpus 011a-development.json --preset development --seed 11
& $python -S -m services.intelligence.dataset build ml-datasets/011a-development.json 011a-development --warmup-end '2026-01-12T00:00:00+00:00' --embargo-seconds 3600 --label-lookahead-seconds 3600 --minimum-partition-rows 50 --held-account fictional-ns-0 fictional-account-0 --held-namespace fictional-ns-2
& $python -S -m services.intelligence.dataset validate ml-datasets/011a-development --corpus ml-datasets/011a-development.json
& $python -S -m services.intelligence.dataset quality ml-datasets/011a-development
& $python -S -m services.intelligence.dataset benchmark --sizes 100 1000 5000 10000 --repetitions 2
& $python -S -m services.intelligence.dataset benchmark --sizes 100 1000 --repetitions 1 --memory

& $python -m pytest tests --basetemp ('sentinel-pytest/011a-full-' + [guid]::NewGuid().ToString('N')) -p no:cacheprovider
& $python -m pytest tests/intelligence/test_ml_dataset.py --basetemp ('sentinel-pytest/011a-dataset-' + [guid]::NewGuid().ToString('N')) -p no:cacheprovider
foreach ($mode in @('schema','demo','profile-demo','statistical-demo','statistical-thresholds')) {
    & $python -S -m services.intelligence $mode
}

$env:DATABASE_URL = 'sqlite:///:memory:'
$env:ENVIRONMENT = 'development'
$env:DEBUG = 'false'
$env:SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
& $python -m services.intelligence.dataset portal
foreach ($mode in @('portal','profile-portal','statistical-portal')) {
    & $python -m services.intelligence $mode
}

$env:PORTAL_SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
$env:PORTAL_DEBUG = '1'
$env:PORTAL_DB_NAME = '011a-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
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

For PostgreSQL use the [disposable cluster setup](010A_FEATURE_ENGINEERING_HANDOVER.md#verified-windows-powershell-commands) with a fresh `sentinel-011a-pg-` temporary directory. Run this suite after migration, inside the setup's `try` block so the cluster stops in `finally`.

```powershell
& $python -m pytest tests/backend/test_postgres_verification.py tests/backend/test_identity_namespaces.py tests/backend/test_e2e_integration.py tests/backend/test_feature_history.py tests/backend/test_behavioural_profile_service.py tests/backend/test_statistical_anomaly_service.py --basetemp "$lab/pytest" -p no:cacheprovider
```

Inspect and delete the named generated corpus, dataset and reports under `ml-datasets/` when the approved experiment ends. The portal verifier's disposable files start with `011a-dataset-` under `sentinel-pytest/` and `demo_apps/employee_portal/var/`. Existing databases elsewhere may be user-owned. Export and retention exceptions require owner approval. [Security policy](SECURITY.md#offline-authentication-datasets)

## Final repository and staging

HEAD remained `ba6d9f5`, the Git index was empty and all 661 original protected SHA-256 hashes matched. `burst.json` stayed untracked at `39a2bd359c1bbe0ce12037d7393a51f4eee579bafc24282e37c70cfc2251c652`. `sentinel.db` remained at `b1371eced042a3456d45695bf6b972dee81a1e0ab13e35cff5a7c7de56eaf193`. Generated artifacts were ignored and dependency declarations were unchanged. Whitespace checks passed on modified and new files. The link checker verified 212 local references across 38 Markdown files.

Exact recommended staging inventory

```text
.gitignore
README.md
docs/011A_ML_DATASET_HANDOVER.md
docs/ARCHITECTURE.md
docs/BEHAVIOURAL_INTELLIGENCE_ARCHITECTURE.md
docs/DEVELOPMENT_ROADMAP.md
docs/ML_DATASET_READINESS.md
docs/ML_DATASET_SCHEMA.md
docs/PROJECT_SPEC.md
docs/SECURITY.md
services/intelligence/dataset/__init__.py
services/intelligence/dataset/__main__.py
services/intelligence/dataset/artifacts.py
services/intelligence/dataset/builder.py
services/intelligence/dataset/contract.py
services/intelligence/dataset/corpus.py
services/intelligence/dataset/demonstrations.py
services/intelligence/dataset/portal.py
tests/intelligence/test_ml_dataset.py
```

Proposed commit message

```text
feat(intelligence): prepare point-in-time authentication ML datasets
```

## Task 011B readiness and owner decisions

Task 011B can compare the base and statistical manifests, select a documented cohort and reuse frozen preprocessing. Freeze those experiment choices, cutoffs and holdouts before reading test outcomes. Shared rolling windows and unbounded account history introduce dependence between rows. The measured development test has zero cold starts. Additional controlled coverage is needed for that test slice. Exact production replay requires durable committed-visibility and eligibility provenance. Supporting targets that were themselves received late requires a separately versioned scoring boundary. The owner must separately approve any real employee data, exports, retention exceptions or cross-tenant pooling. The controlled labels and measurements support offline experimentation.

READY FOR TASK 011B WITH DOCUMENTED LIMITATIONS
