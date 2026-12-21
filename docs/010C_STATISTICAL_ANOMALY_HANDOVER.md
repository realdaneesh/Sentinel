# Task 010C statistical anomaly detection handover

## Baseline and architecture

The starting checkout was `feat/behavioural-intelligence`, tracking `origin/feat/behavioural-intelligence` at `a542af835e3550bd27b1855ffb3a7e20f98efbb0`. Task 010B was HEAD. Task 010A commit `eece368` and main baseline `a2ac5c6` were ancestors. The tracked worktree and index were clean. The only untracked file was the user's `burst.json`. The initial inventory hashed 497 protected files.

The existing deterministic scorer defines `unusual_login_hour` at 15 points. The live detection adapter combines failed-login bursts and unfamiliar device/IP signals. Task 010C leaves the scorer, rule inputs, thresholds, ingestion, reconciliation, incidents and alerts untouched. Its identifiers belong to the statistical result schema.

| Module | Responsibility |
| --- | --- |
| `services/intelligence/statistical_schema.py` | Validated immutable configuration, typed findings and evidence, stable JSON and fingerprints. |
| `services/intelligence/statistical_comparisons.py` | Circular candidate timing, covered frequency bins, robust and empirical criteria, abstention and explanation rendering. |
| `services/intelligence/statistical_detector.py` | Canonical scope and event-time validation, shared Task 010A/010B construction, ordered results and lineage. |
| `backend/services/statistical_anomaly_service.py` | One read-only SQL statement for target identity, namespace and prior canonical events. |
| `services/intelligence/statistical_demo.py` | Twenty reproducible fictional cases, separate threshold cohorts and genuine portal integration. |
| `services/intelligence/statistical_benchmark.py` | Isolated phase timings, traced memory and repeated-target snapshot reuse. |
| `services/intelligence/__init__.py`, `__main__.py` | Internal exports and CLI entry points. |
| `backend/services/feature_history.py` | Shares the existing canonical projection with the statistical adapter. The Task 010A retrieval behavior is preserved. |

```python
from backend.services.statistical_anomaly_service import evaluate_stored_authentication
from services.intelligence import AccountContext, evaluate_statistical_anomalies

scope = AccountContext(trusted_namespace_id, trusted_account_id)
result = evaluate_stored_authentication(
    db, event_id=target_event_id, account=scope,
    history_start=attested_observation_start, receipt_cutoff=known_receipt_cutoff,
)

# The pure path takes the same canonical event and trusted history projection.
replayed = evaluate_statistical_anomalies(target_event, history_context, decisions=trusted_decisions)
```

Use trusted scope and a dedicated short-lived read session. The left join retains the scoped target when history is empty, while a missing or out-of-scope target or legacy account returns `None`. The target and history share a statement snapshot on SQLite and PostgreSQL. The regression forces a committed prior row during statement materialization, verifies that it appears only on a later read, and compares two concurrent reads. Supplied features and profiles must equal canonical recomputation from the same history and policy. Events at the target instant are excluded. Duplicate deliveries, delayed correction and decision availability follow the shared Task 010A and 010B contracts. Stored receipt time is an approximation and does not provide an original committed decision snapshot.

## Statistical methods and defaults

The [statistical schema](STATISTICAL_ANOMALY_SCHEMA.md) gives the complete fields, formulas, windows, evidence gates and null semantics. Timing uses the Task 010B candidate-success histogram with circular weights 0.25 / 0.50 / 0.25 and an additive prior. The implementation uses the overall distribution because the weekday and hour marginals cannot establish a joint distribution. Frequency compares Task 010A's preceding rolling 60 minutes to disjoint, attested covered hours before that window. It uses the empirical upper tail, minimum absolute excess, P90 and median absolute deviation. The zero-MAD fallback uses the same empirical and absolute conditions with a null robust deviation.

The default requires 20 timing observations, five UTC days and established timing maturity. Frequency requires 48 covered reference hours, at least four active hours and uses at most 168 reference hours. Defaults are `alpha=0.5`, hour mass threshold `0.015`, minimum activity excess `3`, tail threshold `0.05`, and robust deviation threshold `3.5`. The default configuration fingerprint is `c227b9184f1ec023b2fad60bfb3355a2d617047c9424af99d8141aab48c8d2cb`.

No thresholds were adjusted after the synthetic runs. The first high-frequency demonstration used 12 attempts against a variable reference and returned approximately 3.37 robust deviation, below the documented 3.5 default. The strong-deviation scenario now explicitly uses 18 attempts. The borderline and normal-frequency cases remain in the threshold study.

## Controlled demonstrations

| Case | Check | Expected | Actual | Status |
| --- | --- | --- | --- | --- |
| A | Established daytime target | NOT_ANOMALOUS | NOT_ANOMALOUS | Pass |
| B | Rare hour for a daytime account | ANOMALOUS | ANOMALOUS | Pass |
| C | Same hour for a night-shift account | NOT_ANOMALOUS | NOT_ANOMALOUS | Pass |
| D | Midnight between two neighbouring modes | NOT_ANOMALOUS | NOT_ANOMALOUS | Pass |
| E | Morning and evening modes | Both NOT_ANOMALOUS | Both NOT_ANOMALOUS | Pass |
| F | Uniform pattern and flat normalized distribution | NOT_ANOMALOUS, flat | NOT_ANOMALOUS, flat | Pass |
| G | No candidate or active reference history | Both INSUFFICIENT_HISTORY | Both INSUFFICIENT_HISTORY | Pass |
| H | Sparse temporal candidate history | INSUFFICIENT_HISTORY | INSUFFICIENT_HISTORY | Pass |
| I | Frequency consistent with the reference | NOT_ANOMALOUS | NOT_ANOMALOUS | Pass |
| J | 18 attempts in a variable reference | ANOMALOUS | ANOMALOUS | Pass |
| K | Flat reference | ANOMALOUS, empirical fallback, deviation null | ANOMALOUS, empirical fallback, deviation null | Pass |
| L | Failed burst, candidate count and overlap | ANOMALOUS, 12 failures, 0 candidates under explicit admission, failed-login overlap | ANOMALOUS, 12 failures, 0 candidates under explicit admission, failed-login overlap | Pass |
| M | Unknown history coverage | Both INSUFFICIENT_COVERAGE | Both INSUFFICIENT_COVERAGE | Pass |
| N | Delay modifies count and lineage | 0 → 1, lineage changes | 0 → 1, lineage changes | Pass |
| O | Future and simultaneous rows | Byte-identical | Byte-identical | Pass |
| P | Duplicate delivery | Byte-identical | Byte-identical | Pass |
| Q | Different namespaces | ANOMALOUS vs NOT_ANOMALOUS, isolated | ANOMALOUS vs NOT_ANOMALOUS, isolated | Pass |
| R | Candidate exclusion | 36 → 35, same source fingerprint | 36 → 35, same source fingerprint | Pass |
| S | Default vs explicit admission | NOT_ANOMALOUS vs ANOMALOUS, 60 vs 36 candidates | NOT_ANOMALOUS vs ANOMALOUS, 60 vs 36 candidates | Pass |
| T | Combined deviations | Two independent ANOMALOUS findings | Two independent ANOMALOUS findings | Pass |

The CLI outputs full findings for the representative scenarios and the target's Task 010A vector for A and T. In T, the target is a successful authentication at 02:00 UTC with 36 prior eligible successes across 12 days. The observed hour mass is about 0.01042, below 0.015. The prior hour contains 12 attempts, all failures. The 168 covered reference hours have median 0 and a zero-MAD tail of about 0.00592. These facts explain the two separate comparisons.

## Controlled threshold comparison

The development cohort is based on fictional June 2026 histories and the evaluation cohort on different fictional accounts and November 2026 histories. Each has 12 targets and separate intended temporal and frequency labels. Cases include daytime, overnight, irregular and bimodal schedules, a legitimate schedule shift, unusual hours, normal/high/borderline activity, cold start and sparse evidence. Both cohorts use fixed configurations. Labels express scenario intent with no claim of independently verified attack ground truth.

| Configuration | Hour mass threshold | Frequency excess | Upper-tail threshold | Robust deviation threshold |
| --- | ---: | ---: | ---: | ---: |
| Permissive | 0.025 | 2 | 0.10 | 2.5 |
| Default | 0.015 | 3 | 0.05 | 3.5 |
| Conservative | 0.008 | 4 | 0.025 | 4.5 |

Each row has **10 evaluated targets and 2 abstentions out of 12 total**, or **83.3% coverage**. Counts and conditional metrics below exclude abstentions from the confusion matrix. Temporal comparisons additionally abstained on one positive label per configuration and cohort. Neither cohort had a positive frequency abstention. “Undefined” indicates zero predicted positives for precision.

| Cohort | Configuration | Detector | Findings | False positives | False negatives | Conditional precision | Conditional recall | Conditional FPR |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Development | Permissive | Hour | 2 | 1 | 1 | 50% | 50% | 12.5% |
| Development | Default | Hour | 2 | 1 | 1 | 50% | 50% | 12.5% |
| Development | Conservative | Hour | 0 | 0 | 2 | Undefined | 0% | 0% |
| Development | Permissive | Frequency | 3 | 1 | 0 | 66.7% | 100% | 12.5% |
| Development | Default | Frequency | 2 | 0 | 0 | 100% | 100% | 0% |
| Development | Conservative | Frequency | 1 | 0 | 1 | 100% | 50% | 0% |
| Evaluation | Permissive | Hour | 2 | 1 | 1 | 50% | 50% | 12.5% |
| Evaluation | Default | Hour | 2 | 1 | 1 | 50% | 50% | 12.5% |
| Evaluation | Conservative | Hour | 0 | 0 | 2 | Undefined | 0% | 0% |
| Evaluation | Permissive | Frequency | 3 | 1 | 0 | 66.7% | 100% | 12.5% |
| Evaluation | Default | Frequency | 3 | 1 | 0 | 66.7% | 100% | 12.5% |
| Evaluation | Conservative | Frequency | 2 | 0 | 0 | 100% | 100% | 0% |

The default's hour false positive is the legitimate schedule change. Its hour false negative is the labelled unusual hour adjacent to an established mode. Its evaluation frequency false positive is the normal activity fixture with three recent attempts. A stricter frequency minimum loses the borderline development positive. These small cohorts show which thresholds move the selected examples, and they cannot estimate deployment accuracy. The command emits the per-event outcomes, denominators and exact configuration fingerprints.

## Genuine portal events and regression

The portal lab used fictional employees and original timestamps. The Django sign-ins delivered via the existing outbox into disposable Sentinel tables. The following outcomes matched expectations. The final column is the existing persisted rule score before and after statistical evaluation.

| Authentication | Prior scoped attempts | Timing status | Activity status | Rule score before → after |
| --- | ---: | --- | --- | --- |
| First success | 0 | INSUFFICIENT_HISTORY | INSUFFICIENT_COVERAGE | 0 → 0 |
| Repeat browser success | 1 | INSUFFICIENT_HISTORY | INSUFFICIENT_COVERAGE | 0 → 0 |
| Fresh browser success | 2 | INSUFFICIENT_HISTORY | INSUFFICIENT_COVERAGE | 20 → 20 |
| Failed authentication | 3 | NOT_APPLICABLE | INSUFFICIENT_COVERAGE | 0 → 0 |
| Second employee success | 0 | INSUFFICIENT_HISTORY | INSUFFICIENT_COVERAGE | 0 → 0 |

| Check | 010B baseline | 010C |
| --- | --- | --- |
| Complete Sentinel suite | 440 passed, 8 opt-in skips | 464 passed, 8 opt-in skips, 8 existing warnings in 127.43 seconds |
| Task 010A and 010B | 23 feature and 25 profile tests | 23 and 25 passed |
| New statistical suite | New | 24 passed including two database cases |
| Canonical authentication contract | 46 passed | 46 passed |
| Complete employee portal | 51 passed after isolated retry | 51 passed in 10.221 seconds on the isolated run |
| Disposable PostgreSQL 16.16 | 29 passed | 31 passed, including both new statistical adapter tests |
| Dependency, determinism and schema | Passed | Both dependency environments passed, 20 demos and focused schema/serialization checks passed |
| Documentation and whitespace | Passed | 178 relative links and heading anchors across 34 Markdown documents resolved. `git diff --check` passed. |

The focused run totaled 118 passes. The PostgreSQL verification used a fresh loopback cluster, existing migration revision and selected regression tests, including the existing provenance migration exercise. Task 010C adds no migration.

## Performance

Windows 11 build 26100, Intel Core i5-13420H with 12 logical CPUs, Python 3.14.2 and SQLite 3.50.4 in memory. Each synthetic history size used one warm-up and 10 measured repetitions. Cells show milliseconds as median / nearest-rank P90 / maximum. The separate memory run traces Python allocations for one evaluation. SQLite's own memory and process working-set use are outside that measurement.

| History rows | SQL retrieval and projection | Scope and features | Profile | Frequency reference | Comparison |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 6.287 / 7.000 / 7.311 | 1.033 / 1.132 / 2.173 | 4.104 / 4.621 / 4.696 | 0.157 / 0.160 / 0.680 | 0.162 / 0.179 / 0.251 |
| 1,000 | 29.609 / 37.273 / 37.447 | 5.480 / 7.025 / 18.683 | 21.188 / 22.946 / 27.848 | 1.308 / 1.525 / 1.792 | 0.213 / 0.252 / 0.378 |
| 5,000 | 114.333 / 138.362 / 163.380 | 16.828 / 28.103 / 39.134 | 70.131 / 99.426 / 137.371 | 3.948 / 6.208 / 7.404 | 0.168 / 0.300 / 0.369 |
| 10,000 | 183.524 / 223.386 / 320.286 | 29.115 / 38.297 / 54.649 | 141.797 / 197.468 / 209.652 | 7.286 / 10.566 / 12.049 | 0.155 / 0.248 / 0.347 |

| History rows | Explanation rendering | Envelope and serialization | End to end | Peak Python KiB |
| ---: | ---: | ---: | ---: | ---: |
| 100 | 0.035 / 0.039 / 0.040 | 2.216 / 2.711 / 2.893 | 13.941 / 15.094 / 16.590 | 205.3 |
| 1,000 | 0.039 / 0.084 / 0.190 | 2.219 / 2.901 / 2.936 | 59.343 / 65.508 / 88.663 | 927.9 |
| 5,000 | 0.028 / 0.043 / 0.044 | 1.649 / 2.639 / 2.857 | 205.074 / 262.739 / 348.620 | 5,387.7 |
| 10,000 | 0.025 / 0.039 / 0.040 | 1.378 / 2.205 / 3.057 | 373.471 / 443.179 / 600.079 | 10,517.9 |

| History rows | Five targets with one reused read | Five independent target reads |
| ---: | ---: | ---: |
| 100 | 40.726 / 42.650 / 46.403 | 66.570 / 71.233 / 77.570 |
| 1,000 | 183.234 / 202.659 / 210.486 | 282.789 / 310.516 / 327.552 |
| 5,000 | 603.896 / 725.286 / 821.657 | 1,068.414 / 1,145.841 / 1,248.729 |
| 10,000 | 1,131.790 / 1,339.230 / 1,384.735 | 1,962.119 / 2,206.012 / 2,771.030 |

Single evaluation used one SELECT. The five-target workload used one SELECT for reuse and five SELECTs for independent reads at every size. The benchmark checked that both strategies produced equivalent evaluations. At 10,000 rows, reuse reduced median elapsed time by about 42%. Retrieval and profile construction dominated the measured initial cost. Task 010B recorded 394.558 ms median for an initial 10,000-row profile, 1,149.629 ms for five reused profiles and 2,147.067 ms for five independent profiles. Those were profile-only workloads. The paired Task 010C comparison above measures reuse for the same statistical workloads and establishes no production capacity.

The target/history query uses the account and timestamp range index, and all computations share the projected tuple. Arbitrary histories require ordering and profile statistics with worst-case O(n log n) time and O(n) memory. Given selected observations, reference construction takes O(n+r) time and O(r) space for `r` covered intervals. It counts each event at most once and uses a configured cap. Sorting the reference values for exact descriptive statistics is bounded by the reference size. Repeated snapshot evaluation saves retrieval and projection but still reconstructs full features and profiles per target. Profile and statistical outputs differ from Task 010B's benchmark, so direct speed comparisons across tasks would be misleading.

## Privacy, limitations and Task 011A

Hypothetical findings expose authentication routines and require authorized access, retention controls, purpose limitation, export controls and appropriate employee notice. Schedule changes and legitimately elevated activity can trigger findings. Candidate admission can be contaminated by otherwise valid successful authentication, and short histories often abstain. The layer has no blocking, employee-monitoring or disciplinary integration. Real employee use and production deployment remain unapproved.

Task 011A can consume continuous observed hour mass, comparable activity count, reference quantiles, robust deviation, empirical tail, and availability masks under frozen feature/profile/statistical configurations. Confirm decision-time provenance, assigned eligibility timestamps, authorization and retention before building an employee corpus. Split chronologically and keep later decision updates and analyst information outside historical features. Use independent labels rather than statistics or existing detector outputs, and record overlaps for later Task 012 evidence aggregation. Production thresholds, conditional calendars and genuine cross-shift coverage require approved studies.

## Verified Windows PowerShell commands

From the repository root, keep performance measurements separate from timing-sensitive tests.

```powershell
$python = '.\.venv\Scripts\python.exe'
git status --short --branch -uall
git rev-parse HEAD
git merge-base --is-ancestor a542af8 HEAD
git merge-base --is-ancestor eece368 HEAD
$paths = @('burst.json') + @(rg --files --hidden --no-ignore -g '*.db' -g '*.sqlite' -g '*.sqlite3' -g '!**/.venv/**' -g '!.git/**')
$manifest = Join-Path ([IO.Path]::GetTempPath()) 'sentinel-010c-protected.xml'
Get-FileHash -LiteralPath ($paths | Sort-Object -Unique) -ErrorAction Stop | Export-Clixml -LiteralPath $manifest

& $python -S -m services.intelligence statistical-demo
& $python -S -m services.intelligence statistical-thresholds
$env:DATABASE_URL = 'sqlite:///:memory:'
$env:ENVIRONMENT = 'development'
$env:DEBUG = 'false'
$env:SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
& $python -m services.intelligence statistical-portal
& $python -m pip check
Remove-Item Env:SENTINEL_POSTGRES_TEST_URL,Env:SENTINEL_POSTGRES_MIGRATION_TEST_URL -ErrorAction SilentlyContinue
$run = Join-Path $PWD ('sentinel-pytest/010c-focused-' + [guid]::NewGuid().ToString('N'))
& $python -m pytest tests/intelligence tests/backend/test_feature_history.py tests/backend/test_behavioural_profile_service.py tests/backend/test_statistical_anomaly_service.py tests/contracts --basetemp $run
$run = Join-Path $PWD ('sentinel-pytest/010c-full-' + [guid]::NewGuid().ToString('N'))
& $python -m pytest tests --basetemp $run

$env:PORTAL_SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N') + 'Portal010C-local'
$env:PORTAL_DEBUG = '1'
$env:PORTAL_DB_NAME = '010c-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
Push-Location demo_apps/employee_portal
try {
    .\.venv\Scripts\python.exe manage.py test
    .\.venv\Scripts\python.exe -m pip check
} finally {
    Pop-Location
}

& $python -m services.intelligence statistical-benchmark --repetitions 10
git diff --check
$original = Import-Clixml -LiteralPath $manifest
$current = Get-FileHash -LiteralPath @($original.Path) -ErrorAction Stop
Compare-Object $original $current -Property Path,Hash
```

Use the fresh-cluster PowerShell setup from [Task 010A](010A_FEATURE_ENGINEERING_HANDOVER.md#verified-windows-powershell-commands), with a new temporary directory prefixed `sentinel-010c-pg-`. After the disposable test database migration, run the following selection in the setup's `try` block. The `finally` stops the cluster and clears the test environment.

```powershell
& $python -m pytest tests/backend/test_postgres_verification.py tests/backend/test_identity_namespaces.py tests/backend/test_e2e_integration.py tests/backend/test_feature_history.py tests/backend/test_behavioural_profile_service.py tests/backend/test_statistical_anomaly_service.py --basetemp "$lab/pytest" -p no:cacheprovider
```

## Exact proposed staging list

Nine existing files were modified and ten new task files were created. Leave the user's pre-existing untracked `burst.json` outside the staging selection.

```text
README.md
backend/services/feature_history.py
backend/services/statistical_anomaly_service.py
docs/010C_STATISTICAL_ANOMALY_HANDOVER.md
docs/ARCHITECTURE.md
docs/BEHAVIOURAL_INTELLIGENCE_ARCHITECTURE.md
docs/DEVELOPMENT_ROADMAP.md
docs/PROJECT_SPEC.md
docs/SECURITY.md
docs/STATISTICAL_ANOMALY_SCHEMA.md
services/intelligence/__init__.py
services/intelligence/__main__.py
services/intelligence/statistical_benchmark.py
services/intelligence/statistical_comparisons.py
services/intelligence/statistical_demo.py
services/intelligence/statistical_detector.py
services/intelligence/statistical_schema.py
tests/backend/test_statistical_anomaly_service.py
tests/intelligence/test_statistical_anomalies.py
```

Proposed commit message `feat: add scoped statistical authentication comparisons`.

Final branch and HEAD match the initial checkout. Nine task edits are unstaged, ten new task files and the pre-existing `burst.json` are untracked, and the index has no staged changes. The final inventory compared all 497 original SHA-256 values and found no differences, including `sentinel.db`, `burst.json` and the pre-existing portal databases.
