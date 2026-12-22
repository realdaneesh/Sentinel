# Task 010D behavioural intelligence final review

## Repository baseline and scope

The starting checkout was `feat/behavioural-intelligence` at `0fbe9f8ae02e73e7bc84906f23724ff9d3789753`, matching `origin/feat/behavioural-intelligence` with zero commits ahead or behind. The local `origin/main` ref was `a2ac5c625e7c151b741921d8ab9fd92b518109ab`, with exactly three Phase 010 commits ahead and none behind. The branch difference was 36 files, 4,763 insertions and four deletions. Tracked worktree and index were clean. The only untracked path was the user's `burst.json`. The initial SHA-256 inventory covered 545 files, including database files and any matching existing SQLite sidecars. Remote comparisons use the existing tracking refs.

| Commit | Verified component |
| --- | --- |
| `eece368` | Task 010A canonical numerical features and target/history reads |
| `a542af8` | Task 010B scoped profiles, candidate eligibility and reusable snapshots |
| `0fbe9f8` | Task 010C statistical references and read-only evaluations |

The review covered the committed branch diff, including all 15 files in `services/intelligence`, the three backend adapters, all six Phase 010 test files, README and the eleven changed documentation files. It cross-checked event persistence, namespace and index definitions, producer and request authorization, the live detection adapter, risk scorer, incident and alert paths, and the employee portal lab. The schemas and handovers provide the versioned contracts and baseline reports. [Features](BEHAVIOURAL_FEATURE_SCHEMA.md) · [Profiles](BEHAVIOURAL_PROFILE_SCHEMA.md) · [Statistics](STATISTICAL_ANOMALY_SCHEMA.md) · [010A](010A_FEATURE_ENGINEERING_HANDOVER.md) · [010B](010B_BEHAVIOURAL_PROFILES_HANDOVER.md) · [010C](010C_STATISTICAL_ANOMALY_HANDOVER.md)

## Findings and remediation

| Severity | Finding | Disposition |
| --- | --- | --- |
| Critical | None confirmed. | — |
| High | No merge-blocking code defect confirmed. | Exact original-decision provenance and real employee data authorization are future dataset/deployment gates. |
| Medium | A `HistoryContext` backed by a one-shot iterable lost its observations after the first extraction. The reproduced full-history count went from 36 to 0 on a second call with unchanged context. A list could also change underneath a previously constructed context. | Fixed in `history_context.py` by snapshotting the canonical projections into a tuple. The database adapters already supply tuples. Regression verifies feature, profile and statistical equality across iterator and mutable-list sources. This makes eager materialization explicit and leaves schema fields and complete/partial coverage semantics intact. |
| Medium | Task 010A's target and prior-history statements can see different commits under PostgreSQL READ COMMITTED. A later-cutoff projection or corrected result cannot serve as an as-observed dataset artifact. | Existing limitations. For a common evaluation snapshot, use the single-statement statistical path or control the caller's transaction snapshot. Exact decision visibility requires separate durable provenance. |
| Low | An accepted finite positive smoothing value at the subnormal limit could round sparse hour masses to zero. An independent probe reproduced mass 0 despite positive smoothing. | Fixed in `statistical_comparisons.py` by flooring underflow at the smallest positive floating-point value. Regression checks positive mass and normalized total. No threshold, schema order, default fingerprint or ordinary finite result changes. |
| Low | The 010A envelope contains ordered values and coverage metadata. The feature content hash in 010C covers that envelope. Two histories with identical aggregate values can produce identical feature envelopes. | Compatibility note. 010C recomputes canonical features/profile from one history and uses its computed objects. Its profile source fingerprint distinguishes projected histories. 011A should store source provenance with the dataset, alongside feature content hashes. |
| Low | 010C traverses and sorts the same in-memory history in several stages. On-demand repeated reconstruction scales poorly across many targets per account. | Existing performance limitation. Keep the current deterministic reference path for equivalence tests and evaluate per-account replay during Task 011A. |
| Informational | Architecture notes still described statistical detectors as future immediately after describing the profile layer. | Clarified that the internal development comparisons exist and left production and future statistical work separate. |

## Layer correctness and compatibility

- **Feature engineering.** The 56 feature names and order, fixed schema and canonical configuration fingerprint match the code and schema dictionary. Rolling windows include their lower edge and exclude the target instant. Failure denominators are from the same window, with null ratios for no denominator. Streaks use deterministic timestamp groups and stop at a simultaneous success. Recency is elapsed time from qualifying earlier observations. Successful observations establish device/IP familiarity. Canonical IPv6 equivalence is normalized, with IPv4 and IPv4-mapped IPv6 intentionally separate. UTC cyclic features wrap across midnight and weekdays. Unknown coverage, missing identifiers, absent evidence and measured zeros have distinct meanings. The vector mapping is finite numerical values and null. Identifiers live outside the numerical vector.
- **Profiles.** Scope is the internal account plus namespace. Default mode admits ordinary successes as candidates, and explicit admission holds them pending a scoped decision. Holds, exclusions and reversals obey the chosen decision cutoff and remain outside observed attempt counts. Ordinary successes have no independent identity verification. Browser/IP frequencies condition on usable candidate observations, ordering and mode ties are stable, and failed attempts cannot establish familiarity. Hour/weekday distributions, circular wrap and undefined means, calendar coverage, population statistics, interpolated quantiles and unscaled MAD agree with the schema. Timing, browser and IP maturity are independent. Source and decision digests, immutable sorted snapshots and rebuild behavior match tested replay.
- **Statistics.** The circular 0.25/0.50/0.25 kernel wraps at midnight, preserves a flat distribution and accommodates multimodal patterns. A positive additive prior and candidate/maturity gates prevent unsupported estimates. Activity uses disjoint covered 60-minute references before the current elapsed hour. The same edge policy, observed idle intervals, P90, rank tail with ties, absolute excess, MAD and zero-MAD fallback match the schema. Unknown or insufficient evidence yields an abstention. Fixture labels and tail/hour masses carry no claim about compromise. Timing uses the marginal UTC hour baseline. Weekday-conditioned and local-time comparisons remain deferred.
- **Cross-layer contract.** All three layers reuse the same UTC-normalized canonical projection and account/namespace boundary. None of the v1 schemas or development defaults changed. Profile and statistical snapshot adapters share the Task 010A projection. A supplied statistical feature vector or profile is compared to recomputation, which catches mismatched scope, evaluation time, schema, configuration, coverage or effective eligibility. A matching numerical envelope is a content equality check, with row lineage supplied by the recomputed profile.

### Independent arithmetic checks

| Example | Calculated reference | Verified result |
| --- | --- | --- |
| At T, rows at T−900 s and T−60 s are failures and the row at T−30 s is a success. Rows at T and T−901 s are outside the 15-minute window. | 3 attempts, 2 failures, failure ratio 2/3, recency 30 s, streak 0. | Matched all five values. |
| Twenty observations at each of 23:00 and 01:00 with additive prior 0.5. | Midnight numerator is 10.5, denominator is 52, mass 21/104. The full distribution sums to 1. | Matched mass and normalization. |
| Reference counts 1 to 5 repeated ten times, observed count 12. | Median 3, P90 5, MAD 1, robust deviation 6.07040775, tail 1/51. For 48 flat counts of 1, deviation is null and tail 1/49. | Matched both reference cases and zero-dispersion handling. |
| Activity at one-hour, two-hour and three-hour edges and one microsecond before selected timestamp edges. | The preceding hour had one measured attempt, with earlier covered reference samples (2, 2, 0), newest first. | Matched, including the observed idle interval. |

## Temporal leakage and database consistency

The target event, simultaneous observations and future timestamps are excluded before reference calculations. Exact duplicates collapse within scope and conflicting canonical records fail. The statistical evaluator rejects receipt and eligibility cutoff arguments later than the target. Future recorded eligibility decisions do not enter earlier statistical evidence. The code does not read dispositions, incident outcomes, detector labels or risk scores for feature construction. For Tasks 010A and 010B, callers can explicitly generate a corrected view using a later snapshot or later eligibility cutoff. Equal UTC timestamps on decisions at the inclusive cutoff do not prove committed ordering. Their provenance must establish visibility for an exact reconstruction.

Corrected event-time replay can include late rows whose event timestamp precedes the target. A receipt filter selects by stored `created_at` before the durable commit and can only approximate availability. A single SQL statement makes an evaluation internally coherent at read time. It cannot prove what was present at an earlier decision. Exact replay requires committed visibility for telemetry and eligibility, an original decision/snapshot boundary, retention and coverage guarantees, and published tie semantics. The distinction is mandatory before real historical dataset evaluation. [Task 011A dataset readiness](ML_DATASET_READINESS.md)

The adapters resolve trusted internal namespace/account scope and reject wrong scope and quarantined legacy identities. The feature adapter requires a known target and returns history separately in two SELECTs. The profile adapter's left join preserves a known account with zero observations. The statistical adapter's left join preserves a known target with zero prior rows. Profiles and statistical target/history share single-statement visibility, including during concurrent commits. The PostgreSQL and SQLite cases cover concurrent readers, delayed receipt filters, idempotent replay and isolation. The profile test also verifies that a rolled-back writer has no effect. All reads suppress autoflush.

The SQLite plan capture used the event primary key for the standalone target and `ix_login_events_account_timestamp` for the three prior-history scans. PostgreSQL migration verification confirmed the installed account/time index. Planner choice can vary with data. A disposable fixture verified that all three adapter calls executed SELECTs only, created no incidents or alerts, and preserved the existing stored detection result.

## Existing backend compatibility and privacy

The committed Phase 010 diff adds no changes to routes, authorization, namespace policy, event ingestion, rate limits, idempotency, migrations, portal code or dependencies. Existing burst, browser/IP novelty, scoring and reconciliation functions were outside the diff. The 15-point `unusual_login_hour` risk entry remains inactive in live decision flow. The genuine statistical portal check preserved persisted scores 0, 0, 20, 0 and 0 while evaluating five events. The short lab histories produced the expected temporal or coverage abstentions. No public endpoint or automatic authentication block or disciplinary action is introduced.

The primary projection selects event ID, original timestamp, event outcome, canonical device and IP identifiers and the payload equality digest. It omits raw event payloads and detection results. The review found no newly collected passwords, password hashes, raw cookies, session or CSRF values, keystrokes, screenshots, personal files, unrelated browsing or productivity data. Fixture tools print fictional evidence or narrowly selected portal check results. The portal verification operates locally with fictional sign-ins, never as a data export. Profile outputs can expose canonical browser/IP identifiers and account routines. Feature and statistical results expose scoped IDs, time and behavioural patterns, so even their derived data needs limited access, approved purpose, employee notice, retention/deletion policy and export controls. Eligibility reason codes should come from an approved vocabulary. Real employee monitoring and production deployment remain unapproved.

## Controlled threshold reproduction

The reproduced study uses separate fictional development and evaluation cohorts with different accounts and dates. The CLI produced three fixed configuration fingerprints and 12 comparator/cohort/configuration metric rows. An independent count reproduced each confusion matrix, coverage and metric, leaving all abstentions outside TP, FP, TN and FN. Precision uses TP/(TP+FP), recall TP/(TP+FN), and false-positive rate FP/(FP+TN), conditional on evaluated cases. A zero denominator gives null. Each row had 10 assessed targets out of 12, with two abstentions. Temporal comparisons included one positive-labelled abstention. Frequency comparisons had no positive abstention.

| Evaluation configuration | Detector | TP / FP / TN / FN | Conditional precision | Conditional recall | Conditional FPR |
| --- | --- | --- | ---: | ---: | ---: |
| Permissive | Hour | 1 / 1 / 7 / 1 | 50% | 50% | 12.5% |
| Default | Hour | 1 / 1 / 7 / 1 | 50% | 50% | 12.5% |
| Conservative | Hour | 0 / 0 / 8 / 2 | Undefined | 0% | 0% |
| Permissive | Frequency | 2 / 1 / 7 / 0 | 66.7% | 100% | 12.5% |
| Default | Frequency | 2 / 1 / 7 / 0 | 66.7% | 100% | 12.5% |
| Conservative | Frequency | 2 / 0 / 8 / 0 | 100% | 100% | 0% |

The default fingerprint remains `c227b9184f1ec023b2fad60bfb3355a2d617047c9424af99d8141aab48c8d2cb`. The fixture study shows schedule-change false positives and sensitivity to absolute activity excess. These scenario-labelled results establish neither production detection accuracy nor compromise probabilities. The full comparison is described in the [statistical handover](010C_STATISTICAL_ANOMALY_HANDOVER.md).

## Regression and performance evidence

| Verification | Task 010C baseline | Task 010D |
| --- | --- | --- |
| Complete Sentinel | 464 passed, 8 skipped, 8 warnings | 466 passed, 8 opt-in skips and 8 existing warnings in 128.54 seconds |
| Feature/history | 23 passed | 23 passed |
| Profile | 25 passed | 25 passed |
| Statistical | 24 passed | 26 passed, including the two review regressions |
| Canonical event contract | 46 passed | 46 passed |
| Portal regression | 51 passed | 51 passed in 8.910 seconds in isolation |
| Genuine disposable portal paths | Phase 010 verified | 3 feature, 5 profile and 5 statistical checks passed |
| PostgreSQL 16.16 | 31 passed | 31 passed in 47.78 seconds on a fresh loopback cluster with the existing migration revision and three existing suite warnings |
| Dependency checks | Both environments passed | Both environments passed |
| Schema and demos | Phase 010 verified | Feature schema validated, 9 feature, 12 profile and 20 statistical demonstrations passed. All five schema/demo/threshold commands repeated byte-identically. |
| Documentation and whitespace | Passed | 192 local links and anchors resolved across 36 Markdown files. Branch and working-tree whitespace checks passed. |

Previously recorded performance numbers are controlled in-memory SQLite workloads. The 10,000-row initial medians were 165.559 ms for features, 394.558 ms for profiles, and 373.471 ms for statistical evaluation. Those outputs and runs differ. In the paired 010C five-target test, reuse used one SELECT versus five and measured 1,131.790 ms versus 1,962.119 ms median. The previous traced Python peaks at 10,000 rows were about 5.2, 8.3 and 10.3 MiB in their respective fixtures. The review checked the methodology and did not rerun the expensive benchmark matrix.

Range retrieval and projection scale with returned history. Ordering and exact profile summaries include sorting, using worst-case O(n log n) time and O(n) memory. Given its input rows, reference bin construction is O(n+r) time and O(r) counters, with bounded reference size r. Read reuse avoids extra SQL and projection, while every target still computes its own exact features and profile. Replaying all historical prefixes can approach quadratic total work. Validate an account-ordered event/availability stream and incremental bounded summaries against on-demand results for Task 011A, including simultaneous observations and late eligibility reversals. These controlled results provide no production throughput estimate.

## Development merge and Task 011A

The development merge can include the two narrowly scoped fixes and review documentation. The numerical schemas and live detection behavior are stable. Exact real decision-time replay, approved data collection and production calibration remain separate gates. Task 011A can proceed on fictional or controlled data with an ordered feature inventory, baseline parity checks, availability metadata, chronological partitions and preprocessing boundaries. The owner must approve source use, purpose, notice, retention, exports, eligibility authority and label provenance before real data. [Candidate inventory and approval decisions](ML_DATASET_READINESS.md)

## Verified Windows PowerShell commands

Use disposable fixtures and keep timing-sensitive regression runs sequential.

```powershell
$python = '.\.venv\Scripts\python.exe'
git status --short --branch -uall
git rev-parse HEAD origin/feat/behavioural-intelligence origin/main
git rev-list --left-right --count HEAD...origin/feat/behavioural-intelligence
git log --oneline origin/main..HEAD
git diff --shortstat origin/main HEAD
git diff --name-status origin/main HEAD
git diff --cached --name-status

$paths = @('burst.json') + @(rg --files --hidden --no-ignore -g '*.db' -g '*.sqlite' -g '*.sqlite3' -g '*.db-wal' -g '*.sqlite-wal' -g '*.sqlite3-wal' -g '*.db-shm' -g '*.sqlite-shm' -g '*.sqlite3-shm' -g '!**/.venv/**' -g '!.git/**')
$manifest = Join-Path ([IO.Path]::GetTempPath()) 'sentinel-010d-protected.xml'
Get-FileHash -LiteralPath ($paths | Sort-Object -Unique) -ErrorAction Stop | Export-Clixml -LiteralPath $manifest

$env:PORTAL_SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N') + 'Portal010D-local'
$env:PORTAL_DEBUG = '1'
$env:PORTAL_DB_NAME = '010d-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
Push-Location demo_apps/employee_portal
try {
    .\.venv\Scripts\python.exe manage.py test
    .\.venv\Scripts\python.exe -m pip check
} finally {
    Pop-Location
}

$env:DATABASE_URL = 'sqlite:///:memory:'
$env:ENVIRONMENT = 'development'
$env:DEBUG = 'false'
$env:SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
& $python -m pip check
foreach ($mode in @('portal','profile-portal','statistical-portal')) {
    & $python -m services.intelligence $mode
}
Remove-Item Env:SENTINEL_POSTGRES_TEST_URL,Env:SENTINEL_POSTGRES_MIGRATION_TEST_URL -ErrorAction SilentlyContinue
$run = Join-Path $PWD ('sentinel-pytest/010d-full-' + [guid]::NewGuid().ToString('N'))
& $python -m pytest tests --basetemp $run

foreach ($mode in @('schema','demo','profile-demo','statistical-demo','statistical-thresholds')) {
    & $python -S -m services.intelligence $mode | Set-Content -Encoding UTF8 -LiteralPath "sentinel-pytest/010d-$mode.json"
}
$env:PYTHONPATH = $PWD.Path
& $python sentinel-pytest/010d-independent-audit.py
& $python -S sentinel-pytest/010d-audit-probe.py
.\.venv\Scripts\python.exe sentinel-pytest/010a-validate-doc-links.py
git diff --check origin/main HEAD
git diff --check
$original = Import-Clixml -LiteralPath $manifest
$current = Get-FileHash -LiteralPath @($original.Path) -ErrorAction Stop
Compare-Object $original $current -Property Path,Hash
git status --short --branch -uall
```

The three audit helper scripts under `sentinel-pytest` are ignored local verification artifacts. The CLI outputs and the arithmetic and metrics above document the inputs and expected values independently of those scripts.

For PostgreSQL, use the [Task 010A disposable cluster setup](010A_FEATURE_ENGINEERING_HANDOVER.md#verified-windows-powershell-commands) with a fresh temporary directory prefixed `sentinel-010d-pg-`. Run the following in its `try` block after migration. Leave the `finally` stop command in place.

```powershell
& $python -m pytest tests/backend/test_postgres_verification.py tests/backend/test_identity_namespaces.py tests/backend/test_e2e_integration.py tests/backend/test_feature_history.py tests/backend/test_behavioural_profile_service.py tests/backend/test_statistical_anomaly_service.py --basetemp "$lab/pytest" -p no:cacheprovider
```

## Exact proposed staging inventory

```text
docs/010D_BEHAVIOURAL_INTELLIGENCE_FINAL_REVIEW.md
docs/BEHAVIOURAL_FEATURE_SCHEMA.md
docs/BEHAVIOURAL_INTELLIGENCE_ARCHITECTURE.md
docs/ML_DATASET_READINESS.md
docs/STATISTICAL_ANOMALY_SCHEMA.md
services/intelligence/history_context.py
services/intelligence/statistical_comparisons.py
tests/intelligence/test_statistical_anomalies.py
```

Proposed commit message `fix: harden behavioural evidence and document Phase 010 review`.

The final branch, HEAD and tracking refs match the initial checkout. Six task files are modified and two review documents are untracked. The index remains empty, and the user's `burst.json` is still untracked. All 545 original protected SHA-256 values matched. No commit, push, merge or rebase occurred.
