# Task 010B historical behavioural profiles handover

## Baseline and repository inspection

The starting branch was `feat/behavioural-intelligence`, tracking `origin/feat/behavioural-intelligence` at `eece36827696b712b93dd4465692abe287494e55`. Task 010A commit `eece368` was HEAD, and the main baseline `a2ac5c6` was its parent. There were no tracked changes and only `burst.json` was untracked. The pre-work inventory captured 456 protected database and burst-file hashes.

Task 010A's projection already normalizes identifiers and UTC times, and the event model's `ix_login_events_account_timestamp` provides the history range index. The ingestion transaction commits the canonical event before detection reconciliation. The row's `created_at` is set before that commit. Existing writer locks coordinate account processing and incident reconciliation. Incident dispositions and alert acknowledgements belong to investigation workflows. The profile path reads neither field and requires no write lock.

## Architecture and interface

| Module | Responsibility |
| --- | --- |
| `history_context.py` | Shared canonical event projection and scope-aware duplicate handling used by Tasks 010A and 010B. |
| `profile_schema.py` | Versioned immutable profile schema, validated configuration, content serialization and fingerprints. |
| `profile_eligibility.py` | Trusted scoped inputs, two development policy modes, recorded decision cutoffs and reversible eligibility. |
| `profile_statistics.py` | UTC distributions, population summaries, quantiles, median absolute deviation and calendar coverage. |
| `profile_builder.py` | Pure one-shot construction and reusable sorted history state with event-time reconstruction. |
| `behavioural_profile_service.py` | Single-statement snapshot of one internal account, with legacy rejection and optional event-time/receipt bounds. It reuses the Task 010A column projection. |
| `profile_demo.py` and `__main__.py` | Fictional profile demos, controlled performance tests and disposable portal verification. |

```python
from backend.services.behavioural_profile_service import load_profile_snapshot
from services.intelligence import AccountContext, EligibilityPolicy, build_profile

scope = AccountContext(trusted_namespace_id, trusted_account_id)
snapshot = load_profile_snapshot(db, account=scope, observed_through=target_time)
if snapshot is not None:
    profile = snapshot.evaluate(target_time)
    serialized = profile.to_json()

# The pure builder also accepts a supplied Task 010A HistoryContext.
corrected = build_profile(
    scope, history_context, target_time,
    eligibility_policy=EligibilityPolicy("explicit_admission"),
    decisions=trusted_decisions,
    eligibility_cutoff=review_time,
)
```

Use trusted internal scope and a dedicated short-lived read session. The adapter uses an outer join so a known account with zero eligible observations returns an empty history, while a missing, wrong-scope or legacy account returns `None`. One SQL statement makes scope and history consistent within its statement snapshot on both databases. Tests forced a writer commit after execution but before materialization and confirmed that the statement view excluded that commit while subsequent calls included it. Concurrent readers returned identical content for the same source and isolated other identities. A rolled-back writer did not affect a later reconstruction. Task 010A's separate two-read adapter retains its documented transaction semantics.

### Persistence and reconstruction

| Option | Decision and rationale |
| --- | --- |
| On-demand profile | Implemented. Authoritative history and trusted decisions rebuild the result after retention, late delivery or policy changes. A fresh call reads one scoped history statement. |
| In-memory reusable state | Implemented. Scope-filtered, deduplicated UTC events are sorted once. Repeated target queries select a prefix and recompute statistics without new database reads. States are immutable, so callers may share the same snapshot across readers. |
| Versioned persisted snapshots | Deferred. This could support audited reuse and reduce repeated work across processes, but would require approved retention, a reliable freshness marker, atomic replacement and a documented eligibility evidence store. |
| Persisted aggregates | Deferred. Late events, eligibility corrections, calendar boundaries and rolling expiration complicate incremental state. Exact quantiles and identifier histories need rebuildable sufficient state and freshness guarantees across workers. |

The reusable state has a fixed upper observation boundary. `with_observations` returns a new corrected state at that boundary, handling delayed and repeated observations without changing the original. It sorts again and recomputes the profile at evaluation. A receipt-limited state must be reloaded to apply receipt filtering to new rows. Advancing beyond the attested snapshot boundary, retention changes and a changed database cutoff require refreshed authoritative history. Within a snapshot, advancing the evaluation naturally expires rolling observations. Eligibility changes can reevaluate the same history using a different trusted decision list. No derived state is persisted, so update races, stale snapshot replacement and profile-write rollback do not arise in the database.

### Eligibility, numerical schema and lineage

The default development policy admits ordinary successes as candidates and holds or excludes events where explicit decisions apply. The explicit-admission mode holds successes until a trusted decision records admission. Failed events stay in observed attempt statistics. Hold and exclusion preserve observed facts and remove the event from baseline candidates. Decisions can be reversed by later scoped records, and historical evaluation defaults to the target-time decision cutoff. The demonstration's later review cutoff is an explicit corrected view.

The [profile schema](BEHAVIOURAL_PROFILE_SCHEMA.md) documents each envelope, sample, formula, missing value, coverage class, threshold and fingerprint. Profiles include browser and IP usage, 24 UTC hours, seven UTC weekdays, observed calendar and inter-authentication summaries, and independent timing/browser/IP maturity. The source digest covers the selected canonical projections in stable order. The decision digest covers effective decisions only. Neither stores an event list in the profile. Content hashes include scope, evaluation, configuration and lineage. Reproducing them requires the retained source history and matching trusted decisions.

## Controlled demonstration results

All cases below are fictional. Columns list the expected and actual ordered checks from `profile-demo`. The command also prints the complete established and cold-start profiles.

| Scenario | Check order | Expected | Actual | Status |
| --- | --- | --- | --- | --- |
| A Established account | Observed successes, candidates, leading browser and IP counts, mode hour, timing maturity, hour and weekday bucket counts | `[10,10,8,7,9,"ESTABLISHED",24,7]` | `[10,10,8,7,9,"ESTABLISHED",24,7]` | Pass |
| B Different employee habits | Two mode hours, second account's mode browser and attempts | `[9,4,"shared-lab",1]` | `[9,4,"shared-lab",1]` | Pass |
| C Cold start | Candidates, maturity, browser baseline, circular mean | `[0,"EMPTY",false,null]` | `[0,"EMPTY",false,null]` | Pass |
| D Failed burst | Attempts, failures, browser and IP baselines equal to prior state | `[15,5,true,true]` | `[15,5,true,true]` | Pass |
| E Candidate contamination control | Observed successes, admitted, held, browser count under explicit admission and under default policy | `[11,10,1,2,3]` | `[11,10,1,2,3]` | Pass |
| F Exclusion and reversal workflow | Observed successes, candidates after exclusion, exclusions, leading browser count | `[10,9,1,7]` | `[10,9,1,7]` | Pass |
| G Delayed delivery | Counts before and after, inert future event, unrelated profile identical | `[10,11,true,true]` | `[10,11,true,true]` | Pass |
| H Duplicate delivery | Corrected profile byte-identical on repeat | `true` | `true` | Pass |
| I Equal external employee ID across namespaces | Attempts in first and second scopes, first unchanged | `[10,1,true]` | `[10,1,true]` | Pass |
| J Midnight activity | Circular mean and concentration | `[0.0,0.965926]` | `[0.0,0.965926]` | Pass |
| K Bounded coverage | Complete count, rolling 24h and 7d counts, complete UTC hours and days | `[null,0,null,48,1]` | `[null,0,null,48,1]` | Pass |
| L Reusable state against rebuild | Byte-identical after additions, delayed evidence, exclusion and expiration, 24h attempts | `[true,0]` | `[true,0]` | Pass |

## Genuine portal integration

The existing Django portal and durable outbox delivered five genuine authentication events for fictional employees into disposable Sentinel SQLite. The fields in each result are attempts, failures, distinct candidate browsers, usable candidate browser observations and distinct candidate IPs.

| Authentication | Expected | Actual | Status |
| --- | --- | --- | --- |
| First browser success | `[1,0,1,1,1]` | `[1,0,1,1,1]` | Pass |
| Repeated browser success | `[2,0,1,2,1]` | `[2,0,1,2,1]` | Pass |
| Fresh browser success | `[3,0,2,3,1]` | `[3,0,2,3,1]` | Pass |
| Failed authentication | `[4,1,2,3,1]` | `[4,1,2,3,1]` | Pass |
| Second fictional employee | `[1,0,1,1,1]` | `[1,0,1,1,1]` | Pass |

## Regression results

| Verification | 010A reference | 010B |
| --- | --- | --- |
| Focused profile tests | New suite | 25 passed, including two storage cases |
| Task 010A feature and history tests | 23 passed | 23 passed |
| Canonical event contract | 46 passed | 46 passed |
| Complete Sentinel suite | 415 passed, 8 skipped | 440 passed, 8 opt-in skips, 8 existing warnings in 111.95 seconds |
| Complete employee portal suite | 51 passed | 51 passed in 8.073 seconds on isolated rerun |
| Disposable PostgreSQL 16.16 | 27 passed | 29 passed, including the two profile storage cases |
| Profile schema and deterministic JSON | New suite | Passed focused checks and 12 demonstrations under `python -S` |
| Dependencies and documentation | Passed | Both dependency checks passed. All 165 local Markdown links and heading anchors across 32 files resolved. `git diff --check` passed. |

The focused suites ran together for 94 passes. PostgreSQL used a fresh disposable cluster and the existing schema. The selected regressions included the 009B provenance migration exercise. Task 010B adds no migration. The first portal regression run overlapped other verification and missed one claim in the existing concurrent outbox test. The retry used an isolated run with the original test and assertion.

## Performance

Windows 11 build 26100, Intel Core i5-13420H, 12 logical CPUs, Python 3.14.2 and SQLite 3.50.4 in memory. Each synthetic size used one warm-up and 15 repetitions. Timings are milliseconds and cells show median / nearest-rank P90 / maximum. The separately traced peak is Python allocation in KiB during initial construction, delayed correction and full reconstruction. It excludes the database engine and operating system working set.

| History rows | SQL retrieval and projection | Initial construction | Serialization | Initial end to end | Peak KiB |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 3.293 / 4.164 / 4.286 | 3.401 / 4.271 / 4.306 | 1.528 / 2.362 / 2.591 | 7.842 / 10.348 / 10.919 | 154.5 |
| 1,000 | 22.785 / 30.112 / 39.040 | 16.402 / 22.738 / 22.774 | 2.120 / 2.525 / 2.947 | 40.782 / 54.954 / 58.389 | 827.5 |
| 5,000 | 120.587 / 146.046 / 162.150 | 96.678 / 117.450 / 118.136 | 2.365 / 2.719 / 2.750 | 222.541 / 254.393 / 282.350 | 4,275.0 |
| 10,000 | 221.193 / 287.277 / 287.695 | 178.206 / 212.572 / 242.925 | 2.510 / 3.369 / 3.369 | 394.558 / 503.636 / 515.315 | 8,471.6 |

| History rows | Delayed correction from state | Full reconstruction from corrected history | Five targets with reused history | Five independent target queries |
| ---: | ---: | ---: | ---: | ---: |
| 100 | 2.552 / 4.307 / 5.392 | 2.372 / 4.156 / 4.253 | 15.669 / 22.264 / 23.387 | 30.318 / 40.900 / 43.001 |
| 1,000 | 19.771 / 21.580 / 25.265 | 19.363 / 21.547 / 23.243 | 114.532 / 132.162 / 165.248 | 223.561 / 254.874 / 257.731 |
| 5,000 | 96.716 / 109.501 / 145.814 | 92.284 / 105.383 / 110.399 | 560.119 / 609.494 / 617.975 | 1,098.075 / 1,262.088 / 1,310.769 |
| 10,000 | 185.171 / 280.436 / 285.860 | 191.919 / 233.008 / 238.589 | 1,149.629 / 1,302.071 / 1,425.699 | 2,147.067 / 2,638.788 / 2,761.202 |

A single profile used one SELECT. Five evaluations including the initial reused-history fetch also used one SELECT. Five independent evaluations used five SELECTs. These counts were stable across all repetitions. The repeated runs time profile construction with the indicated retrieval strategy and exclude JSON. At 10,000 events, snapshot reuse reduced the measured median five-target workload by about 46%. Delayed correction and full reconstruction timings overlap across repetitions, with both rebuilding from projected observations. Persistent profile retrieval is outside this design.

Task 010A's one-target feature vector benchmark used the same four history sizes and reported medians of 3.010, 17.361, 79.837 and 165.559 ms. Task 010B produces larger account-wide profiles with per-identifier histories and exact summary statistics. These medians describe different outputs. The measured reuse comparison above uses the same profile output and five-target workload.

Indexed retrieval projects only one account's rows. Preparation sorts arbitrary input in O(n log n) time and retains O(n) projected events. Repeated evaluation reuses the sort and database read, then scans the prefix selected by binary search. Calendar and gap summaries also sort distinct sample values for exact quantiles, giving worst-case O(n log n) evaluation time and O(n) auxiliary memory. Idle calendar buckets are represented by weights, so the time cost does not grow with the number of idle intervals represented. A corrected history copy and full reconstruction can perform similar amounts of CPU work. No constant-time update or production throughput guarantee follows from the benchmark.

## Security, limitations and Task 010C

Profiles reveal sensitive authentication routines and canonical identifiers. Use approved access, purpose, retention, correction and export policies with employee notice before real deployment. Production authorization and a trusted admission/exclusion workflow remain owner decisions. Default candidate selection can include someone using valid stolen credentials. Even a frequent observation cannot establish identity. Independently verified observations would need a separate approved provenance source.

The optional receipt cutoff can approximate delivery timing. It cannot establish which committed rows were visible at an original decision, and it does not recover expired observations. Exact replay would need durable decision-time provenance or an approved committed availability marker. User-owned databases and existing ingest, risk, threshold, alert, and incident logic stay outside this feature path.

Task 010C can consume covered distributions and per-family maturity to compare a target to its strictly prior history. Candidate approaches include smoothed circular hour frequencies and weekday-aware empirical baselines, plus medians, MAD or empirical quantiles for covered frequency windows. Define abstention for sparse histories, zero dispersion and missing telemetry before evaluating any thresholds. Calibrate development thresholds on approved chronological data. Keep any future live integration and human-facing scores separately authorized.

## Verified Windows PowerShell commands

Run from the repository root. The portal and benchmark commands use isolated databases. Run benchmarking separately from regressions.

```powershell
$python = '.\.venv\Scripts\python.exe'
git status --short --branch -uall
git rev-parse HEAD
git merge-base --is-ancestor eece368 HEAD
$paths = @('burst.json') + @(rg --files --hidden --no-ignore -g '*.db' -g '*.sqlite' -g '*.sqlite3' -g '!**/.venv/**' -g '!.git/**')
$manifest = Join-Path ([IO.Path]::GetTempPath()) 'sentinel-010b-protected.xml'
Get-FileHash -LiteralPath ($paths | Sort-Object -Unique) -ErrorAction Stop | Export-Clixml -LiteralPath $manifest

& $python -S -m services.intelligence profile-demo
$env:DATABASE_URL = 'sqlite:///:memory:'
$env:ENVIRONMENT = 'development'
$env:DEBUG = 'false'
$env:SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
& $python -m services.intelligence profile-portal
& $python -m pip check
Remove-Item Env:SENTINEL_POSTGRES_TEST_URL,Env:SENTINEL_POSTGRES_MIGRATION_TEST_URL -ErrorAction SilentlyContinue
$run = Join-Path $PWD ('sentinel-pytest/010b-focused-' + [guid]::NewGuid().ToString('N'))
& $python -m pytest tests/intelligence tests/backend/test_feature_history.py tests/backend/test_behavioural_profile_service.py tests/contracts --basetemp $run
$run = Join-Path $PWD ('sentinel-pytest/010b-full-' + [guid]::NewGuid().ToString('N'))
& $python -m pytest tests --basetemp $run

$env:PORTAL_SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N') + 'Portal010B-local'
$env:PORTAL_DEBUG = '1'
$env:PORTAL_DB_NAME = '010b-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
Push-Location demo_apps/employee_portal
try {
    .\.venv\Scripts\python.exe manage.py test
    .\.venv\Scripts\python.exe -m pip check
} finally {
    Pop-Location
}

& $python -m services.intelligence profile-benchmark --repetitions 15
git diff --check
$original = Import-Clixml -LiteralPath $manifest
$current = Get-FileHash -LiteralPath @($original.Path) -ErrorAction Stop
Compare-Object $original $current -Property Path,Hash
```

For PostgreSQL, follow the fresh-cluster PowerShell block from [Task 010A](010A_FEATURE_ENGINEERING_HANDOVER.md#verified-windows-powershell-commands). Use a new temporary cluster directory with the prefix `sentinel-010b-pg-`. After creating the two fixture databases and migrating `sentinel_task008e_test`, use this verified selection in the same `try` block. The surrounding `finally` stops the cluster and clears the fixture environment.

```powershell
& $python -m pytest tests/backend/test_postgres_verification.py tests/backend/test_identity_namespaces.py tests/backend/test_e2e_integration.py tests/backend/test_feature_history.py tests/backend/test_behavioural_profile_service.py --basetemp "$lab/pytest" -p no:cacheprovider
```

## File inventory and proposed staging

The ten modified files and ten new files below form the exact proposed staging list. Leave the pre-existing untracked `burst.json` outside the staging selection.

```text
README.md
backend/services/behavioural_profile_service.py
backend/services/feature_history.py
docs/010B_BEHAVIOURAL_PROFILES_HANDOVER.md
docs/ARCHITECTURE.md
docs/BEHAVIOURAL_INTELLIGENCE_ARCHITECTURE.md
docs/BEHAVIOURAL_PROFILE_SCHEMA.md
docs/DEVELOPMENT_ROADMAP.md
docs/PROJECT_SPEC.md
docs/SECURITY.md
services/intelligence/__init__.py
services/intelligence/__main__.py
services/intelligence/history_context.py
services/intelligence/profile_builder.py
services/intelligence/profile_demo.py
services/intelligence/profile_eligibility.py
services/intelligence/profile_schema.py
services/intelligence/profile_statistics.py
tests/backend/test_behavioural_profile_service.py
tests/intelligence/test_profiles.py
```

Proposed commit message `feat: add scoped historical behavioural profiles`.

The final branch and HEAD still match the starting checkout. Ten tracked edits are unstaged, with ten new task files and the existing `burst.json` untracked. The index is empty. All 456 protected SHA-256 hashes matched, including `burst.json`, `sentinel.db` and pre-existing portal databases.
