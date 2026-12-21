# Task 010A behavioural feature engineering handover

## Baseline and delivery

The starting checkout was `feat/behavioural-intelligence`, tracking `origin/feat/behavioural-intelligence`, at `a2ac5c625e7c151b741921d8ab9fd92b518109ab`. Task 009F commit `d1ccad9` is an ancestor. There were no tracked modifications and only `burst.json` was untracked. The earlier branch gate stopped on `feat/telemetry-integration` until the checkout was prepared.

- `services/intelligence/history_context.py` defines the canonical event projection, handles strict UTC event-time and account selection, deduplicates eligible scope records and models full, bounded and unknown coverage.
- `services/intelligence/feature_schema.py` owns the ordering, fixed windows, v1 configuration and result envelope. `feature_extractor.py` computes counts, recency, familiarity, context and calendar features. The core imports only the standard library.
- `backend/services/feature_history.py` reads one scoped target and a projected history with two SELECTs. It filters by internal account ID and original timestamps using `ix_login_events_account_timestamp`. It validates target namespace, rejects legacy scope, disables autoflush and avoids loading raw payloads or detector output. It returns `None` for an absent or out-of-scope target. An unbounded query reads all matching stored rows, without pagination. The optional history lower bound and receipt cutoff use separate columns and represent separate concepts.
- `services/intelligence/__main__.py` runs schema inspection, fictional comparisons, a benchmark and a disposable portal-to-Sentinel lab. Extraction stays internal and on demand. The existing ingest, detection, risk, incidents, alerts, and reconciliation paths retain their Phase 009F behavior.

Use a session scoped to the internal call and use the namespace and account IDs from trusted application context.

```python
from backend.services.feature_history import load_feature_history
from services.intelligence import FeatureConfig, extract_features

loaded = load_feature_history(
    db,
    event_id=target_id,
    namespace_id=trusted_namespace_id,
    account_id=trusted_account_id,
)
if loaded is not None:
    target, history = loaded
    result = extract_features(target_event=target, history=history, config=FeatureConfig())
    serialized = result.to_json()
```

Pure callers construct an `AuthenticationEvent` from canonical v1 fields and attach trusted scope, then supply a `HistoryContext`. The [complete feature dictionary](BEHAVIOURAL_FEATURE_SCHEMA.md) records the v1 layout, formulas, units, ranges, minimum evidence, target contribution and missing-value rules. Full-history counts describe the complete eligible set retained at the chosen snapshot. A bounded or unknown context yields null for full-history counts, and bounded windows report exact counts only when covered. Known coverage begins at the declared lower bound and the adapter never infers it from the first event. Cold start yields genuine zero counts and unavailable familiarity.

## Demonstration results

The following are synthetic authentication fixtures. Expected values and checks were recorded from the successful demo run. Each vector uses the same fixed UTC target clock time. For H, the new evidence is an earlier failure 30 seconds before the target. It increases the attempt, failure, streak and ratio values where the window includes it, and it shortens last-attempt and last-failure recency. The successful-login and familiarity baselines follow successful history. A later event leaves the recomputed vector byte-identical. Scenario I displays two separate internal accounts. The integration test ingests the same external employee UUID into the two namespaces and shares browser and IP values across employee accounts to verify attribution.

| Case | Context | Expected checks | Actual checks | Status |
| --- | --- | --- | --- | --- |
| A | Established browser and IP | `{"device_seen_before":1,"ip_seen_before":1,"prior_successful_login_count":4,"failed_logins_prev_5m":0}` | `{"device_seen_before":1,"ip_seen_before":1,"prior_successful_login_count":4,"failed_logins_prev_5m":0}` | Pass |
| B | Unfamiliar browser | `{"device_seen_before":0,"ip_seen_before":1,"prior_successful_login_count":4,"failed_logins_prev_5m":0,"device_is_novel":1,"device_success_count_prev_30d":0}` | `{"device_seen_before":0,"ip_seen_before":1,"prior_successful_login_count":4,"failed_logins_prev_5m":0,"device_is_novel":1,"device_success_count_prev_30d":0}` | Pass |
| C | Unfamiliar IP | `{"device_seen_before":1,"ip_seen_before":0,"prior_successful_login_count":4,"failed_logins_prev_5m":0,"ip_is_novel":1,"ip_success_count_prev_30d":0}` | `{"device_seen_before":1,"ip_seen_before":0,"prior_successful_login_count":4,"failed_logins_prev_5m":0,"ip_is_novel":1,"ip_success_count_prev_30d":0}` | Pass |
| D | Five failures preceding success | `{"failed_logins_prev_5m":5,"failure_ratio_prev_15m":1,"consecutive_failures_before_event":5,"seconds_since_previous_failure":30}` | `{"failed_logins_prev_5m":5,"failure_ratio_prev_15m":1,"consecutive_failures_before_event":5,"seconds_since_previous_failure":30}` | Pass |
| E | Recent failures and both identifiers unfamiliar | `{"failed_logins_prev_5m":5,"failure_ratio_prev_15m":1,"consecutive_failures_before_event":5,"seconds_since_previous_failure":30,"device_is_novel":1,"ip_is_novel":1}` | `{"failed_logins_prev_5m":5,"failure_ratio_prev_15m":1,"consecutive_failures_before_event":5,"seconds_since_previous_failure":30,"device_is_novel":1,"ip_is_novel":1}` | Pass |
| F | Cold start | `{"prior_authentication_count":0,"has_prior_successful_login":0,"device_is_novel":null,"ip_is_novel":null,"failure_ratio_prev_15m":null}` | `{"prior_authentication_count":0,"has_prior_successful_login":0,"device_is_novel":null,"ip_is_novel":null,"failure_ratio_prev_15m":null}` | Pass |
| G | Target identifiers absent | `{"device_id_available":0,"ip_address_available":0,"device_history_available":1,"ip_history_available":1,"device_is_novel":null,"ip_is_novel":null}` | `{"device_id_available":0,"ip_address_available":0,"device_history_available":1,"ip_history_available":1,"device_is_novel":null,"ip_is_novel":null}` | Pass |
| H | Delayed earlier failure | `{"prior_count":[4,5],"failure_ratio":[null,1],"future_vector_unchanged":true}` | `{"prior_count":[4,5],"failure_ratio":[null,1],"future_vector_unchanged":true}` | Pass |
| I | Identical external employee ID across isolated scopes | `{"prior_authentication_count":1,"device_seen_before":1,"ip_seen_before":1,"first_scope_count":4,"first_scope_unchanged":true}` | `{"prior_authentication_count":1,"device_seen_before":1,"ip_seen_before":1,"first_scope_count":4,"first_scope_unchanged":true}` | Pass |

### Actual complete feature vectors

| Feature | A | B | C | D | E | F | G | H before | H after | I first | I second |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `auth_attempts_prev_5m` | 0 | 0 | 0 | 5 | 5 | 0 | 0 | 0 | 1 | 0 | 0 |
| `auth_attempts_prev_15m` | 0 | 0 | 0 | 5 | 5 | 0 | 0 | 0 | 1 | 0 | 0 |
| `auth_attempts_prev_60m` | 2 | 2 | 2 | 7 | 7 | 0 | 2 | 2 | 3 | 2 | 1 |
| `auth_attempts_prev_24h` | 3 | 3 | 3 | 8 | 8 | 0 | 3 | 3 | 4 | 3 | 1 |
| `successful_logins_prev_15m` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `successful_logins_prev_60m` | 2 | 2 | 2 | 2 | 2 | 0 | 2 | 2 | 2 | 2 | 1 |
| `successful_logins_prev_24h` | 3 | 3 | 3 | 3 | 3 | 0 | 3 | 3 | 3 | 3 | 1 |
| `failed_logins_prev_5m` | 0 | 0 | 0 | 5 | 5 | 0 | 0 | 0 | 1 | 0 | 0 |
| `failed_logins_prev_15m` | 0 | 0 | 0 | 5 | 5 | 0 | 0 | 0 | 1 | 0 | 0 |
| `failed_logins_prev_60m` | 0 | 0 | 0 | 5 | 5 | 0 | 0 | 0 | 1 | 0 | 0 |
| `failed_logins_prev_24h` | 0 | 0 | 0 | 5 | 5 | 0 | 0 | 0 | 1 | 0 | 0 |
| `failure_ratio_prev_15m` | null | null | null | 1 | 1 | null | null | null | 1 | null | null |
| `failure_ratio_prev_60m` | 0 | 0 | 0 | 0.7142857142857143 | 0.7142857142857143 | null | 0 | 0 | 0.3333333333333333 | 0 | 0 |
| `failure_ratio_prev_24h` | 0 | 0 | 0 | 0.625 | 0.625 | null | 0 | 0 | 0.25 | 0 | 0 |
| `consecutive_failures_before_event` | 0 | 0 | 0 | 5 | 5 | 0 | 0 | 0 | 1 | 0 | 0 |
| `current_event_is_failure` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `seconds_since_previous_authentication` | 1200 | 1200 | 1200 | 30 | 30 | null | 1200 | 1200 | 30 | 1200 | 1200 |
| `seconds_since_previous_success` | 1200 | 1200 | 1200 | 1200 | 1200 | null | 1200 | 1200 | 1200 | 1200 | 1200 |
| `seconds_since_previous_failure` | null | null | null | 30 | 30 | null | null | null | 30 | null | null |
| `device_id_available` | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 |
| `device_history_available` | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |
| `device_seen_before` | 1 | 0 | 1 | 1 | 0 | null | null | 1 | 1 | 1 | 1 |
| `device_is_novel` | 0 | 1 | 0 | 0 | 1 | null | null | 0 | 0 | 0 | 0 |
| `device_success_count_prev_30d` | 4 | 0 | 4 | 4 | 0 | null | null | 4 | 4 | 4 | 1 |
| `device_success_frequency_prev_30d` | 1 | 0 | 1 | 1 | 0 | null | null | 1 | 1 | 1 | 1 |
| `distinct_devices_prev_24h` | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |
| `distinct_devices_prev_7d` | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |
| `distinct_devices_prev_30d` | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |
| `seconds_since_device_last_success` | 1200 | null | 1200 | 1200 | null | null | null | 1200 | 1200 | 1200 | 1200 |
| `ip_address_available` | 1 | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 |
| `ip_history_available` | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |
| `ip_seen_before` | 1 | 1 | 0 | 1 | 0 | null | null | 1 | 1 | 1 | 1 |
| `ip_is_novel` | 0 | 0 | 1 | 0 | 1 | null | null | 0 | 0 | 0 | 0 |
| `ip_success_count_prev_30d` | 4 | 4 | 0 | 4 | 0 | null | null | 4 | 4 | 4 | 1 |
| `ip_success_frequency_prev_30d` | 1 | 1 | 0 | 1 | 0 | null | null | 1 | 1 | 1 | 1 |
| `distinct_ips_prev_24h` | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |
| `distinct_ips_prev_7d` | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |
| `distinct_ips_prev_30d` | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |
| `seconds_since_ip_last_success` | 1200 | 1200 | null | 1200 | null | null | null | 1200 | 1200 | 1200 | 1200 |
| `login_hour_utc` | 12 | 12 | 12 | 12 | 12 | 12 | 12 | 12 | 12 | 12 | 12 |
| `login_day_of_week_utc` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `is_weekend_utc` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `hour_sin` | 1.2246467991473532e-16 | 1.2246467991473532e-16 | 1.2246467991473532e-16 | 1.2246467991473532e-16 | 1.2246467991473532e-16 | 1.2246467991473532e-16 | 1.2246467991473532e-16 | 1.2246467991473532e-16 | 1.2246467991473532e-16 | 1.2246467991473532e-16 | 1.2246467991473532e-16 |
| `hour_cos` | -1 | -1 | -1 | -1 | -1 | -1 | -1 | -1 | -1 | -1 | -1 |
| `weekday_sin` | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `weekday_cos` | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| `prior_authentication_count` | 4 | 4 | 4 | 9 | 9 | 0 | 4 | 4 | 5 | 4 | 1 |
| `prior_successful_login_count` | 4 | 4 | 4 | 4 | 4 | 0 | 4 | 4 | 4 | 4 | 1 |
| `prior_failed_login_count` | 0 | 0 | 0 | 5 | 5 | 0 | 0 | 0 | 1 | 0 | 0 |
| `prior_successful_logins_30d` | 4 | 4 | 4 | 4 | 4 | 0 | 4 | 4 | 4 | 4 | 1 |
| `prior_device_observations_30d` | 4 | 4 | 4 | 4 | 4 | 0 | 4 | 4 | 4 | 4 | 1 |
| `prior_ip_observations_30d` | 4 | 4 | 4 | 4 | 4 | 0 | 4 | 4 | 4 | 4 | 1 |
| `observed_history_age_seconds` | 172800 | 172800 | 172800 | 172800 | 172800 | null | 172800 | 172800 | 172800 | 172800 | 1200 |
| `has_prior_successful_login` | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |
| `device_baseline_available` | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |
| `ip_baseline_available` | 1 | 1 | 1 | 1 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |

## Regression and portal verification

| Check | 009F reference | 010A |
| --- | --- | --- |
| Sentinel default suite | 392 passed, 8 opt-in skips | 415 passed, 8 opt-in skips, 8 existing warnings in 105.39 seconds |
| New features and history adapter | — | 23 passed |
| Canonical event contract | — | 46 passed, run together with the new tests for 69 passes |
| Employee portal | 51 passed | 51 passed, Django system checks clean |
| Disposable PostgreSQL 16.16 | 26 passed | 27 passed, including the new storage adapter scenario |
| Dependency checks | Both environments passed | Both environments passed |
| Determinism and schema | — | Schema and demos ran under `python -S`. Tests cover feature order, fingerprint, finite JSON, reversed input, duplicate replay, same-time exclusion and normalized equivalent timestamps. |
| Documentation and worktree | — | 153 local Markdown links and heading anchors resolved across 30 files. `git diff --check` passed. |

The SQLite and PostgreSQL integration test exercised canonical v1 ingestion with source-bound producers, rotated a key, extracted history through the existing schema, checked two read-only statements, replayed an event, inserted delayed and future events, applied a receipt cutoff and verified distinct accounts and namespaces. It exercised legacy-kind account rejection. The PostgreSQL regression also ran the actual provenance migration test. The PostgreSQL harness stopped the disposable cluster after completion. Windows blocked the restricted-token launch in the workspace sandbox. A fresh temporary cluster started under the ordinary Windows user.

The genuine portal lab used the existing Django sign-in form, cookie recognition, durable outbox worker and canonical loopback ingestion into disposable SQLite. Fictional credentials produced three actual portal success events. The columns within each vector are prior authentication count, device available, IP available, device seen, IP seen and device novel.

| Sign-in | Expected | Actual | Status |
| --- | --- | --- | --- |
| First browser | `[0,1,1,null,null,null]` | `[0,1,1,null,null,null]` | Pass |
| Same browser | `[1,1,1,1,1,0]` | `[1,1,1,1,1,0]` | Pass |
| Fresh browser, same direct peer | `[2,1,1,0,1,1]` | `[2,1,1,0,1,1]` | Pass |

## Benchmark

Windows 11 build 26100, Intel Core i5-13420H, 12 logical CPUs, Python 3.14.2, SQLAlchemy with SQLite 3.50.4 in memory. Each synthetic dataset had one target and the stated history size. Measurements used one warm-up and 15 repetitions per size. Times are milliseconds, listed as median / nearest-rank P90 / maximum. Peak memory is a separate traced Python allocation run in KiB. The server, storage engine and process working set are outside that peak measurement.

| Prior rows | Retrieval and projection | Computation | JSON | End to end | SELECTs per run | Peak KiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 2.535 / 3.047 / 3.627 | 0.389 / 0.472 / 0.613 | 0.093 / 0.111 / 0.117 | 3.010 / 3.555 / 4.349 | 2 | 66.5 |
| 1,000 | 14.750 / 17.552 / 17.831 | 2.230 / 2.607 / 2.744 | 0.104 / 0.124 / 0.170 | 17.361 / 20.170 / 20.544 | 2 | 499.7 |
| 5,000 | 69.404 / 82.514 / 85.425 | 10.011 / 12.099 / 15.339 | 0.115 / 0.136 / 0.190 | 79.837 / 92.963 / 95.491 | 2 | 2,595.8 |
| 10,000 | 145.480 / 191.219 / 220.224 | 18.239 / 32.344 / 41.681 | 0.126 / 0.201 / 0.223 | 165.559 / 218.734 / 262.128 | 2 | 5,340.5 |

The indexed range returns `n` rows for one account. Projection, deduplication, prefix counts and identifier passes take linear time and memory. Sorting arbitrary input makes overall feature computation worst-case O(n log n). Window counts reuse the prefix array and binary search. The two identifier passes share the success list and collect all distinct windows within each pass. A later profile implementation can avoid rereading the same account prefix for every target during bulk replay. Repeated full-history extraction across many targets can accumulate quadratic row volume, and this in-memory single-account benchmark does not establish production capacity or PostgreSQL latency. Measure with representative storage, concurrency and account volumes before any live integration.

## Security, model compatibility and remaining decisions

The layer only reads approved canonical authentication fields and internal scope. Raw browser cookies, passwords, session material and analyst/detector outcomes stay outside the extraction path. Feature envelopes contain scoped opaque identifiers and can reveal patterns through aggregated timing and activity, so restrict access and use approved retention and export policies. The tooling uses fictional data and loopback connections. Production and real employee use require owner approval for purpose, notice, retention, exports, access and deployment.

The optional receipt filter uses row creation time as an approximation. Exact as-observed replay needs an availability marker tied to a decision snapshot or trustworthy committed ingestion order. Under PostgreSQL READ COMMITTED, separate statements can observe newly committed eligible history before the second SELECT. Use an appropriate transaction snapshot for a reproducible dataset boundary. Existing authoritative timestamps, ingestion deduplication and legacy quarantine remain the source of truth.

Reuse this schema for future chronological training and inference. Learn imputation from training data alone. Review whether skewed counts and elapsed times benefit from log transformation and whether overlapping windows, weekday flags and complementary novelty flags should be selected together. Keep temporal encodings bounded and feature metadata outside the numeric training matrix. Deterministic rule findings and synthetic examples are observations, with independent adjudication required for real ground truth.

For 010B, define profile eligibility and contamination controls first. Build versioned per-account state from eligible successes plus separate recent-attempt counters. Record coverage and lineage and test deterministic rebuild, late delivery correction, namespace separation, cold start and exclusion or reversal. Approval is needed for retention, contamination policy, and any employee-data or live-pipeline use.

## Verified Windows PowerShell commands

Run from the repository root. Keep the regression and benchmark runs separate to avoid interfering with the existing timing-sensitive tests.

```powershell
$python = '.\.venv\Scripts\python.exe'
& $python -S -m services.intelligence schema
& $python -S -m services.intelligence demo
& $python -m pip check

$env:DATABASE_URL = 'sqlite:///:memory:'
$env:ENVIRONMENT = 'development'
$env:DEBUG = 'false'
$env:SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N')
& $python -m services.intelligence portal
& $python -m services.intelligence benchmark --repetitions 15

$run = Join-Path $PWD ('sentinel-pytest/010a-features-' + [guid]::NewGuid().ToString('N'))
& $python -m pytest tests/intelligence tests/backend/test_feature_history.py tests/contracts --basetemp $run
Remove-Item Env:SENTINEL_POSTGRES_TEST_URL,Env:SENTINEL_POSTGRES_MIGRATION_TEST_URL -ErrorAction SilentlyContinue
$run = Join-Path $PWD ('sentinel-pytest/010a-full-' + [guid]::NewGuid().ToString('N'))
& $python -m pytest tests --basetemp $run

$env:PORTAL_SECRET_KEY = [guid]::NewGuid().ToString('N') + [guid]::NewGuid().ToString('N') + 'Portal010A-local'
$env:PORTAL_DEBUG = '1'
$env:PORTAL_DB_NAME = '010a-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
Push-Location demo_apps/employee_portal
try {
    .\.venv\Scripts\python.exe manage.py test
    .\.venv\Scripts\python.exe -m pip check
} finally {
    Pop-Location
}
git diff --check
```

Capture the protected file manifest before verification and hash the same paths again afterwards. This excludes new fixture files created by verification and compares the complete original inventory.

```powershell
# Before verification
$paths = @('burst.json') + @(rg --files --hidden --no-ignore -g '*.db' -g '*.sqlite' -g '*.sqlite3' -g '!**/.venv/**' -g '!.git/**')
$manifest = Join-Path ([IO.Path]::GetTempPath()) 'sentinel-010a-protected.xml'
Get-FileHash -LiteralPath ($paths | Sort-Object -Unique) | Export-Clixml -LiteralPath $manifest

# After verification
$original = Import-Clixml -LiteralPath $manifest
$current = Get-FileHash -LiteralPath @($original.Path) -ErrorAction Stop
Compare-Object $original $current -Property Path,Hash
git status --short --branch -uall
```

Run PostgreSQL in a normal PowerShell session with the backend variables above set. The fixture port must be free. The commands create disposable local databases in a new cluster.

```powershell
$pg = 'C:/Program Files/PostgreSQL/16/bin'
& "$pg/pg_isready.exe" -h 127.0.0.1 -p 55439
if ($LASTEXITCODE -ne 2) { throw 'Dedicated fixture port must be unused' }
$lab = Join-Path ([IO.Path]::GetTempPath()) ('sentinel-010a-pg-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $lab -ErrorAction Stop | Out-Null
& "$pg/initdb.exe" -D "$lab/data" -U postgres -A trust --encoding UTF8
if ($LASTEXITCODE) { throw 'initdb failed' }
& "$pg/pg_ctl.exe" -D "$lab/data" -l "$lab/postgres.log" -o '-h 127.0.0.1 -p 55439' -w start
if ($LASTEXITCODE) { throw 'pg_ctl start failed' }
try {
    & "$pg/createdb.exe" -h 127.0.0.1 -p 55439 -U postgres sentinel_task008e_test
    if ($LASTEXITCODE) { throw 'Test database creation failed' }
    & "$pg/createdb.exe" -h 127.0.0.1 -p 55439 -U postgres sentinel_task009b_migration_test
    if ($LASTEXITCODE) { throw 'Migration database creation failed' }
    $env:SENTINEL_POSTGRES_TEST_URL = 'postgresql://postgres@127.0.0.1:55439/sentinel_task008e_test'
    $env:SENTINEL_POSTGRES_MIGRATION_TEST_URL = 'postgresql://postgres@127.0.0.1:55439/sentinel_task009b_migration_test'
    & $python -m backend.migrate upgrade --database-url $env:SENTINEL_POSTGRES_TEST_URL
    if ($LASTEXITCODE) { throw 'Sentinel migration failed' }
    & $python -m pytest tests/backend/test_postgres_verification.py tests/backend/test_identity_namespaces.py tests/backend/test_e2e_integration.py tests/backend/test_feature_history.py --basetemp "$lab/pytest"
    if ($LASTEXITCODE) { throw 'PostgreSQL verification failed' }
} finally {
    & "$pg/pg_ctl.exe" -D "$lab/data" -m fast -w stop
    Remove-Item Env:SENTINEL_POSTGRES_TEST_URL,Env:SENTINEL_POSTGRES_MIGRATION_TEST_URL -ErrorAction SilentlyContinue
}
```

## File inventory and proposed staging

The six pre-existing documentation files are modified. The two 010A documents, five files under `services/intelligence`, the backend adapter and the two test files are new. The following list is the exact proposed staging inventory. `burst.json` stays outside it.

```text
README.md
backend/services/feature_history.py
docs/010A_FEATURE_ENGINEERING_HANDOVER.md
docs/ARCHITECTURE.md
docs/BEHAVIOURAL_FEATURE_SCHEMA.md
docs/BEHAVIOURAL_INTELLIGENCE_ARCHITECTURE.md
docs/DEVELOPMENT_ROADMAP.md
docs/PROJECT_SPEC.md
docs/SECURITY.md
services/intelligence/__init__.py
services/intelligence/__main__.py
services/intelligence/feature_extractor.py
services/intelligence/feature_schema.py
services/intelligence/history_context.py
tests/backend/test_feature_history.py
tests/intelligence/test_features.py
```

Proposed commit message `feat: add scoped behavioural authentication features`.

The final branch and HEAD match the starting checkout. The six documentation edits are unstaged, and the ten new task files plus the existing `burst.json` are untracked. The index has no changes. All 385 protected SHA-256 hashes matched, including `burst.json`, `sentinel.db` and every pre-existing portal database found by the inventory. No Git history changes were made.
