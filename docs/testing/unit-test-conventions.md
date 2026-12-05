# Unit-test conventions — shared helpers

Routed doc for the **unit-test conventions** concern in `.claude/routed-concerns.md`.
Loaded by `quality-engineer` on any change under `tests/unit/`.
The "Shell and source-text gates" section also covers `test()` registrations in `tests/meson.build`, the `tests/test_*.py` source-text gates and `tests/shell/`.

Companion: `docs/testing/integration-tests.md` covers the shell/E2E stack-bring-up layer.
The opt-in obligation registry and evidence capture are described in
[`contract-evidence.md`](contract-evidence.md).
The authoritative statement of each helper's contract is its own doc comment at the source;
this doc is the index and carries the rules that live nowhere else.

## Temp files, DBs and scratch dirs

Use `yuzu::test::unique_temp_path(prefix)` / `yuzu::test::TempDbFile` / `yuzu::test::TempDir` from `tests/unit/test_helpers.hpp` for any test temp file, SQLite DB, or scratch dir. **Never** salt uniqueness with `std::hash<std::thread::id>` or `std::chrono::steady_clock` — silent collisions under Defender-induced I/O serialisation (flake #473; #482). Pass a **`yuzu_test_` (underscore) prefix** so names land inside the Wee Tam Defender path-exclusion wildcard `yuzu_*` (`scripts/windows-runner-defender-exclusions.ps1`) — the helpers' default `yuzu-test-` (hyphen) prefix does NOT match it; all three helpers take an explicit prefix for this.

## Standing invariant — shared-identity CI runners

**Standing invariant:** both self-hosted CI pools run 4 runner agents as ONE shared OS identity on ONE box — Windows "Wee Tam" (documented as LOCAL SYSTEM in `deploy/windows/README.md`; the real account is tracked in #7637), Linux "Big Tam" (`runner` user sharing `$HOME`, `docs/ci-architecture.md`). A fixed registry key/port/named-object/path is a cross-JOB shared resource — two concurrent CI jobs on one box collide (#1871's `RegistryGuard` family; same bug on Linux gateway eunit `health_port`). Salt every such identifier per-test/per-process like `unique_temp_path()` — see `test_guard_registry.cpp`'s `TempRegKey`/`TempEnforceKey`. The registry plugin's Windows fixtures take their scratch-key prefix from `yuzu::test::registry_scratch_prefix()` (`YuzuTest-<scope>-`, the scope read from `YUZU_TEST_REGISTRY_SCOPE`, which CI sets per job so its leftover-key check judges one job; unset elsewhere) and never spell `YuzuTest-` themselves (`tests/test_registry_definition.py` pins the quoted and backslash-prefixed spellings; CI's leftover check scans only the direct children named `YuzuTest-*`, so the local dispatcher's `Software\YuzuTest\RegistryPr17Ld_<salt>` keys are outside it); with `YUZU_REQUIRE_WINDOWS_REGISTRY_TESTS=1` (CI's Windows leg) a skipped registry case fails instead of skipping; there are three exceptions. One is the Echo bam live case, which skips when the create of its scratch keys under `bam` is refused (ACCESS_DENIED; see `docs/ci-architecture.md` `Test (non-pg suites)`). The other two are deliberate bare SKIPs in the Spark Registry `[7877]` cases of `tests/unit/test_spark_mechanism.cpp`: `skip_hkcr_case_under_local_system` (a LocalSystem token has no per-user class view, a premise mismatch) and `skip_unless_root_serial_host` (cases N15 and N15m need `YUZU_REGISTRY_ROOT_SERIAL=1`, a property of a host that runs one job at a time). No workflow sets `YUZU_REGISTRY_ROOT_SERIAL`, so N15 and N15m never run in CI, and N14's exact-count half is gated by `root_serial_host()` (a query, not a skip: the rest of N14 runs in CI): the exact-count proof of the predefined-root guards is rig-only, and CI covers the guards through N15c (a bounded count) and `tests/test_registry_root_guard_lexical.py`.

**Echo registry-live cases skip only on a named ETW environment cause.** When the Kernel-Registry ETW session does not open, `require_etw_or_skip` (`tests/unit/test_echo_registry_source.cpp`) reads the Win32 code from `RegistryReader::etw_start_error` and SKIPs for exactly two: 1450 (`ERROR_NO_SYSTEM_RESOURCES`, "the system trace-session limit is reached", whatever the elevation) and 5 on a non-elevated token ("not elevated"). Any other start error, elevated or not, FAILs with the code in the message; the 15 s await-timeout failure is unchanged. The classification is the pure `etw_skip_reason`, tested on every host.

## Skip-versus-fail contract for the Linux Service spark case

The Linux Service spark case in `test_spark_mechanism.cpp` (a private `dbus-daemon` plus a child process, #5719 item 5) has its own skip-vs-fail contract: it SKIPs when `dbus-daemon` is not installed or the socket path is too long for `sockaddr_un`, and `YUZU_REQUIRE_SPARK_DBUS_TESTS` (non-empty and not `0`) turns that skip into a FAIL; no CI leg sets it yet (tracked in #7901).

## Echo fresh-database opens: `echo_test_db.hpp`

`yuzu::test::open_echo_db(path)` (`tests/unit/echo_test_db.hpp`, `yuzu_echo_tests` only) opens an `EchoDatabase` that starts at the current schema version: it copies a per-process migrated template to `path` first and sets `PRAGMA synchronous=OFF` on the write connection. A fresh `EchoDatabase::open` walks the v2 to v10 ladder as separate commits (about 25 fsyncs), and the suite opens about 470 databases, which made the Windows debug leg fsync-bound and intermittently past its 180 s limit (#7135, #7872). Use it where a test wants "the state a fresh open leaves". **Keep a real `EchoDatabase::open` on a path the test prepared** for anything about the open itself or the ladder (a fresh open's own end state, an upgrade, a corrupt, busy or colliding file, the open's log lines) and for durability or crash behaviour. The helper prints to stderr and falls back to a plain open if the template cannot be built, and `echo_test_db: the migrated template is built...` fails the suite in that case.

## Echo tests

New and changed `tests/unit/**/test_echo*.cpp` follow [echo-test-standard.md](echo-test-standard.md): ten rules (cost and
determinism, host dependence and honesty) and the lexical gate `tests/test_echo_test_standard_lexical.py` (meson suite `echo`),
whose four patterns cover rules 3 to 5. A finding is waived only by a real `// echo-test-ok: <reason>` comment, justified in the PR.

## Route-handler tests — `TestRouteSink`

For route-handler tests, `TestRouteSink` (`tests/unit/server/test_route_sink.hpp`, used by 41 files) mirrors `httplib::Server`'s parsing of the path, the query string, and an `application/x-www-form-urlencoded` body into `req.params` (query first, so query wins) — and **nothing else**: no path percent-decoding, no multipart/chunked, no duplicate headers, and none of the pre/post-routing pipeline. So a gate that moves into pre-routing leaves every sink test green. Two traps: `Post(path, body)` defaults to `application/json` and does NOT populate `req.params` (omitting the content-type silently tests a handler's fallback instead of its production branch — the #1786 false-green, re-armable), and fixtures must declare the sink **after** the route owner it registers (its handlers capture the owner's `this`). Contract pinned by `tests/unit/server/test_route_sink_harness.cpp`.

## `ExecutionTracker` in `AgentServiceImpl` — `TrackerScope`

For server tests that need a live `ExecutionTracker` in `AgentServiceImpl`, use the `TrackerScope` RAII helper in `tests/unit/server/test_tracker_scope.hpp` (`test_agent_service_impl.cpp` and `test_plugin_result_audit.cpp` both use it) — takes a `pg::PgPool&` (ADR-0065; PG-backed, not `:memory:` SQLite) and optionally an `ExecutionEventBus*` to attach, calls `set_execution_tracker`, offers `make_exec()` for a running execution row, and nulls the borrowed pointer before the tracker destructs (the production shutdown contract, documented on `AgentServiceImpl::set_execution_tracker`). It lives in its own server-only header rather than `test_helpers.hpp`, which is also built into the agent tests and cannot include server types.

## Windows ACL helpers — `win_acl_test_helpers.hpp`

`tests/unit/win_acl_test_helpers.hpp` (Windows-only body, namespace `yuzu::test::win_acl`; shared by `test_echo_store.cpp` and `test_kv_store.cpp`) holds the Windows ACL helpers: read a file's DACL and owner, seed an inheritable `BUILTIN\Users` ACE on a directory, hand a file to another owner, shut the test's account out of a file or of a link itself and give it back, and deny new files in a directory for a scope. Use `set_foreign_owner` / `shut_out` / `hand_back` (they hold `SeRestorePrivilege` only for the call) in new cases, never `enable_restore_privilege`, which leaves it on for the rest of the process; declare a `ShutOutGuard` after the directory fixture so a shut-out file or link can be removed. `AddFileDenied` denies the test's account new files in a directory for its scope and then puts the directory's DACL back; declare it after the directory fixture too. A case that asserts what the agent cannot do holds a `BackupRestoreOff` (the kv fixture holds one for every case) and never relies on the launching shell: CI starts the test binaries from MSYS2 bash, and on a Windows host a binary started that way deleted with `DeleteFileW` what the directory's ACL denies, also when the shell that started bash showed the backup and restore privileges disabled (the token inside bash was not printed).

## Exception-safe test cleanup — `ScopeExit`

`yuzu::test::ScopeExit` (`tests/unit/test_helpers.hpp`) is a generic RAII cleanup
that runs on ANY scope exit, including a failing `REQUIRE` or an exception from
tested code — declare it after whatever it releases/reads so it destructs
FIRST (reverse declaration order); its callback must not throw, since it can run
mid-unwind, where a second throw would terminate. Used by `test_thread_pool.cpp`
(releasing parked pool workers before `~ThreadPool` joins them). Promoted from
`test_thread_pool.cpp` once a second file needed it.

A call whose **return** is under test (`OpenRetryLoop::stop()`, a plugin's `shutdown()`) is the
exception to "guard it with `ScopeExit`": a hung call cannot be unwound, because the owner's
destructor blocks in it too. Run it through `yuzu::test::must_return_within`
(`tests/unit/test_bounded_return.hpp`), which runs the call on the calling thread under a watchdog
that ends the process with the call's name if the bound passes, and prints every call's elapsed
seconds. Never `std::async` plus `wait_for` for this: the future's destructor blocks in the same call.

A bounded drain is not a lifetime guarantee for a detached worker. In
`test_guardian_outbox_send_executor.cpp`, each stalled callback owns its gate
through `shared_ptr`; fixture destruction releases the gate even during assertion
unwind, and the callback keeps it alive until the worker exits. The SSE saturation
fixture similarly releases held streams and joins every client before destroying
the server, including partial construction and exception paths.

## Fixture observations must detect the wrong behavior

A fixture needs an observable result from the code under test. For example,
`test_rest_sessions.cpp` distinguishes a missing session from an authenticated
session with an empty username so the defensive handler actually runs;
`test_power_health_parsers.cpp` records the requested power-plan GUID and derives
read-back state from that argument. A fixed successful read-back could hide a
wrong command. `KvProbe` in `test_guardian_spark_reapply_skip_engine.cpp` requires
`SQLITE_DONE` after reading all rows: a database error cannot mean "no writes".

For an assertion repair, preserve a failing baseline or a deliberate faulty copy
alongside the passing run when practical. Record the source revision and dirty
patch, exact command and filter, toolchain, prerequisite state, exit status,
case/assertion/skip counts, and raw native reports. Identify extracted harnesses
separately from registered test runs. A passing helper probe does not establish
ADR conformance for its consumers, and a skipped prerequisite is not a pass.

## Agent-side journal storage tests — `FakeJournalStore`

For any Guardian journal concurrency checkpoint that needs a storage backend without real
SQLite I/O, use `yuzu::test::FakeJournalStore` (`tests/unit/fake_journal_store.hpp`) — an
in-memory `IJournalStore` implementation, self-serialised under one mutex, mirroring
`KvStore`'s locking/ownership contract exactly (see the header's own doc comment for the
full contract and its one documented divergence: case-sensitive prefix matching vs SQLite's
ASCII-case-insensitive `LIKE`). Contract pinned by `tests/unit/test_fake_journal_store.cpp`.
Unlike `PageRig`/`JournalRig` (same test file / `test_guardian_outbox_drain_worker.cpp`),
which construct `GuardianLifecycleJournal` against a real on-disk `KvStore` and remain the
right choice for tests that need genuine SQLite semantics (quarantine `Conflict` ordering,
extended result codes, `list_entries` byte-exactness), `FakeJournalStore` is for tests where
the concurrency property under test — not the storage engine — is the point (#4153).

## Lock-ordering and fault-injection fixtures (#4966)

`tests/unit/server/test_principal_lock_gate.hpp` is the shared seam for tests that must park a request on a real Postgres lock or break a real SQL read, never a hook in production code. Its header banner is the contract for each piece: `Workers` (joins the worker threads and runs a release callback first, so a failing `REQUIRE` cannot hang; declare it AFTER the object it releases), `HeldLocks` (a raw connection holding the `rbac_enabled`, counted-grant or row locks, and `wait_for_lock_waiter` observes a parked backend; the lifecycle-guard test file has its own pid-scoped `wait_for_blocked_backends`), `SqlFault` and its subclasses `SessionWipeFault` / `GrantReadFault` / `RoleColumnFault` (a RAII rename-aside of a table or column; `repair()` is idempotent), `PrincipalLockGate` (a session-level advisory lock that parks the credential revoke) and `UncommittedScimRowGate` (an open transaction holding a `scim_resources` row so a create parks between account creation and its mapping write). Shared wait bounds: `kLockWaitDeadline` / `kLockWaitPoll`.

`tests/unit/server/test_auth_db_rbac_pg_template.hpp` is an OPT-IN `PgTestTemplate` (`auth_db_rbac_pg_template`): the plain AuthDB template plus a migrated, seeded `rbac_store` schema, for fixtures that always build an `RbacStore` on the `AuthDbPg` pool. The plain template is left alone because other fixtures assert on `RbacStore`'s own migration and seeding. Use it as `AuthDbPg db{0, false, &yuzu::test::auth_db_rbac_pg_template}`.

## Live PostgreSQL — which macro to use

For server tests needing live **PostgreSQL**, use `PostgresTestDb` + `YUZU_REQUIRE_PG_DB(var)` from `test_helpers.hpp` (behind `YUZU_TEST_ENABLE_PG`, server suite only). Creates an ephemeral `yuzu_test_<epoch>_<salt>_<n>` DB on `YUZU_TEST_POSTGRES_DSN`, drops it `WITH (FORCE)` (on a background thread while the suite listener is active: see **Deferred drops** below); the name-embedded epoch drives a suite-start sweep of databases leaked by killed runs. Skip-vs-fail: env **unset** → skip (local dev); **set but broken** → FAIL (`scripts/ci/ensure-postgres.sh` guarantees a reachable instance on every CI server-test leg). **Store-behaviour tests use the pre-migrated template variant** `YUZU_REQUIRE_PG_DB_TPL(var, tpl)` + a file-local `PgTestTemplate` (clones an already-migrated DB — per-test migration DDL drove the 2026-07-12 Windows server-suite timeout; recipe: `docs/postgres-store-playbook.md` step 7); plain `YUZU_REQUIRE_PG_DB` is only for fresh-DB / pg-substrate behaviour tests. **Migration-in-substance tests** (a real fresh migrate, `!is_open` on failure, backfill/upgrade, drift-detection) use `YUZU_REQUIRE_PG_MIGRATION_DB(var)` instead (#2354, #3443) — same contract, SKIPs on Windows by default (fail-closed; `YUZU_TEST_PG_MIGRATION_DDL=1` overrides), so a new store's migration test belongs on this macro, never plain `YUZU_REQUIRE_PG_DB`. Local: run `postgres:18` on `:5433` with `-c max_connections=400` (what `scripts/ci/ensure-postgres.sh` uses — at the default 100, a full parallel `--suite server` run fails with "too many clients"), then `export YUZU_TEST_POSTGRES_DSN=postgresql://yuzu:yuzu@localhost:5433/yuzu`.

**Clone-strategy knob.** `YUZU_TEST_PG_CLONE_STRATEGY` selects the `STRATEGY` of the template clone (`CREATE DATABASE "<db>" TEMPLATE "<tpl>"`, the `YUZU_REQUIRE_PG_DB_TPL` path): `wal_log` or `file_copy`, case-insensitive, appends ` STRATEGY WAL_LOG` / ` STRATEGY FILE_COPY`. **Unset (or empty) leaves the SQL byte-identical** to the knob not existing, so the server default (`WAL_LOG`) applies. **Any other value FAILS the fixture** (`PostgresTestDb::error()` names the variable and the accepted values; the macro's `REQUIRE` reports it) rather than silently measuring the default. **The `STRATEGY` clause needs PostgreSQL 15 or later**: an older server rejects the `CREATE DATABASE`, which fails the fixture, so leave the variable unset there. **`file_copy` is only faster on a cluster running with `fsync=off`** (as CI's does); on a durable one, such as a default local `postgres:18` container, each clone is several times slower, so leave it unset locally unless your cluster runs that way. Fresh empty databases (plain `YUZU_REQUIRE_PG_DB`) are not affected. The Linux CI test step's pg half sets it to `file_copy` (measured about 6-7% faster on that half than the default; a value already in the runner's environment is overridden there, with a `::warning::`); no other CI job sets it, so the Windows and macOS legs, the nightlies and local runs keep the server default unless you set it (`docs/ci-architecture.md`, "Postgres for server tests"). Parser and its contract: `parse_pg_clone_strategy` in `test_helpers.hpp`, tested in `tests/unit/server/test_pg_template_cleanup.cpp` (the parser on its own, plus a `[pg][template]` case cloning with each value and with an invalid one).

**Deferred drops.** Between the suite's `testRunStarting` and `testRunEnded` (the listener in `tests/unit/server/test_pg_template_cleanup.cpp`), `~PostgresTestDb` does not drop its database itself: it hands the drop to `PgDeferredDropper`, one background thread per test process, so the next test starts while the previous database is still being dropped (measured on the Linux pg half, 2026-11-30, on a freshly restarted container: 425 s and 427 s in the two clean deferred runs against 470-473 s synchronous, every shard faster; a third deferred run at 691 s was discarded: attributed to external load, not proven, as that run had no load log). At most 16 databases per process are waiting or being dropped; a destructor that would exceed that waits. `testRunEnded` drains it after the shared clones and the templates are dropped, so a normal run leaves nothing behind. Outside those two hooks, and with **`YUZU_TEST_PG_DEFERRED_DROP=0`**, the destructor drops synchronously as before (unset, empty or `1` leaves deferral on; any other value prints a warning and leaves it on). Three consequences for test authors: a database can **still exist for a moment after its `PostgresTestDb` goes out of scope**, so a test that asserts it is gone calls `PgDeferredDropper::flush()` first; a test that **drops the database out from under a still-open store** (to force the store's next query to fail) calls `PostgresTestDb::drop_now()`, which drops it synchronously and terminates the store's connections before it returns, never `reset()` on the holder; and a process killed mid-run leaks up to 16 more databases than before, which the suite-start sweep reclaims once they are older than 6 h, like any other leak. One ordering rule matters more now: declare a store's pool AFTER its `PostgresTestDb` (members are destroyed in reverse), so the pool is gone before the database is. With the reverse order, teardown that queries through the pool used to fail every time, because the synchronous drop killed the pool's connections at once; with deferred drops it fails only when the worker happens to drop first, so it shows up as a flake that flake-retry can hide.

**Census pair harness knobs.** `YUZU_TEST_PAIR_HARNESS_SEEDS=N` (seeds 0..N-1, default 64), `YUZU_TEST_PAIR_HARNESS_ONLY=S` (seed S alone, schedule printed) and `YUZU_TEST_PAIR_HARNESS_DECISIONS=0` (leave the decision-label comparison out) steer `census pair harness: seeds replayed through the store against the model`; a malformed SEEDS or ONLY value fails the case instead of running a default. The replay recipe, the digest table and where the original Python model is (not in the tree) are in the header of `tests/unit/server/test_census_pair_harness.cpp`.

**Package-database fixture root.** `YUZU_TEST_PKGDB_FIXTURE_ROOT` replaces the directory that the row-set parity case in `tests/unit/test_installed_apps_pkgdb.cpp` walks. **Unset (or empty) means the eight committed trimmed captures** under `tests/unit/fixtures/software-estate/pkgdb/`; set, it must name a directory with one sub-directory per capture holding its database file (`status`, `rpmdb.sqlite`, `Packages.db` or `Packages`) plus `inventory.tsv` and `list.txt` in the OLD output formats, and the same case then runs over those full, untrimmed captures and prints one `[pkgdb parity]` line of package and row counts per capture to stderr. A set value that is not a directory fails the case. The full captures are not in the tree; the recipe that recomposes their oracle files is in `provenance.txt` beside the fixtures, under "The full, untrimmed captures".

## Prometheus alert rules — parse vs behaviour

**Prometheus alert rules are PARSE-checked by `promtool` for all rules, BEHAVIOUR-checked only for the alerts that have cases** in `tests/prometheus/yuzu-alerts.test.yml` (today: the `YuzuAuditRetention*` liveness pair). Nothing enforces that a rule change ships a case, so a green check on an edit to any other rule proves parseability only — and `prometheus-rules` is **not a required status check**, so a red one merges until branch protection says otherwise. The run does refuse to report success vacuously: no rules, no cases, no assertions, a stale `rule_files:` glob, or a behaviour suite that stays green against a deliberately broken copy of the rules file all fail it — `check rules` and `test rules` are handed DIFFERENT paths and otherwise disagree silently while printing a rule count (#2553). The opt-in `YUZU_TEST_ENABLE_PROMTOOL_DOCKER` (**presence-checked, so `=0` also enables it** — matching `YUZU_TEST_ENABLE_PG`) exists because `scripts/ci/flake-retry.py` runs `meson test` with **no `--suite` filter** on three REQUIRED legs, so any docker-dependent `docs`-suite test would put a container registry on all three — that shape was shipped once and reverted (#2553). **A new test here that pulls an image must be opt-in gated the same way.** Everything else — the skip-vs-fail contract, the check name, alert-authoring conventions — is in `tests/prometheus/run_promtool_tests.py`'s docstring and `docs/observability-conventions.md`.

## Shell and source-text gates registered in tests/meson.build

- **A gate that only reads source text is written in Python** (one process, `_python3_test`, `timeout: 30`), never bash. Every `grep`/`sed`/`perl` is a fork costing about 2 ms on Linux and 30-200 ms under MSYS2 on the shared Windows runner; the agent OTA gate's ~500-750 forks timed out at 90 s there (#5428). Model new gates on `tests/test_agent_ota_wiring_lexical.py` (a pure `problems()` function over the source text plus a clean-source test and in-memory mutations, each asserting its pattern still matches).
- **A bash test that must stay bash** (it sources or re-execs the script under test) is registered only on the hosts whose script it exercises when the script is host-specific, e.g. `host_machine.system() != 'windows'` for `start-UAT.sh` and the README touch-rule selftest; an OS-contract script's selftest (suite `platform`) stays on every leg while it meets the budget rule below.
- **Suite placement:** `docs` is OS-independent and runs on the Linux leg only; an entry that pins OS behaviour (Windows/macOS contract, path or toolchain handling) takes suite `platform`, which runs on every leg. A new `yuzu_*_tests` entry carries `'--durations=yes'` so the CI job summary ranks its cases.
- **Budget rule:** an entry sits under 50% of its timeout (headroom for the 3-6x I/O amplification the shared runners show under load) on the slowest leg it is registered on. Past that it is ported, split or host-gated, never given more time. The recorded exceptions are the #3582 shard bump and the #7135 raise of agent shard C (240 s to 480 s), each documented as deliberate and temporary in `docs/ci-architecture.md` and in the sizing comment beside its `timeout:` in `tests/meson.build`; the shard C split that retires the #7135 one is tracked as #7177. Agent shard D (#8852) is not an exception but the carve-first case of the partition rule: the `[7877]` cases run in D only, every other shard carries `~[7877]`, and D is sized to the 50% rule (it was about 105 s of 240 s, 44%, at 84 cases; with 100 cases it is 117 to 118 s, 49%, so it has almost no headroom left). Agent shard E (#7877 F2) is a second carve-first shard, for the `[f2sentinel]` cases of the File parent-directory watch: every other shard carries `~[f2sentinel]`. It holds cross-platform pure cases and, on Windows, the parent-watch mechanism cases (the case count and standalone time are recorded in the Shard E paragraph of `docs/ci-architecture.md`, the single home of the figure); its budget is at most 100 s of its 240 s. Agent shard F (#7877 R3 PR-A) is a third carve-first shard, for the `[r3chain]` cases of the Registry ancestor event chain (the Windows mechanism cases and the cross-platform pure model cases): every other shard carries `~[r3chain]`, so a new Registry chain case MUST carry `[r3chain]` or it lands in shard D, whose headroom is almost gone (D is about 118 s of its 240 s, 49%); F's case count and measured times are in the Shard F paragraph of `docs/ci-architecture.md`, the single home of the figure. The #7135 raise of `echo unit tests` (90 s to 180 s) is not an exception: its measured passing runs are under 50% of 180 s.
- `scripts/ci/flake-retry.py`'s 80%-of-timeout watchdog is a warning, not a retry; non-Catch2 entries are never retried.
