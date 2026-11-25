# Resource Ledger, census resync (`emit_verdicts`, #5718) and the malformed-at-boot baseline tag (#8019)

Range: `origin/dev..HEAD` (branch `feat/5718-census-resync-emit-verdicts`). The filename prefix is the issue number, to be renamed to the PR number when it exists. The commits, oldest first, as of this update:

- Series A, the resync (#5718): `fe3628de22`, `6930816825`, `01b9130adb`, `26534ed016`, `1645606058`, `99764f42ca`.
- Series B, the malformed-at-boot tag (#8019): `f0e7047591`, `e234ddde39`.
- Documentation of both series: `ba3f121e2b`.
- The governance fix round, which follows the first full governance run over the 9 commits above: `fcc5550a17`, `23bac0d646`, `b880fef574`, `3478a23f1c`, `20c0f62339`, `e7eb2685a7`, `2a0c9de56b`, `9d73cd1f95`, `550ea6b54c`, and the documentation commits of that round `c4b9946974`, `a2a46ec8d7`, `1df6fecf32`, `5b3c66f6b2`, `fe3e3941e7`, `ba1eb2918d`, `84456c4359`, and `93f4c90fbc` (a server text change).
- Governance fix round 2, which follows the Gate 8 re-review of the round above, and the later rounds, listed mechanically from `git log --reverse origin/dev..HEAD` minus every hash named above: `a84a64e07f`, `57f19879f2`, `33d4f25e20`, `dc2bf07a64`, `5d00d3079d`, `914e6e52ba`, `528385c4aa`, `b5ca20305e`, `9e41ec80a3`, `9419e79384`, `4c21e77e5b`, `1de42b5657`, `282bd19c64`, `2342c17752`, `acee9bca88`, `9c08aa8922`, `dcb47c158e`, `d20f3ceb02`, `490bc8b46c`, `b0d1c84243`, `da0a8a7618`, `e171b17141`, `ef7976611f`, `a1fa4f79f2`, `1c9e4a965b`, `55716dbc64`, `bec5c69977`, `d482d8e8dd`, `79ec6ac453`, `ef74ae1b40`, `acfd08f150`, `e4f666beef`, `1f2b835613`. The commit that updates this ledger, and any later one, is not named here: `git log origin/dev..HEAD` is the authority, and this list is a convenience that is only as current as its last edit, then `e9815a7c2f` (round-4 closure check: comment and documentation wording only) and `f14cdb4135` (the ledger commit that wrote the rows above).

Authorship. Drafted by the documentation junior of the authoring session (the same model family and session as the code), from the committed diff and a re-read of the code it describes. It is NOT independent of the authoring session. The governance run's review findings are recorded in the run ledger fragment of that run (a `governance.d/*.jsonl` file beside this one; it did not exist when this ledger was updated), not in this document. Every figure marked ESTIMATE is reasoned from the code, not measured.

## Summary

This diff adds **no thread, subprocess, socket, file descriptor, HANDLE, `FILE*`, `sqlite3*`, OpenSSL or BCrypt object, mapped library, allocated C string, temp path or new mutex**. It adds per-rule state to an existing, mutex-guarded registry entry, one read-only scan under an existing lock, one extra field on two existing result structs and, for Series B, one atomic counter. Lock orders are unchanged. No source file is added, removed or renamed, so no `meson.build` changes.

Round 3 (the push intent record, #5718 G8-CO-B, and the third boot baseline tag, #5718 UP-8) is in its own sections below (`Series B` rows `boot_unreadable_` onward and `Round 3`). It likewise adds no thread, subprocess, socket, descriptor, handle, `FILE*`, `sqlite3*`, OpenSSL or BCrypt object that this diff owns, mapped library, allocated C string, temp path, mutex or source file; the new C++ is two free functions, one callback typedef and a heap-allocated temporary `std::function`, all with automatic storage or RAII owners.

## Table 1: new owned state, agent side (Series A)

| Resource | Type | Owner and guard | Writers | Lifetime and release | Notes |
|---|---|---|---|---|---|
| `RuleGeneration::force_verdict` | `bool` | `GuardianSparkRuntime`, guarded by `registry_mu_`, runtime-owned (not part of `RuleEvalState`, which is mutated only under the key's `eval_mu` and is shared evaluator code) | `attach_core` sets it, only at an Armed skip under `VerdictResync::Yes` and only when the live generation was attached with `emit_compliant_edge` true (a generation that cannot emit a compliant verdict is never marked; commit `dcb47c158e`), on the LIVE generation found in `rules_` (never on the freshly built pushed generation, which the skip discards); `evaluate_key`'s commit section clears it | Dies with its generation (a rebuild creates a new `RuleGeneration`, a detach drops it); no container, no erase site | Read only in `evaluate_key`'s commit section and in `keys_with_forced_verdict()`. The `marked` comment at `guardian_engine.cpp` (about line 2750, "healthy, unchanged, committed rules on the Spark path") does not yet name the `emit_compliant_edge` condition above: the code is right and the comment is the only place that omits it |
| `RuleGeneration::force_verdict_deferred` | `bool` | Same as above | `attach_core` clears it on a new request; `evaluate_key` sets it when the forced enqueue is rejected at the outbox and clears it with `force_verdict` on commit | Same | One priority-lane attempt per request: a deferred rule leaves the forced worklist until a new request or a pass that runs for another reason |
| `AttachCoreResult::verdict_forced`, `ArmOutcome::verdict_forced` | `bool` result fields | Return values, copied where `.skipped` is copied | `attach_core`, `attach_rule(NonWaiting, ...)` | Value types, no ownership | `GuardianEngine::reconcile_rule_locked` reads it to count marks |
| `GuardianSparkRuntime::VerdictResync` | `enum class : bool` | Compile time | n/a | n/a | A defaulted parameter of the non-waiting `attach_rule` (`No`), required on `attach_core`; the blocking `attach_rule` overload passes `No` |
| `ForceVerdictState` and `force_verdict_state_for_test()` | Test-only struct and accessor | Runtime; the accessor takes `registry_mu_` and returns a copy | Tests | n/a | No production caller |
| `keys_with_forced_verdict(max_keys)` | Const member, returns `std::vector<std::string>` by value | Takes `registry_mu_` and nothing else (never `outbox_mu_`, never `mtx_`) | Called by `ConvergenceScheduler::sweep_pending_initial` on the priority thread, once per priority sweep (one wake or the 5 s poll) | Returned vector owned by the caller | Read-only scan: for every armed key, one `index_->rules_for(key)` and one `rules_.find(rid)` per rule, stopping early only at `max_keys` (production passes no bound). Cost: proportional to the number of armed rules per priority sweep. ESTIMATE: tens of microseconds at a few hundred rules, NOT measured |
| `ConvergenceScheduler::sweep_pending_initial` list | Local `std::vector<std::string>` | Priority thread stack | Same function | Scope end | The union of `keys_with_pending_initial()` and `keys_with_forced_verdict()`, each key once, so a key both pending and forced is evaluated once per sweep |
| Pending-initial waker use | The existing `std::function<void()> pending_initial_waker_` | Runtime, set by the scheduler | `attach_core`'s forced skip copies it into the function-local `waker` BEFORE any mutation (the copy may throw; nothing has been mutated, so a throw leaves nothing behind, pinned by case 15), moves the result to a local, calls `lk.unlock()`, then invokes the waker off the lock, but only when the skip actually marked a rule (`verdict_forced` true; commits `a1fa4f79f2` and `1c9e4a965b`). A refused skip (the `emit_compliant_edge` refusal), a rule that vanished from `rules_` and the pre-existing live-equals-end skip each mark nothing and no longer wake the priority lane | Unchanged; the scheduler clears it before teardown as before | The waker takes only the scheduler's `Signal.mu`; no new waker, no new thread |
| `GuardianEngine::verdict_resync_marked_` | `std::size_t` | Engine, guarded by `mtx_` | Reset to 0 at the top of each `apply_rules` rule loop (beside `preserved_tally_.reset()`); incremented by `reconcile_rule_locked` when the attach reports `verdict_forced` | Engine lifetime; a per-push count, no resource | Read once, under `mtx_`, by the one resync log line |
| Resync log line | One `spdlog::info` per flagged push that reaches the end of the rule loop, in its own `try`, best effort | Engine, `mtx_` held | `apply_rules` | n/a | Count only, never a rule id (so the log-injection tripwire is unaffected) |
| `last_census_resync_line_for_test_`, `census_resync_line_count_for_test_`, `last_verdict_resync_marked_for_test()` | `std::string`, `std::uint64_t`, accessors | Engine, guarded by `mtx_` (the accessors take it) | `apply_rules` | Engine lifetime | TEST-ONLY observation; no production caller |
| `test_spark_outbox_capacity_` and `set_spark_outbox_capacity_for_test()` | `std::optional<std::size_t>` | Engine, TEST-ONLY | Set before `wire_spark_engine()` (a later call is inert, same contract as `set_spark_backend_op_deadline_for_test`) | Engine lifetime | Copied into `GuardianSparkRuntime::Config::outbox_capacity` when set; no production caller |
| Bypass of `decide_retry` | One added `!push.emit_verdicts() &&` in `apply_rules` | n/a | n/a | n/a | No state added. A flagged push is always a Reapply: `begin_full_application` and `begin_delta_application` build a fresh `Application`, so `wedge_suppress_count` restarts at 0, the same effect as the safety valve's own forced Reapply |

## Table 2: server side and wire (Series A)

| Resource | Type | Owner | Notes |
|---|---|---|---|
| `GuaranteedStatePush.emit_verdicts` (field 4) | proto3 `bool` | The push message | Per push, never persisted; an old reader ignores it |
| `build_operator_push(...)` | Free function, returns the push by value | Caller | A wrapper over `build_agent_push` with a required `emit_verdicts` parameter; `build_agent_push` is byte-identical and never writes the field |
| `kGuardianPushDispatchReasons`, `push_dispatch_reason()` | `inline constexpr std::array<const char*, 3>`, `constexpr` function | Compile time | Closed set `policy_change`, `reconcile`, `census_resync`; string literals with static storage |
| Three `yuzu_server_guardian_pushes_dispatched_total{reason}` series | Counters in `MetricsRegistry` | `ServerImpl::metrics_` (existing) | Pre-seeded to 0 at boot by a loop over the closed set; one `describe` call with ASCII HELP. No new registry, no new thread |
| `guardian_push_fn_` and the typedefs | `std::function<int(const std::string&, bool, bool, const guardian::PushIntentFn&)>` | `ServerImpl` member (`server.cpp`); the typedefs `RestApiV1::GuardianPushFn` and `McpServer::GuardianPushFn` spell the same signature and each holds a copy | Two added parameters over the original `(scope, full_sync)`: a `bool emit_verdicts` (Series A) and, since #5718 round 3, a fourth `const guardian::PushIntentFn& on_intent` (a borrowed reference; see the round 3 section). The dashboard's `GuardianRoutes::PushFn` is unchanged and its wrapper passes the plain literal `false` and an empty hook (`{}`), so a Baseline deploy or delete can neither set the flag nor write an intent row |
| `refuse_field` lambda in the REST push handler | Stack lambda capturing the handler locals by reference | The handler frame | Called only inside the same synchronous handler call; never stored |
| MCP handler locals (`emit_verdicts_opt`, `emit_verdicts`) | Stack values | The handler frame | None stored |

## Fix round (governance findings, after the first run)

This round adds no thread, subprocess, socket, file descriptor, HANDLE, `FILE*`, `sqlite3*`, OpenSSL or BCrypt object, mapped library, allocated C string, temp path or new mutex, and no source file, so no `meson.build` changes for a source file (the test-only `meson.build` change is the lexical split below). Lock orders are unchanged.

| Item | Type and owner | Notes |
|---|---|---|
| The `attempted` audit row before an operator push | A call on the request thread, REST (`audit_attempted`) and MCP (`try_persist_audit`) | A stack and handler action, not a resource: one extra audit-store write through the existing `audit_fn`, before the fan-out and before the outcome row, and no new resource. A failure to store it ends the handler with a `503` (REST) or an internal error (MCP) and dispatches nothing. The only locals are the detail string and the response. |
| `kPushEmitVerdictsNote` | `inline constexpr const char*` in `guardian_push_builder.hpp` | A string literal with static storage, shared by the two push twins, so they cannot word the note differently. The REST handler builds the `202` body in a stack `JObj` named `push_result`. |
| MCP `scope` read as strict | `param_string_strict` in the `push_guardian_rules` handler | Returns before any store read or fan-out when `scope` is present and not a string (`-32602`); no row is written for it. |
| Per-key firewall in `ConvergenceScheduler::sweep_pending_initial` | The existing `firewalled_sweep` wrapper, applied once per key inside the loop | The lambda captures `this` and the loop's key by reference and runs synchronously inside the call; nothing is stored. `sweep_exceptions_` (the existing `std::atomic<std::uint64_t>`, the `yuzu.guardian_sweep_exceptions` heartbeat tag) now counts each throwing key separately: one poisoned key adds one per priority sweep, about every 5 s, instead of ending the sweep. The one-time `spdlog::error` is unchanged (first occurrence only). The `std::function` for each key is built at the call site, outside the wrapper's own `try`; that conversion is small enough for the library's inline storage in practice (INFERRED, not guaranteed), and a throw there is still caught by the outer firewall around the whole sweep. |
| `HeldRead5718` (test only) | A `std::thread` (`pass`) plus a `std::mutex`, a `std::condition_variable` and two plain `bool`s (`entered`, `go`) in `tests/unit/test_guardian_spark_runtime.cpp`, with a `std::atomic<bool>` (`first_read`) | The test thread owns it; the mutex guards `entered` and `go`. The thread is joined by `release_and_join()` and, as a backstop, by the destructor, so a failing `REQUIRE` cannot leave it running. Every wait on it is bounded at 30 s (`wait_for`), so no wedge is possible even if the held read never returns | The test thread (`start`, `release_and_join`) and the reader hook running on `pass` | Holds the first reader call of one `evaluate_key` pass so the cases can change the target and call `begin_stop`, `detach_rule` and `attach_rule` mid-pass; those calls are timed against a 10 s bound (`kNoWaitBound5718`, steady_clock for measuring only). Not copyable. Shared with no production code |
| `FakeReader::throw_for_path` | Test-only `std::string` member of the fake reader in `test_guardian_convergence_scheduler.cpp` | Written before any thread starts and read only from the evaluating thread; no production caller. |
| Lexical gate split (`LEXICAL_GATE_PART`) | Test-only: `tests/meson.build` gains a third `test()` entry and the Python file a `_PART_TESTS` table | Each part is its own process; no shared state between parts. |

Tests added in this round add Catch2 locals (fake backends, readers, a manual clock, a `std::vector` of audit rows) and ONE test-only thread (`HeldRead5718`, in the table above); the new `[pg]` cases (the MCP push cases and the same-state census cases) use the existing template-database fixture and report SKIPPED, visibly, without a DSN.

## Lock orders (unchanged)

- Runtime: `drain_mu_ -> per-key eval_mu -> registry_mu_ -> outbox_mu_`.
- Engine: `mtx_ -> persist_mu_ -> registry_mu_`.
- SET (the mark): `mtx_` (inside `apply_rules`) then `registry_mu_`; the waker, called only when the skip marked a rule, is invoked after `registry_mu_` is released and takes only the scheduler's `Signal.mu`. The apply thread still holds `mtx_` at that point, the same as the existing waker call at the tail of `attach_core`: no new edge.
- READ and CLEAR: the existing `evaluate_key` commit section (`eval_mu -> registry_mu_ -> outbox_mu_` for the enqueue); the scratch copy and the commit are one `registry_mu_` hold, so the bit cannot change between them.
- Worklist: `registry_mu_` only, on the priority thread; never `mtx_` (the `GuardianDetachedWorkerRole` abort in debug and sanitizer builds covers a regression).
- Five `stamp_seq_locked` calls exist before and after this change: no sixth stamp site. The forced verdict leaves through the existing stamped enqueue.

## Series B (#8019)

| Resource | Type | Owner and guard | Writers | Notes |
|---|---|---|---|---|
| `GuardianEngine::boot_malformed_` | `std::atomic<std::uint64_t>` | Engine; incremented with `mtx_` held and `boot_rearm_walk_` set | `reconcile_rule_locked`'s seed block, an `else if` arm after the Absent arm, so at most one of the two boot tallies moves per rule | Read lock-free (relaxed) by `baseline_malformed_at_boot()` for the heartbeat. Never reset; dies with the engine. Also recorded in `docs/resource-ledgers/4045-spark-baseline-persistence.md` |
| `emit_guardian_baseline_malformed_heartbeat_tag` | Header template | n/a | Called in `agent.cpp`'s Group D2 try, beside the other baseline emitters | Sparse: 0 omits the tag |
| `kGuardianBaselineMetrics` fourth row | `constexpr` table row | Compile time | n/a | `static_assert` on the row count moves from 3 to 4; no registry or thread |
| `GuardianEngine::boot_unreadable_` (#5718) | `std::atomic<std::uint64_t>` | Engine; incremented with `mtx_` held and `boot_rearm_walk_` set (the walk flag is `mtx_`-guarded and cleared by the function-scoped `boot_walk_clear` guard when `start_local` returns, so `apply_rules` never sees it set) | `reconcile_rule_locked`'s seed block (`guardian_engine.cpp`), a third `else if` arm after the Absent and Malformed arms on `seed_outcome == BaselineReadOutcome::ReadError`, so at most one of the three boot tallies moves per rule | `fetch_add(1, relaxed)` under `mtx_`; read lock-free (`load(relaxed)`) by `baseline_unreadable_at_boot()` for the heartbeat. Never reset; dies with the engine; per boot, not persisted. Counts only a ReadError on a rule whose row the same boot walk had already read: a store-wide fault (the walk lists rules through `KvStore::list()`, which returns an empty list on an error, so no seed lookup runs) and a read error on a later push re-arm are NOT counted (limit pinned by a test; a follow-up is owed). No resource beyond the counter. Also recorded in `docs/resource-ledgers/4045-spark-baseline-persistence.md` |
| `emit_guardian_baseline_unreadable_heartbeat_tag` (#5718) | Header template in `guardian_baseline_heartbeat.hpp` | n/a | Called in `agent.cpp`'s Group D2 try, beside the malformed emitter | Sparse: 0 omits the tag `yuzu.guardian_baseline_unreadable_at_boot`. Writes one `std::string` map entry on the heartbeat thread's own tag map; no state, no lock |
| `kGuardianBaselineMetrics` fifth row (#5718) | `constexpr` table row | Compile time | n/a | `static_assert` on the row count moves from 4 to 5 (gauge `yuzu_fleet_guardian_baseline_unreadable_at_boot`); no registry or thread. The gauge is described by the existing loop over the table in `server.cpp` and recomputed and published by the existing loops over the same table in `AgentHealthStore::recompute_metrics` (`agent_registry.cpp`; only comments changed there), so there is no new emission site |

## Round 3 (#5718): the operator push intent record

Added by `79ec6ac453`, with comment and wording changes in `acfd08f150` and `1f2b835613`. New file `server/core/src/guardian_push_intent.hpp` (header only; its two functions are defined in the existing `guardian_push_builder.cpp`, so no `meson.build` change). No thread, mutex, descriptor, handle or `FILE*` is added; the digest uses the one-shot `EVP_Digest` through the project's `sha256_hex` (`sha256_hex.hpp`), which keeps its digest buffer on the stack and allocates no `EVP_MD_CTX` of its own. Everything below runs on the request thread (the httplib worker, or the MCP handler thread) inside one synchronous call.

| Resource | Type | Owner and guard | Lifetime and release | Notes |
|---|---|---|---|---|
| `guardian::PushIntentFn` (the `on_intent` parameter, `guardian_push_intent.hpp`) | `std::function<bool(const std::vector<std::string>& targets)>`, taken as the fourth parameter `const guardian::PushIntentFn&` of `guardian_push_fn_` | The caller (the REST handler or the MCP handler) owns the closure; the fan-out only borrows it | Borrowed for the duration of the call. The fan-out invokes it ONCE, synchronously, on the calling thread, after the target set and every read the push depends on have resolved and before the first send, and never stores, copies or defers it. `guardian_push_fn_` declares no lock object (no `lock_guard`, `unique_lock` or `scoped_lock`) between its entry and that call (read at `server.cpp` about 24680 to 24860: the code in that span is the scope parse, the two cache `invalidate()` calls, store reads and the target and per-rule scope resolution, all callee calls that return before the hook is reached); the closure is therefore invoked with no lock held by the fan-out itself | The two `[&]` lambdas (REST `on_intent` in `rest_api_v1.cpp`, MCP `on_intent` in `mcp_server.cpp`) capture `req`, `res`, `audit_fn`, `push_id_suffix`, `scope`, `rule_count`, `full_sync` and `emit_verdicts` by reference: all are locals of the same handler invocation, which does not return until `guardian_push_fn` has returned, so no reference can outlive its referent. Converting the named lambda to `const PushIntentFn&` builds a temporary `std::function` that holds a copy of the closure; it lives to the end of the full-expression containing the call and is destroyed there (RAII). INFERRED, not measured: the closure holds more than two pointers, so libstdc++'s `std::function` heap-allocates the copy, and an allocation failure would throw before the call is made. A throw from inside the hook (the digest, the audit write, a `bad_alloc`) propagates out of the fan-out with nothing sent, because the call precedes the send loop; it is not caught inside the fan-out. An empty hook (`{}`, the dashboard Baseline deploy and delete wrapper, and tests) is skipped |
| `guardian::kPushAuditRefused` | `inline constexpr int` (-3) | Compile time | n/a | The fan-out's return when the hook returned false. Distinct from -1 (unparseable scope) and -2 (degraded store). Never produced when the fan-out is called with an empty hook. Both callers test it before the `-2`/negative branches |
| `mint_push_id()` | Free function returning `std::optional<std::string>` | None: no shared state, no lock | A local `std::vector<uint8_t>` of 16 bytes from `AuthManager::random_bytes` (`RAND_bytes`, or `BCryptGenRandom` on Windows; both throw `std::runtime_error` on failure), hex-encoded to `push-` plus 32 lowercase hex characters; the buffer is a RAII `std::vector` freed on return. It is not wiped, and does not need to be: the id is an opaque correlator written to the audit log and returned to the caller, not a credential and not a secret | A `catch (const std::exception&)` turns any throw (the RNG failure, or an allocation failure) into `nullopt`; both callers then refuse the push (REST 503 with `retry_after_ms` 5000, MCP internal error with the store-fault retry hint) and write a `denied` row. There is no clock, counter or other weak fallback in the function. The result is held by value in the handler frame for the push and shared by the attempted row, the outcome rows and the response body |
| `push_targets_digest(std::vector<std::string> ids)` | Free function taking the id list BY VALUE, returning `std::optional<std::string>` | None: no shared state, no lock held (the callers pass the fan-out's local `targets`, so the copy is of a local vector, never of a registry container) | The by-value parameter is a copy of the caller's vector (the caller's send order is untouched), sorted in place with `std::sort` (`std::string::operator<`, an unsigned bytewise compare); one `std::string canonical` reserved to the exact byte count (`sum(size + 1)`) in a single allocation; the one-shot digest through `sha256_hex`. All three are RAII locals freed on return, the vector and the string on every path | Cost: O(N log N) in the target count. ESTIMATE, not measured, assuming agent ids of about 40 bytes: at 100,000 agents the copied vector and its string blocks are on the order of 8 MB (a 32-byte string object plus a heap block per id) and the canonical text about 4 MB, so a transient of roughly 12 MB at the peak on the request thread, released on return. `nullopt` when the digest provider failed (never a digest of zeros); both callers refuse the push on `nullopt` (REST 503, MCP internal error) and write a `denied` row naming `target digest unavailable`. The function has no `try`: an allocation failure propagates to the caller as described for the hook |
| Push id and digest strings in the handlers | `std::optional<std::string>` `minted_push_id`, `const std::string& push_id`, `std::string push_id_suffix`, the digest `std::optional<std::string>` inside the hook | The handler frame (REST) and the MCP handler frame | Scope end | Nothing is stored beyond the call: the id and the digest live in the audit rows the handler writes and in the response body, not in any server structure |
| `REST gs.push` and MCP `push_guardian_rules` attempted row | One extra audit-store write per push through the existing `audit_fn` (`audit_attempted` on REST, `try_persist_audit` on MCP), now issued from inside the hook | The audit store (existing) | Existing | A failed write ends the push with 503 (REST, `Sec-Audit-Failed`) or an internal error (MCP) and the fan-out returns `kPushAuditRefused` with nothing sent. A bad-scope (-1) or degraded-store (-2) push is decided before the hook and writes only its `denied` row, which now carries the push id: this is the owner-accepted ORD-1 departure recorded in the run ledger |
| Tests | Closures capturing test locals by reference (`ts.guardian_push_fn_for_test`, the REST fixtures), `ScopedTestSqlite3`-guarded kv-store helpers for the agent cases | The test thread | Test scope | No new production test seam: the agent cases reuse `set_rearm_fault_hook_for_test` and `set_seed_read_hook_for_test` (both already present at `bec5c69977`) and the existing `drop_kv_store_table_for_test` / `recreate_kv_store_table_for_test` helpers; the server cases reuse the existing fixtures |

Lock orders are unchanged: the hook runs with none of the engine, registry or store locks of the fan-out held, and the audit write it makes takes only the audit store's own internals, as the outcome row after it does.

## Not added

No new thread, no new `std::mutex`, no new condition variable, no file descriptor, HANDLE or SOCKET, no `FILE*`, no `sqlite3*` or `sqlite3_stmt*`, no OpenSSL or BCrypt object, no mapped library, no allocated C string, no temp path, no subprocess. No new container: the forced-verdict worklist is derived from the per-generation bits at read time, never kept.

## Tests

Test code adds Catch2 locals and the one test-only thread of `HeldRead5718` (see the table above): fake backends and readers, `std::vector` outbox drains, and a manual clock. The Postgres-gated census pins use the existing template-database fixture. No real file, process or socket is opened by the new cases beyond what their host files already open.

## Sanitizer coverage needed

- ThreadSanitizer: the new bits are read and written under `registry_mu_` from three threads (the apply thread, the priority thread and an evaluation thread); run the `[5718]` agent cases under TSan (the nightly Tier 3 run is the standing evidence if no local TSan tree exists). A local agent-only TSan run at the tip is recorded under "Validation at tip" below; the server was not TSan-built.
- A default no-Postgres run proves none of the `[pg]` pins (the census pins on `guardian_agent_rule_status`, and the MCP push cases that use the Postgres fixture): each reports SKIPPED through `YUZU_REQUIRE_PG_DB_TPL` without a DSN, which is a visible skip and not a pass.
- The fix round adds no new production cross-thread state; the per-key firewall changes only what a throw does on the existing priority thread. The only new cross-thread state is test-only: `HeldRead5718` in `tests/unit/test_guardian_spark_runtime.cpp` shares a mutex, a condition variable and two flags between the test thread and one `std::thread` that runs `evaluate_key` while the reader is held. The TSan run recorded under "Validation at tip" covers it.

## Validation at tip

Recorded facts from the authoring session, at tip `9e41ec80a3` (the commits after it in the list above are not re-covered by the runs below). The authoring session is not independent: these are its own runs, with its own judgement of what a failure means.

PostgreSQL-enabled targeted suites. Every run below used the DSN from `scripts/ci/ensure-postgres.sh`, and every one finished with 0 skipped. Figures are assertions and test cases.

| Binary | Filter | Assertions | Cases |
|---|---|---|---|
| server | `[5718]` | 1238 | 35 |
| server | `[guardian]` | 422402 | 462 |
| server | `[mcp][guardian]` | 2865 | 96 |
| server | `[rest][guaranteed_state]` | 6582 | 147 |
| server | `[openapi]` | 37770 | 69 |
| server | `[guaranteed_state_store]` | 21029 | 271 |
| server | `[guardian_routes]` | 1567 | 73 |
| server | health store | 66842 | 56 |
| agent | `[5718]` | 2443 | 39 |
| agent | `[convergence]` | 2067 | 12 |
| agent | `[spark]` | 34571 | 1225 |
| agent | `[heartbeat]` | 350 | 52 |
| agent | `[guardian]` | 21528 | 882 |

ThreadSanitizer. An agent-only TSan build, linked against an older gRPC 1.76 TSan dependency tree (the server was not TSan-built), reported 0 warnings on `[5718]`, `[spark][convergence]`, `[spark][runtime][tsan]`, cases 14d and 16 to 19, `[tsan-heavy]`, `[tsan]`, `[spark]` and `[guardian]`. This does not cover the server.

The `/test` default run had two classes of non-pass. Both are stated as facts, and neither is settled:

- Server `pg` shard timeouts. Shard A run alone took 692 s against a 700 s cap. The same timeouts were seen on other branches on 11-12 and 11-13, so the recorded reading is capacity, not this branch.
- Eight `Instructions` failures. All eight ids passed in every earlier run and none is touched by this diff. The root cause is UNKNOWN. The first failing run follows a 10-day, 145-commit gap on `dev`, which is a coincidence in time, not an explanation. Not settled.

Evidence run ids in the `/test` history database for the two classes above: `1795486046-3518857`, `1794666153-3336003`, `1794523029-2309662`, `1794535500-322292`. The ledger author did not re-derive which id carries which fact.

Mutation evidence for case 18 (a rule detached or rebuilt with the bit set): the first recorded mutation, a file-static set keyed by rule id, simulated a carry that the per-generation design cannot produce, so on its own it was weak. A later faithful mutation (copying the old generation's `force_verdict` and `force_verdict_deferred` onto the replacement generation in `attach_core`, just before the old one is detached) did NOT turn the three original sections red: each of them detaches before it re-attaches, so the in-place rebuild path was never exercised. A fourth section, a changed re-push with no detach, was added in `1de42b5657`; it goes RED under the faithful mutation (two failures) and is green on the real code (record: `GOV-mutations.txt`, heading `case 18 faithful mutation (round 2)`, in the governance scratchpad; not a committed artefact). The same record shows a sleep-injection mutation going RED on the measured 10 s no-wait bound in cases 17 and 18.

## Validation at later tips (rounds 2 and 3)

These figures were supplied by the authoring session that drove the fix rounds. This ledger lane did not re-run any of them (it edits only the two ledger files and runs no build), so they are recorded as reported, not re-verified here. The authoring session is not independent. Figures are cases or assertions as the session reported them; the server runs used the CI Postgres container and finished with 0 skipped.

At `ef74ae1b40` (where the round 2 reviewers ran):

| Binary | Filter | Result |
|---|---|---|
| agent | `[5718]` | 44 cases, 2550 assertions |
| agent | `[8019]` | 6 cases |
| agent | `[convergence]` | 12 cases, 2067 assertions |
| agent | `[spark]` | 1228 cases, 34686 assertions |
| agent | `[heartbeat]` | 54 cases |
| agent | `[baseline]` | 141 cases |
| server (PG, 0 skipped) | `[5718]` | 47 cases, 9470 assertions |
| server (PG, 0 skipped) | `[8019]` | 3 cases |
| server (PG, 0 skipped) | `[mcp][guardian]` | 97 cases, 2925 assertions |
| server (PG, 0 skipped) | `[openapi]` | 71 cases, 37833 assertions |
| server (PG, 0 skipped) | `[rest][guaranteed_state]` | 151 cases, 6707 assertions |
| server (PG, 0 skipped) | `[guardian_push_builder]` | 30 cases, 9232 assertions |
| server (PG, 0 skipped) | AgentHealthStore baseline cases | 6 cases, 59 assertions |
| lexical (Python) | the guardian lexical files | 62 passed, 334 subtests |
| agent-only TSan | `[5718]` `[8019]` `[heartbeat]` `[baseline]` `[convergence]` | 0 warnings (agent only; the server was not TSan-built) |

After round 4, at `1f2b835613`; `e9815a7c2f` followed with comment and documentation wording only, so these figures also describe the code at that tip: agent `[5718]` 45 cases, `[8019]` 6, `[heartbeat]` 54, `[baseline]` 142; server `[5718]` 47, `[8019]` 3, `[mcp][guardian]` 97, `[openapi]` 71, `[rest][guaranteed_state]` 151, all passing; lexical 62 passed; `check-docs-drift`, `assemble-changelog --check` and `check-api-parity` reported OK. The change from `ef74ae1b40` is the `#5718: a store-wide KV failure at boot ...` limit case (agent `[5718]` 44 to 45) and the `[baseline]` count (141 to 142); the TSan run was not repeated after round 4. Between `ef74ae1b40` and `1f2b835613` the diff to `agents/`, `server/` and `tests/` is comments, the wording of the unreadable gauge's HELP string and that one test (checked by reading the non-comment changed lines).
