# Resource Ledger, census resync (`emit_verdicts`, #5718) and the malformed-at-boot baseline tag (#8019)

Range: `origin/dev..HEAD` (branch `feat/5718-census-resync-emit-verdicts`; the commits are `fe3628de22`, `6930816825`, `01b9130adb`, `26534ed016`, `1645606058`, `99764f42ca` and, for Series B, `f0e7047591`). The filename prefix is the issue number, to be renamed to the PR number when it exists.

Authorship. Drafted by the documentation junior of the authoring session (the same model family and session as the code), from the committed diff and a re-read of the code it describes. It is NOT independent of the authoring session, and no governance agent has read it yet. Every figure marked ESTIMATE is reasoned from the code, not measured.

## Summary

This diff adds **no thread, subprocess, socket, file descriptor, HANDLE, `FILE*`, `sqlite3*`, OpenSSL or BCrypt object, mapped library, allocated C string, temp path or new mutex**. It adds per-rule state to an existing, mutex-guarded registry entry, one read-only scan under an existing lock, one extra field on two existing result structs and, for Series B, one atomic counter. Lock orders are unchanged. No source file is added, removed or renamed, so no `meson.build` changes.

## Table 1: new owned state, agent side (Series A)

| Resource | Type | Owner and guard | Writers | Lifetime and release | Notes |
|---|---|---|---|---|---|
| `RuleGeneration::force_verdict` | `bool` | `GuardianSparkRuntime`, guarded by `registry_mu_`, runtime-owned (not part of `RuleEvalState`, which is mutated only under the key's `eval_mu` and is shared evaluator code) | `attach_core` sets it, only at an Armed skip under `VerdictResync::Yes`, on the LIVE generation found in `rules_` (never on the freshly built pushed generation, which the skip discards); `evaluate_key`'s commit section clears it | Dies with its generation (a rebuild creates a new `RuleGeneration`, a detach drops it); no container, no erase site | Read only in `evaluate_key`'s commit section and in `keys_with_forced_verdict()` |
| `RuleGeneration::force_verdict_deferred` | `bool` | Same as above | `attach_core` clears it on a new request; `evaluate_key` sets it when the forced enqueue is rejected at the outbox and clears it with `force_verdict` on commit | Same | One priority-lane attempt per request: a deferred rule leaves the forced worklist until a new request or a pass that runs for another reason |
| `AttachCoreResult::verdict_forced`, `ArmOutcome::verdict_forced` | `bool` result fields | Return values, copied where `.skipped` is copied | `attach_core`, `attach_rule(NonWaiting, ...)` | Value types, no ownership | `GuardianEngine::reconcile_rule_locked` reads it to count marks |
| `GuardianSparkRuntime::VerdictResync` | `enum class : bool` | Compile time | n/a | n/a | A defaulted parameter of the non-waiting `attach_rule` (`No`), required on `attach_core`; the blocking `attach_rule` overload passes `No` |
| `ForceVerdictState` and `force_verdict_state_for_test()` | Test-only struct and accessor | Runtime; the accessor takes `registry_mu_` and returns a copy | Tests | n/a | No production caller |
| `keys_with_forced_verdict(max_keys)` | Const member, returns `std::vector<std::string>` by value | Takes `registry_mu_` and nothing else (never `outbox_mu_`, never `mtx_`) | Called by `ConvergenceScheduler::sweep_pending_initial` on the priority thread, once per priority sweep (one wake or the 5 s poll) | Returned vector owned by the caller | Read-only scan: for every armed key, one `index_->rules_for(key)` and one `rules_.find(rid)` per rule, stopping early only at `max_keys` (production passes no bound). Cost: proportional to the number of armed rules per priority sweep. ESTIMATE: tens of microseconds at a few hundred rules, NOT measured |
| `ConvergenceScheduler::sweep_pending_initial` list | Local `std::vector<std::string>` | Priority thread stack | Same function | Scope end | The union of `keys_with_pending_initial()` and `keys_with_forced_verdict()`, each key once, so a key both pending and forced is evaluated once per sweep |
| Pending-initial waker use | The existing `std::function<void()> pending_initial_waker_` | Runtime, set by the scheduler | `attach_core`'s forced skip copies it into the function-local `waker` BEFORE any mutation (the copy may throw; nothing has been mutated, so a throw leaves nothing behind, pinned by case 15), moves the result to a local, calls `lk.unlock()`, then invokes the waker off the lock | Unchanged; the scheduler clears it before teardown as before | The waker takes only the scheduler's `Signal.mu`; no new waker, no new thread |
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
| `guardian_push_fn_` and the typedefs | `std::function<int(const std::string&, bool, bool)>` | `ServerImpl` member; copies in `RestApiV1` and `McpServer` | One added `bool` parameter. The dashboard's `GuardianRoutes::PushFn` is unchanged and its wrapper passes the plain literal `false`, so a Baseline deploy or delete cannot set the flag |
| `refuse_field` lambda in the REST push handler | Stack lambda capturing the handler locals by reference | The handler frame | Called only inside the same synchronous handler call; never stored |
| MCP handler locals (`emit_verdicts_opt`, `emit_verdicts`) | Stack values | The handler frame | None stored |

## Lock orders (unchanged)

- Runtime: `drain_mu_ -> per-key eval_mu -> registry_mu_ -> outbox_mu_`.
- Engine: `mtx_ -> persist_mu_ -> registry_mu_`.
- SET (the mark): `mtx_` (inside `apply_rules`) then `registry_mu_`; the waker is invoked after `registry_mu_` is released and takes only the scheduler's `Signal.mu`. The apply thread still holds `mtx_` at that point, the same as the existing waker call at the tail of `attach_core`: no new edge.
- READ and CLEAR: the existing `evaluate_key` commit section (`eval_mu -> registry_mu_ -> outbox_mu_` for the enqueue); the scratch copy and the commit are one `registry_mu_` hold, so the bit cannot change between them.
- Worklist: `registry_mu_` only, on the priority thread; never `mtx_` (the `GuardianDetachedWorkerRole` abort in debug and sanitizer builds covers a regression).
- Five `stamp_seq_locked` calls exist before and after this change: no sixth stamp site. The forced verdict leaves through the existing stamped enqueue.

## Series B (#8019)

| Resource | Type | Owner and guard | Writers | Notes |
|---|---|---|---|---|
| `GuardianEngine::boot_malformed_` | `std::atomic<std::uint64_t>` | Engine; incremented with `mtx_` held and `boot_rearm_walk_` set | `reconcile_rule_locked`'s seed block, an `else if` arm after the Absent arm, so at most one of the two boot tallies moves per rule | Read lock-free (relaxed) by `baseline_malformed_at_boot()` for the heartbeat. Never reset; dies with the engine. Also recorded in `docs/resource-ledgers/4045-spark-baseline-persistence.md` |
| `emit_guardian_baseline_malformed_heartbeat_tag` | Header template | n/a | Called in `agent.cpp`'s Group D2 try, beside the other baseline emitters | Sparse: 0 omits the tag |
| `kGuardianBaselineMetrics` fourth row | `constexpr` table row | Compile time | n/a | `static_assert` on the row count moves from 3 to 4; no registry or thread |

## Not added

No new thread, no new `std::mutex`, no new condition variable, no file descriptor, HANDLE or SOCKET, no `FILE*`, no `sqlite3*` or `sqlite3_stmt*`, no OpenSSL or BCrypt object, no mapped library, no allocated C string, no temp path, no subprocess. No new container: the forced-verdict worklist is derived from the per-generation bits at read time, never kept.

## Tests

Test code adds Catch2 locals only: fake backends and readers, `std::vector` outbox drains, and a manual clock. The Postgres-gated census pins use the existing template-database fixture. No real file, process or socket is opened by the new cases beyond what their host files already open.

## Sanitizer coverage needed

- ThreadSanitizer: the new bits are read and written under `registry_mu_` from three threads (the apply thread, the priority thread and an evaluation thread); run the `[5718]` agent cases under TSan (the nightly Tier 3 run is the standing evidence if no local TSan tree exists). No TSan run is recorded for this ledger.
- A default no-Postgres run proves none of the `[pg]` census pins: they skip silently without a DSN.
