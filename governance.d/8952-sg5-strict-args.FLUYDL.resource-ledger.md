# Resource Ledger: PR-SG-5 strict inputs (management groups, Guardian rules, MCP arguments)

Range reviewed: `62d8ca8915..HEAD` (this file's rows cover every commit of the branch, including the fix rounds `4720f34bec`, `6788a394d9` and the governance round 2 fixes listed in the last section) on `fix/sg5-strict-management-group-and-guardian-args` (the build commits and the
governance fix-round commits; the sections below are the per-commit record, and the last sections cover the commits
made after scoped governance round 2). Companion to the `8952-sg5-strict-args.FLUYDL.jsonl` fragment.

Resource Ledger: complete

## Production code

No fd, HANDLE, SOCKET, `FILE*`, SQLite object, OpenSSL object, BCrypt handle, allocated C string, mapped library
(dlopen), temp path, subprocess, callback, thread, detached work, raw cast or manual cleanup was added or modified.
Every new C++ owner is a value type.

| Item | Kind | Ownership and lifetime |
|---|---|---|
| `pg::PgTxn::commit()` now `[[nodiscard]]` | attribute on an existing RAII guard | no new resource; the one call site that discarded the result (`rbac_store.cpp` seed grant lambda) now checks it and logs; the guard still rolls back in its destructor |
| `mgmt_group_body_shape.hpp`, `guardian_rule_body_shape.hpp` | header-only pure functions over `const nlohmann::json&` and `std::string_view` | borrow the caller's JSON for the call only; return values or small structs holding `string_view`s of string literals; `first_wrong_typed_rule_field` returns a pointer into the static `kRuleBodyFields` table, and `check_rule_body`'s `url_rule_id` view is call-scoped |
| `std::span<const char* const>` parameters of `mgmt_group_body_is_object_of_strings` and `mgmt_group_update_fields_ok` | non-owning views | each views a `static constexpr std::array` with static storage (`kMgmtGroup*BodyFields`, `kMgmtGroupReadOnlyEchoFields` in `mgmt_group_body_shape.hpp`, `kGroupIdOnly` in `mcp_server.cpp`); used for the call only |
| `RuleBodyRefusal` | struct of two `std::string_view` and an enum | the views point at `inline constexpr` literals with static storage |
| `guardian_rule_scope.{hpp,cpp}` `rule_scope_expr_resolvable` | function | parses into a local `Expression` (owns its strings); `durable_attribute_kinds` returns a vector of `string_view`s that alias the static `scope_kind_catalog()` and are used only inside the call; the `catch (...)` maps any exception to a refusal |
| `derive_rule_spec` new checks | value comparisons against `constexpr` arrays | no storage added; the refusal texts are literals |
| `audit_rid` in the REST and MCP create handlers | local `std::string` | a value copy of at most 256 bytes of the caller's id, passed by `const&` to the audit call, never stored |
| `build_agent_push` unarmable counter | `metrics->counter(...).increment()` | `metrics` is a borrowed, nullable `MetricsRegistry*` owned by the server; the counter reference does not outlive the statement |
| MCP central arguments/params checks (`mcp_server.cpp`) | branches in the existing dispatch | no new resource |
| `server.cpp` metric pre-seeding | calls on the server-owned `metrics_` | no new resource |
| `guardian::serialize_push_bounded` | free function | borrows the caller's `const GuaranteedStatePush&` and a nullable `MetricsRegistry*` for the call; returns an owned `std::optional<std::string>` (value); the histogram and counter references do not outlive the statement |
| `GuardianReconcileFlow::oversize_reported_` + `oversize_mu_` | member `std::unordered_map<std::string, uint64_t>` guarded by a `std::mutex` | owned by the flow; every access under `std::lock_guard`; bounded at 10000 agents: at the cap, entries of an earlier generation are erased, and if the map is still full the agent is counted but not logged or audited; destroyed with the flow, no thread or callback holds it past a call |
| `push_budget_refusal` (`guaranteed_state_store.cpp`) | local function over the `PGconn*` of the lease the caller already holds | borrows the connection for one SELECT; the `PgResult` is an RAII value; no connection is acquired or kept |
| Decommission carry-forward `PQcmdTuples` read (`rbac_store.cpp`) | borrowed `const char*` into the `PgResult` | read before the result is destroyed, within the same scope, never stored |
| `update_group` / `update_rule` `expected` parameter | `const T*`, nullable | borrowed for the call; every production caller passes a copy of the row it read, pinned by a lexical test |

## Test code

| Item | Kind | Ownership and lifetime |
|---|---|---|
| new Catch2 cases (pure, REST, MCP, push builder, dashboard route) | cases over literals, `TestRouteSink`, `McpTestServer`, `PgPool` from `YUZU_REQUIRE_PG_DB_TPL` | database, store and server fixtures are stack objects destroyed at case end; no temp path of their own, no thread, no network; names follow the existing helpers |
| `pg::PgConn{PQconnectdb(...)}` and `pg::PgResult` in tests (`test_rbac_store.cpp`, `test_rest_guaranteed_state.cpp`, `test_mcp_server.cpp`, `test_rest_mgmt_group_audit_first.cpp`) | existing move-only RAII owners | each lives in the test's scope, closes at the end of the block; connect to the per-case template-clone database only |
| `CREATE CONSTRAINT TRIGGER` and its function in `test_rbac_store.cpp` (seed-grant COMMIT-failure case) | rows in the per-case fixture database | created and dropped inside the case; the database itself is dropped by the template-clone fixture |
| `std::ifstream` of `pg_raii.hpp` in `test_pg_raii.cpp` | RAII stream | scoped to the case; path built from the injected `YUZU_SERVER_SRC_DIR`, read only |

## Fix rounds after the build commits (adversarial review, governance round 2)

Still no fd, HANDLE, SOCKET, `FILE*`, SQLite object, OpenSSL object, BCrypt handle, allocated C string, mapped library,
temp path, subprocess, thread, detached work, raw cast or manual cleanup. Every owner below is a value type or an
existing RAII guard.

| Item | Kind | Ownership and lifetime |
|---|---|---|
| `guardian_rule_error.hpp` (`guardian_rule_error_is_store_fault`, the token constants) | header-only `constexpr` function over `std::array<std::string_view, N>` of string literals | static storage; the message argument is borrowed for the call |
| `GuaranteedStateRuleRow::row_token` and the `xmin::text = $28` compare in `update_rule` | `std::string` member, a bound text parameter | a value copy of the row's `xmin` text read with the row; no storage outside the row |
| `update_rule` / `create_rule` / `delete_rule` transactions (`BEGIN`, `pg::PgTxn txn(conn)`, `txn.commit()`) | the existing RAII guard over the `PGconn*` of the pooled lease the function already holds | the guard is declared right after a successful `BEGIN` and rolls back in its destructor on every early return (a refusal, a conflict, a failed statement, a failed bump); `commit()` is checked and a failure is a store fault; the lease is released after the commit and before `notify_rule_mutation()`, as before |
| `bump_policy_generation_in_txn` (anonymous namespace) | function over the lease's `PGconn*` | one `UPDATE ... RETURNING` whose `pg::PgResult` is an RAII value; borrows the connection for the call; fails the surrounding transaction by returning `false` |
| `store_fault(prefix, cause)` | function returning an owned `std::string` | logs through `::yuzu::log_key_token` and returns a value; borrows `cause` for the call |
| `push_budget_refusal` (three-column probe, `bool_or`) | local function over the held lease's `PGconn*` | one SELECT; the `PgResult` is an RAII value; `PQgetvalue` pointers are read before the result is destroyed |
| `guardian::push_bytes_buckets()` | function returning a `const std::vector<double>&` to a function-local `static const` | initialised once under the C++ static-initialisation guarantee, never mutated, alive to process exit; the registry copies the bounds it needs |
| `GuardianReconcileFlow::oversize_reported_` update (`find`, `erase_if`, `emplace`) | the existing map under `oversize_mu_` | every access under `std::lock_guard`; the lambda in `erase_if` captures `fresh_generation` by reference for the call only; bounded at `kOversizeReportedMax` by erasing entries of earlier generations |
| `update_group` compare-and-set parameters (`update_sql`, `kUpdateSql`, `params.emplace_back`) | local `std::string` and a vector of optional strings | value copies of the row the caller read; destroyed at function exit |
| `RuleSpecResult` reset in `derive_rule_spec` | assignment of a value-initialised aggregate | owns its strings; no resource |
| `RbacStore` seed-time `PgResult del` and the `PQerrorMessage` logs folded through `pg::query_failure_detail` | existing RAII result; a borrowed `const char*` formatted into the log line | read before the result is destroyed; nothing stored |
| `serialize_push_bounded` call sites in `server.cpp` and the reconcile flow | `std::optional<std::string>` payload, a `size_t` counter | the payload is an owned value moved into the command; `oversize_skipped` is a local counter |
| dashboard, REST and MCP handler edits (audit rows, 503 answers, delete classification) | branches over existing request/response objects | no new resource |
| new test cases (`test_guaranteed_state_store.cpp`, `test_guardian_routes.cpp`) and `yuzu-alerts.test.yml` cases | Catch2 cases over a per-case template-clone database and `PgPool`; promtool input series | the fixture database is dropped at case end; no temp path or file is created |

## Triage fix batch (commit 3f3826d8f7)

Still no fd, HANDLE, SOCKET, `FILE*`, SQLite object, OpenSSL object, BCrypt handle, allocated C string, mapped library,
temp path, subprocess, thread, detached work, raw cast or manual cleanup.

| Item | Kind | Ownership and lifetime |
|---|---|---|
| `guardian::StoredRuleStrings` (`guardian_rule_body_shape.hpp`) and its use in `check_rule_body` | aggregate of five `std::string_view` members, passed by const pointer | borrows the strings of the `GuaranteedStateRuleRow` the REST and MCP update handlers already hold (`existing_rule`); declared in the same scope as the call and not stored past it |
| `guardian::capped_audit_target` | function returning an owned `std::string` | copies at most 256 bytes of the borrowed `string_view` argument, for the call |
| `RuleBodyRefusal::remediation()` | member function returning an owned `std::string` | built from the literal `field` view and string literals; nothing retained |
| `DeferredRefusal` and `deferred_refusals` in the MCP `update_management_group` handler | local struct (a literal `string_view`, an owned `std::string`, a `bool`) in a local `std::vector` | lives for the one handler call; the `string_view` members point at string literals |
| REST group PUT: `existing` comparisons in three bound checks | comparisons of `std::string` values already in scope | no new object |
| new test cases (`test_guardian_rule_body_shape.cpp`, `test_guaranteed_state_store.cpp`, `test_guardian_push_builder.cpp`, `test_rest_guaranteed_state.cpp`, `test_rest_mgmt_group_audit_first.cpp`) and the promtool cases | Catch2 cases over a per-case template-clone database and `PgPool`, local strings; promtool input series | the fixture database is dropped at case end; no temp path of their own |

## Gate 8 round 4 fix batch (commit 4b4f75a274)

No fd, HANDLE, SOCKET, `FILE*`, SQLite object, OpenSSL object, BCrypt handle, allocated C string, mapped library,
temp path, subprocess, thread, detached work, raw cast or manual cleanup.

| Item | Kind | Ownership and lifetime |
|---|---|---|
| `audit_rule_id` in the MCP `get_guardian_rule`, `update_guardian_rule` and `delete_guardian_rule` branches (`mcp_server.cpp`) | local `const std::string` | owned copy of `audit_token(capped_audit_target(rule_id))`, built once per call, used by value in the audit and denial calls of that branch |
| MCP `update_management_group` handler | reverted to the text of `c2a9484903` | the `DeferredRefusal` local struct and `deferred_refusals` vector from `3f3826d8f7` no longer exist |
| `RuleBodyRefusal::remediation()` condition | comparison of a `string_view` against a message constant | no new object |
| `nul_name` in `test_guardian_rule_body_shape.cpp` | local `const std::string` | named so the `StoredRuleStrings` view built from it does not dangle |
| binary search in the edge test (`test_guaranteed_state_store.cpp`) | integer locals | no resource |

## Nit batch (commit 372582ad84)

No fd, HANDLE, SOCKET, `FILE*`, SQLite object, OpenSSL object, BCrypt handle, allocated C string, mapped library,
temp path, subprocess, thread, detached work, raw cast or manual cleanup.

| Item | Kind | Ownership and lifetime |
|---|---|---|
| `spdlog::error` on a failed carry-forward `txn.commit()` (`rbac_store.cpp`) | log call | formats `PQerrorMessage(c)` of the connection the transaction holds, inside the scope that owns it |
| `std::string_view(target_id).substr(0, 256)` in `AuthRoutes::audit_log` | borrowed view passed to `audit_token`, which returns an owned `std::string` | the view covers the caller's `const std::string&` for the one log call |
| `static_assert` on `kGuardianPushMaxBytes` | compile-time check | no object |
| `update_sql_cstr` (`management_group_store.cpp`) | renamed local `const char*` | borrows `update_sql`, which outlives the `exec_params` call, as before |
| new tests (`test_guardian_routes.cpp`, `test_guardian_resilience_schema.cpp`, `test_mcp_server.cpp`) | Catch2 cases over locals and a per-case database | owned values; the MCP refusal table holds `std::string_view` of namespace-scope constants |

## Merge governance fixes (the commit after aa8205eddd)

No fd, HANDLE, SOCKET, `FILE*`, SQLite object, OpenSSL object, BCrypt handle, allocated C string, mapped library,
temp path, subprocess, thread, detached work, raw cast or manual cleanup. The C++ change is comment text, one OpenAPI
string literal (the `conflict` token added to a documented list), and three numeric floors in a test.

| Item | Kind | Ownership and lifetime |
|---|---|---|
| comments in `mcp_server.cpp` (`get_device_live`) | comment text | no object |
| `conflict` in the `management_group.update` OpenAPI text (`rest_api_v1.cpp`) | string literal content | static storage, as before; the segment stays under the 15,000-byte ceiling (both literal-segment gates pass) |
| floors in `test_rest_mgmt_group_roles_floor.cpp` | integer constants in a Catch2 case | no object |

## G8-ch-3 fix: REST Guardian rule success rows (the commit after 6c17be6e99)

No fd, HANDLE, SOCKET, `FILE*`, SQLite object, OpenSSL object, BCrypt handle, allocated C string, mapped library,
temp path, subprocess, thread, detached work, raw cast or manual cleanup.

| Item | Kind | Ownership and lifetime |
|---|---|---|
| `audit_persisted` (`const bool`) in the create, update and delete handlers (`rest_api_v1.cpp`) | local value | holds the result of `detail::emit_behavioral_audit`, which sets one response header on the handler's own `res` |
| `JObj created_body` / `updated_body` / `deleted_body` | local string builders | owned by the handler, consumed by `str()` into `res.set_content` before return |
| `[g8ch3]` test (`test_rest_guaranteed_state.cpp`) | Catch2 case over the per-case harness and database | owned values; `audit_succeeds` is reset with the harness |

## Scoped governance on 5a8a019a95: refusal and dashboard rows

No new resource. The C++ change replaces 25 bare `audit_fn(...)` and `audit_fn_(...)` statements
(18 REST rule create, update and delete refusal rows; 7 dashboard Guard create and baseline rows)
with `(void)detail::emit_behavioral_audit(...)`, which holds nothing across the call and sets one
response header on the handler's own `res` only on failure. No fd, thread, callback, allocation
owner or cleanup path is added or changed. The OpenAPI edit is string text only; its literal
segment stays under the MSVC literal cap.

## Merge adaptation `8b560aa714` and `43fbc4e628`: MCP update read, Settings fragment

No fd, HANDLE, SOCKET, `FILE*`, SQLite object, OpenSSL object, BCrypt handle, allocated C string, mapped library,
temp path, subprocess, thread, detached work, raw cast or manual cleanup is added or changed.

| Item | Kind | Ownership and lifetime |
|---|---|---|
| `existing` result of `get_group_checked` in `update_management_group` (`mcp_server.cpp`) | local `std::expected<std::optional<ManagementGroup>, std::string>` | owned value, moved into the handler's existing locals; the borrowed `const ManagementGroup&` bindings after it do not outlive it |
| `render_management_groups_fragment` list and counts (`settings_routes.cpp`) | local `std::optional` containers | owned values, consumed before return |
| two degrade tests (`test_mcp_server.cpp`, `test_settings_routes_management_groups.cpp`) holding every pool lease | Catch2 cases | the leases are the existing `hold_all_leases` RAII holder, released at scope end before the pool is destroyed; the test database is the per-case template database |
| the dex perf-live test adaptation (`8b560aa714`) | test text | no object |

## Group-read hardening `1a7e9b6248`

No new resource of the listed kinds. Every C++ owner added is a value type or an existing RAII owner.

| Item | Kind | Ownership and lifetime |
|---|---|---|
| `list_groups_checked()` / `count_members_by_group_checked()` results in the REST list, MCP list, Settings fragment and `render_scope_list` | local `std::optional` containers | owned values, consumed before return |
| `mgmt_write_failed` lambda in `rest_api_v1.cpp` (moved above the list route) | lambda capturing `this` by reference as before | lives for the registration call; unchanged capture set plus the one reference the list route now takes |
| two boot root probes (`server.cpp`) | `get_group_checked` result | owned local, consumed in the same statement block |
| four new tests (REST, MCP, dashboard scope list, Settings counts) | Catch2 cases dropping a table through a second connection or holding every lease | the second connection and the lease holder are existing RAII owners released at scope end |

## Picker refactor `a1cd2f68e4`

No new resource of the listed kinds.

| Item | Kind | Ownership and lifetime |
|---|---|---|
| `GroupListFn`, `GroupsFn`, `GroupMembersFn` now return `std::optional<std::vector<...>>` (`dex_routes.hpp`, `preflight_routes.hpp`, `verify_routes.hpp`) | `std::function` aliases | the optional is returned by value; the four lambdas in `server.cpp` capture the same borrowed store reference as before |
| `resolve_targets` returns `std::optional<std::vector<DeviceRow>>` | owned value | consumed by the run handler before it dispatches |
| new `groups_unreadable` flags | `bool` | no object |
| tests (`test_preflight_routes.cpp`, `test_verify_routes.cpp`, two DEX UI tests) | Catch2 cases | per-case database and harness; a `bool` toggle on the harness, reset with it |

## Baseline refusal rows and docs `2e0e7fbcba` (and the follow-up rename)

No new resource. Eight bare `audit_fn_(...)` statements in `guardian_routes.cpp` become
`(void)detail::emit_behavioral_audit(...)`, which holds nothing across the call and sets one response header on the
handler's own `res` on failure. The local in `delete_baseline_action` is renamed `outcome_detail` (a value
`std::string`). The rest is comments, test titles, documentation and a changelog fragment.
