# Resource Ledger: PR-SG-5 strict inputs (management groups, Guardian rules, MCP arguments)

Range reviewed: `62d8ca8915..88b6bdb673` on `fix/sg5-strict-management-group-and-guardian-args` (14 build commits plus
five governance fix-round commits, 19 in all, the last being the dashboard edit-name carve-out, a one-line comparison). Companion to the `8952-sg5-strict-args.FLUYDL.jsonl` fragment.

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
| `GuardianReconcileFlow::oversize_reported_` + `oversize_mu_` | member `std::unordered_map<std::string, uint64_t>` guarded by a `std::mutex` | owned by the flow; every access under `std::lock_guard`; bounded: cleared when it reaches 10000 agents; destroyed with the flow, no thread or callback holds it past a call |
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
