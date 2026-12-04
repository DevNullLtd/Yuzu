# Resource Ledger: the remaining live device read kinds, process_tree and the service-token ceiling (#2146, C2)

Range: `ddfc03f40f..34ee219772` (original change) and `34ee219772..7aa0116a6c` (Gate 8 fix rounds), branch `feat/device-live-remaining-kinds`

Recorded by: Claude Sonnet 5.5 (orchestrator), verified against the cpp-safety findings of Gates 3 and 8

## Summary

This diff introduces **no fd, HANDLE, SOCKET, `FILE*`, `sqlite3*`, `sqlite3_stmt*`, OpenSSL or BCrypt object,
allocated C string, mapped library, temp path or thread** in production code. New production C++ is value-type data
(`std::string`, `std::vector`, `std::optional`, `nlohmann::json`), `constexpr` or function-local-static tables, pure
functions on the request thread, one stored `std::function`, and per-request stack items. One unit test forks a child
process (item 2 below). No manual cleanup is added and no exception to the ownership rules is claimed, so there is no
`adjudicated_by` for this ledger.

## Table 1: new owned state

| Resource | Type | Owner | Scope | Notes |
|---|---|---|---|---|
| `live::ServiceCeilingFn` | `std::function` (a copyable value; the lambda captures `ServerImpl* this`, non-owning) | `server.cpp` binds it once at the REST live route (`set_service_ceiling_fn`), the MCP server and `DeviceRoutes` (the dashboard cards); each holds its own copy | set once before `register_routes`, read-only afterwards; destroyed with `rest_api_v1_`, `mcp_server_` and `device_routes_` | Invoked per request with `const&` arguments. The `httplib::Request`, `httplib::Response` and `Session` are borrowed for the call only. **Unset means a service-scoped session is refused** (the fail-closed arm; a REST handler with no authenticator answers 500). Teardown is protected by the `stop()` contract: `web_server_->stop()` joins before any member is destroyed, the same contract as `scoped_gate_fn`; `rest_api_v1_`, `mcp_server_` and `device_routes_` are declared after `auth_routes_`, so they destroy first. No thread is started. |
| Kind table rows (`slow`, `escaped_rows`, `empty_is_normal`, `no_output_is_normal`, `status_rows`, `mcp_max_rows`, the absorb parameters) | function-local `static` table in `live_model.cpp` | the process | process lifetime, read-only after thread-safe initialisation | Never mutated. `kind_grant_pairs` is one shared table pinned to the capability catalogue, so there is no second hand-typed list of pairs. |
| `lookup_device` result | `std::expected<std::optional<DeviceDetail>, DeviceReadError>` returned by value | the REST and MCP handler stack frame | one request | `device_os` is a `std::string` copy of the registry's OS; nothing views into the returned detail. |

## Table 2: per-request stack items and borrowed views

| Item | Source | Why it cannot dangle or leak |
|---|---|---|
| `LiveRenderContext` (a value) with `agent_os` as a `std::string_view` | a handler-local `std::string device_os` | the handler's string outlives the synchronous render, and the context is never stored; `render_generic` copies the OS into a `std::string` |
| `LiveConnectionsPlan::skip_reason` | `std::string_view` over static string literals | literals have static storage |
| `LiveCeilingDecision::secondary_omit` | `std::string_view` over `to_token` static literals | copied to a `std::string` before REST or audit use |
| `ProcessTreeWalkStats` | a value | returned by value |
| the dashboard `ceiling_probe` `httplib::Response` | a stack local | never written to the real response |
| `refuse_ceiling` lambda, `std::array<size_t,4> counters_before` | stack | scope-bound |
| two `store_reader` closures (live_read_poll.cpp) | capture `&store` and `&tier` by reference and `command_id` by value | passed as temporaries to `poll_live_pair(const LiveRowsFn&...)` and destroyed at the end of that full expression; `tier` is a local of the enclosing overload that outlives the call; nothing stores them |
| `should_stop`, `sleep_fn`, `now_fn` seams | passed by const reference for the duration of the call | not stored; `stream_budget` outlives requests by the existing drain contract |

The `StreamBudget` `kLiveRead` lease (`StreamBudget::Lease`, move-only, owned by value in `LiveAdmission`) and
`LiveGaugeMirror` (non-owning, declared before the lease so the lease is returned first) are **unchanged in ownership**.
The lease is taken after the first ceiling decision and released by RAII on every exit; the second command takes no
second lease (one lease, one deadline, one loop). The Gate 8 fix rounds added assertions that the lease and gauge are
returned on the new early exits.

## Item 2: a forked child in a unit test

`tests/unit/server/test_live_model.cpp` forks a child for an `RLIMIT_AS` address-space test. The parent calls `waitpid`
exactly once; the child ends only through `_exit` (exit codes 3, 2, 1, 0), never runs Catch2 and never returns into the
test runner. The test is `__linux__` only, excluded under ASan and TSan, lowers only the soft limit, and skips when the
hard limit is lower than the soft limit it needs. No fd, file or thread is opened by the child.

## Memory bounds

Estimates, **UNVERIFIED (not measured)**: about 60 to 100 MiB per read, under 400 MiB across the 4 held slots.

- `process_tree` render clamps: address 64, name 1024, sha 128, path 4096 bytes; an 8 MiB `kLiveTreeMaxBodyBytes` bound on
  the rendered processes list (a cut list is truncated, so REST refuses it and MCP flags it).
- `pipe_fields(l, 6)` and `pipe_fields(l, 7)` in the two tree parsers; a pid's connections are attached once, to the
  first node of that pid, and at most 16 per node; the secondary read is capped at 1 MiB.
- `order_process_tree` expands a pid's child list once, so the stack is bounded by the node count (previously
  quadratic in duplicate pids, finding CS-F1).
- Capture-status side maps stop growing at the row bound.

## Exceptions and cleanup

None. No manual cleanup was added, and no manual-cleanup exception is claimed. The second dispatch's exception is caught
and logged once with a role marker; it never escapes the handler.

## Tests

Catch2 locals and table-driven cases, the real `AuthRoutes` and `RbacStore` for the ceiling on both surfaces, and one
forked child (item 2). Wall time is not used: the pair grace and deadline run on an injected clock and sleep.

## Sanitizer coverage

- ASan + UBSan through the existing nightly job: the renderer, the `string_view` copies and the handler paths. **The new
  renderer was NOT run under ASan before this change: that is UNVERIFIED until the nightly run** (recorded as the
  accepted residual G8-CS-ASAN in the run ledger). UBSan also covers the unsigned and narrowing conversions in the pid
  parsers.
- TSan: not needed. The ceiling function is written once before serving and read-only afterwards; the one new relaxed
  atomic (`live_pair_grace_ms`) is read once per request.
