# Resource Ledger: REST and MCP twins of the DEX per-device perf and procperf reads

Range: `2c7adeb7b5..HEAD` (branch `feat/dex-device-perf-twins`)

Recorded by: Claude (orchestrator); ownership statements independently proved by cpp-safety at Gate 3 and Gate 8.

## Summary

This diff introduces **no thread, subprocess, socket, `FILE*`, `sqlite3*`, OpenSSL object, BCrypt handle,
mapped library, file descriptor or temp path**. It adds two REST route handlers and two MCP tool branches that
each run synchronously inside one request, one move-only call-local lease, three pure parsing and JSON
functions, and one counter family. Every new resource is request-scoped or a borrowed pointer.

## Table 1: new owned state

| Resource | Type | Owner | Scope | Notes |
|---|---|---|---|---|
| Live-read admission lease | `StreamBudget::Lease` (move-only) | the handler frame | one request | Acquired once per call before the fail-closed `requested` audit row; released by RAII on every exit, including the exception path (declared before the REST `try`). Counted in `yuzu_server_live_in_flight` through `LiveGaugeMirror`. |
| `LiveGaugeMirror` | non-copyable RAII publisher holding borrowed pointers | the handler frame | one request | Declared before the lease, so on unwind the lease is destroyed first, then the mirror publishes the gauge without it. Its destructor swallows exceptions. |
| `OutcomeRecorder` | RAII counter increment holding references to the handler's `outcome` and the read name | the handler frame | one request | Records exactly one `yuzu_server_dex_device_read_requests_total{surface,read,outcome}` increment on every exit; its destructor swallows exceptions. `answer_threw` sets `outcome = kInternal` first, so a throw anywhere after still counts as `internal`. |
| `yuzu_server_dex_device_read_requests_total` | counter family, 136 pre-seeded series (2 surfaces x 2 reads x 34 outcomes) | the metrics registry | server lifetime | No new label value: `kAllLiveOutcomes` (34, `static_assert`-pinned) already holds `internal` and `bad_device_id`. |
| Parse state | `DexPerfParse` / `DexProcPerfParse` value types, `std::vector` rows, `std::string` text | the caller's stack | one request | Rows are capped (200 / 100), lines over 4096 bytes are skipped before any split, `split_pipe` builds `string_view`s (no per-cell string), parsing stops after 10,000 skipped lines. Output is bounded by the 4 MiB REST refusal and the 1 MiB MCP cut. |

## Table 2: borrowed state (non-owning, outlives the handlers)

| Resource | Borrowed by | Ownership proof |
|---|---|---|
| `response_store`, `forensics_plugins`, `stream_budget`, `metrics_registry` (raw pointers) | the REST closure (captured by value) and the MCP `build_handler` closure (`[=]` parameter copies) | `ServerImpl` joins the listener before these members are destroyed, so a handler never outlives them. |
| `draining_fn` | the REST closure holds a by-value `std::function` COPY (its body borrows `ServerImpl`'s `this`); the MCP twin does NOT copy it | `set_draining_fn` runs before `register_routes` (`server.cpp`), so the copy is not empty. The MCP twin reads `draining_fn_`, `scoped_gate_fn_`, `forensics_plugins_` and `tool_deps_.audit_as_session_fn` through the borrowed `McpServer` `this`, which outlives its request handlers. |

## Table 3: pre-existing resources this diff touches without changing ownership

| Resource | Owner | This diff's interaction |
|---|---|---|
| `kLiveRead` admission budget (2 per principal, 4 server-wide) | `StreamBudget` | Two more readers lease from the same instance; no parallel counter. |
| `ResponseStore` stored `echo`/`sql` row and result | the response store | Written and read through the existing store seam with `ResponseQuery{.agent_id}`; retained for the existing 90-day default. |
| audit sink | `try_persist_audit` kernel | One `requested` row (fail-closed on REST and MCP) and at most one `failure` row per call; a throwing sink is caught and flagged. |

## Tests

Test code adds Catch2 locals and the shared harness stubs (`store_live_answer`, `QuickPoll`, `LivePollSeamGuard`). No real file, process, socket or temp path is opened beyond the Postgres test-database macros. The only `steady_clock` use is an elapsed-time bound on two parser-amplification cases.
