# Resource Ledger: nine more live inventory kinds on REST and MCP (#2146, C1)

Range: `251dba0551..bf858f6e5e` (original change) and `bf858f6e5e..1c181db1e9` (Gate 8 fix rounds), branch `feat/device-live-22-kinds`

Recorded by: Claude Sonnet 5.5 (orchestrator), verified by cpp-safety on the fix diffs

## Summary

This diff introduces **no fd, HANDLE, SOCKET, `FILE*`, `sqlite3*`, `sqlite3_stmt*`, OpenSSL or BCrypt object,
allocated C string, mapped library, temp path, subprocess, callback context, lock or thread.** All new C++ is
value-type data (`std::string`, `std::vector`, `std::optional`), `constexpr` or function-local-static tables
(thread-safe initialisation) and pure functions on the request thread. No manual cleanup is added and no
exception to the ownership rules is claimed, so there is no `adjudicated_by` for this ledger.

## Table 1: new owned state

| Resource | Type | Owner | Scope | Notes |
|---|---|---|---|---|
| Kind table rows (`slow`, `escaped_rows`, `empty_is_normal`, `status_rows`, `mcp_max_rows`) | function-local `static` table in `live_model.cpp` | the process | process lifetime, read-only after thread-safe initialisation | Never mutated. The retry class (`slow`) is read from this table, so there is no second hand-typed list. |
| Parse and projection results | `LiveGenericRows`, notes, `nlohmann::ordered_json` | the request handler stack frame | one request | Bounded by the existing caps (4 MiB output cap, `kMaxLiveRows`, 1000 rows on MCP). |
| `LiveRowsVerdict` and the `LivePollOutcome` result_status enum | plain values | the poll and the handler | one request | Returned by value. The `const StoredResponse*` inside `reduce_rows` is local and never escapes the call. |

## Table 2: borrowed views

| View | Source | Why it cannot dangle |
|---|---|---|
| `utf8_clamp_prefix` result | a `std::string_view` into the device line | consumed in the same full expression by `utf8_clean_clamp`, which returns an owning `std::string` |
| `kind_is_slow(std::string_view)` | the caller's kind string | compared against literal tokens and returns a `bool`; nothing is stored |

## Memory bound

The generic row split stops at `columns + 1` cells and reserves exactly that many, so retention is at most
20000 rows (`kMaxLiveRows`) times about 312 bytes (the widest kind) plus cell text bounded by the 4 MiB output
cap. A pipe-only 4 MiB line, which previously retained about 128 MiB of cells (finding CS-1), is pinned by a test
in `test_live_model.cpp`.

## Exceptions and cleanup

None. No manual cleanup was added, and no manual-cleanup exception is claimed.

## Tests

Catch2 locals and table-driven cases only. No real file, process, socket, thread or database is opened by the new
unit tests.

## Sanitizer coverage

No coverage is needed beyond the existing nightly ASan: the code is value-type string and vector manipulation
with no lifetime or threading surface.
