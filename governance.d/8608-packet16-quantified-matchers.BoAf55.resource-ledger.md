# Packet 1.6 — evidence inventory, Resource Ledger, run record (recorded 2026-12-04)

## Resource Ledger (C++) — cumulative for 93bc3c4e5b..17484880de
Pass 1 (93bc3c4e5b..5dc44af360), from /private/tmp/gov-p16/gate1.md, confirmed by cpp-safety (Gate 3, no floor,
ASan/UBSan clean, 15 cases):
- No new fd/HANDLE/SOCKET/FILE*/sqlite3*/OpenSSL/BCrypt/subprocess/thread/temp path.
- `sqlite3_stmt` in `EchoDatabase::execute_user_query`: unchanged RAII owner; only `QueryResult::truncated` added.
- `QuantifiedMatcher::matcher_`: borrowed `const nlohmann::json&` into heap-owned `ParsedMatcher::matcher_`;
  `Predicate::values` are `string_view`s into that json; released when `ParsedMatcher::quantified_` (unique_ptr)
  is destroyed; correct only while ParsedMatcher stays non-copyable/non-movable (SAFE-1 LOW open).
- PG result pages in `quantified_result_set_members`: owned per page by `query_by_execution`'s return value;
  per-agent `std::string` output bounded at 2 MiB + one frame.
- server.cpp: stop-flag read only; no callback/thread.
Pass 2 (5dc44af360..f6db4b2f15), cpp-safety Gate 8: no new resources; `set_result_status` on the plugin
thread; dropped write still downgrades OK; ASan/UBSan 504 cases clean (/private/tmp/gov-p16/gate8/cpp-safety).
Pass 3 (f6db4b2f15..17484880de), recorder's Gate 1 (/private/tmp/gov-p16-final/gate1-delta.md): no production
resource change; test-only `std::format` strings, `YuzuParam` borrowing `sql.c_str()` for the duration of
`d.run`, existing `dir_guard` TempDir and `raw_sql` helper; compile-time static_asserts. cpp-safety pass-3
confirmation: see /private/tmp/gov-p16-final/roles/cpp-safety/report.md (pending at time of writing).

## Author-supplied test evidence — /Users/nathan/Yuzu/.cache/instructions-ladder/evidence/8608
Not reproduced by governance unless stated. sha256 prefix, file mtime, internal timestamp:
| file | sha256[:16] | mtime | internal ts | content |
|---|---|---|---|---|
| echo-sql-17484880de.xml/.log | dbc8b58e95a227e6 / e23a74aecfa0069c | 18:09:03 | 17:21:52Z | native_echo_status 25 assertions, 1 case, pass |
| macos-matcher-17484880de.xml | b693dc25429d61c3 | 18:09:03 | 18:09:03Z | matcher-tests 1104 pass |
| pg-store-17484880de.xml | ad410432c50b1f3a | 18:09:03 | 18:08:27Z | pg-store-tests 985 pass |
| pg-projection-17484880de.cpp | e0495479e5a0dcfb | 18:09:03 | — | standalone driver (NOT a checked-in test) |
| macos-matcher-f6db4b2f15.xml | 78205d603ca0c85d | 17:11:03 | — | f6db head matcher run |
| native-echo-status-f6db4b2f15.{cpp,xml} | 843e01ebd6b7ce0f / 7471fd13c6669725 | 17:18:01 | — | standalone native echo driver |
| pg-projection-{d4a71bb2f0,f6db4b2f15}.* | see dir | 16:42–17:11 | — | standalone reducer drivers |
| governance-{5dc44af360,f6db4b2f15}.txt | a2c7863d2aacc3f6 / 8cd71d02ae726161 | — | — | byte-identical to .cache/reviews/packet16-*.txt |

Facts that limit this evidence:
1. `17484880de` was committed 18:08:55Z. The echo-sql run's internal timestamp (17:21:52Z) precedes the commit by
   47 min and pg-store (18:08:27Z) by 28 s, so both ran on an uncommitted tree; that the tested tree equals
   17484880de is not shown by any recorded hash.
2. `~/.local/share/yuzu/test-runs.db` (read-only query): 0 `test_runs`/`ci_runs` rows for commit_sha 17484880% or
   f6db4b2f%. No run is recorded through `/test`.
3. Which Catch2 cases "pg-store-tests 985" and "matcher-tests 1104" contain is not recorded beside the XML (no
   command line, binary hash or tree hash).
4. Execution of the checked-in REST/MCP route cases at HEAD: see QE pass-3 report (pending at time of writing).

To make this evidence recordable as closure evidence: the command line, binary sha256 and `git rev-parse HEAD` +
`git status --porcelain` captured at run time, or a `/test` run at 17484880de recorded in test-runs.db.

## Run record (no repo ledger written)
- Review run ledger: /private/tmp/gov-p16-final/ledger/8608-packet16-quantified-matchers.BoAf55.jsonl (scratch;
  YUZU_GOV_LOG_DIR-style run). Not committed — the repo is read-only for this run; COMP-4 therefore stays open.
- Generator: /private/tmp/gov-p16-final/tools/build_ledger.py. Known recorder defect: it stamped `recorded_at`
  synthetically (+1 s per row from start), up to ~80 s ahead of wall-clock; rows are in intended order but their
  `recorded_at` is not the true write instant. Disclosed in the UP-1 correction row.

## Pass 6 — fill-pass Gate 8 (947bad1d2d..8641ed3349; runtime c204258208) — PROPOSED APPEND

Supersedes, for this range, the earlier lines "No new fd/HANDLE/SOCKET/FILE*/sqlite3*/OpenSSL/BCrypt/subprocess/thread/temp path."
and "server.cpp: stop-flag read only; no callback/thread." (those lines stay as history; do not edit them).
Verified by cpp-safety (/private/tmp/gov-p16-fillpass/roles/cpp-safety/report.md, TSan probe clean) and security-guardian
(/private/tmp/gov-p16-fillpass/roles/security-guardian/report.md item 6). Closes G8F-LEDGER-1 once appended.

| resource | owner | acquire | release | transfer | failure cleanup |
|---|---|---|---|---|---|
| fill worker thread (`std::async(std::launch::async)`) | `std::future<void> ResultSetFillPass::active_` (move-only, never moved), a local of the `result_set_maint_thread_` lambda (server.cpp:21051@c204258208) | `poll()` (result_set_members.hpp:77-92) when no pass is in flight or the previous one is ready, and `fetch()` returned a non-empty list | `active_.get()` on the next idle poll, or `~future` (blocks until the worker finishes) at lambda exit | none | `std::system_error` from `std::async` or a throw from `fetch()`: `active_` stays invalid, logged by the poll-site catch (server.cpp:21115) or the tick's `catch (...)` (21564); a worker exception is stored and rethrown by `get()` into the same handlers, after which `active_` is invalid and the next idle tick relaunches |
| worker callback context | the worker lambda: `this` borrowed, `now` by value, `std::vector<PendingSet>` moved into the async shared state | launch | worker return | vector moved once | n/a |
| borrowed members | `ServerImpl` | — | — | — | `stop()` sets `stop_requested_` (12358), joins `result_set_maint_thread_` (12584, which first runs `~future`) before `execution_tracker_` (12826), `result_set_store_` (13071), `response_store_` (13088), `pg_pool_` (13679) are reset; `~ServerImpl` calls `stop()` (10049); `metrics_` and the Forensics plugin set are members outliving `stop()` |
| shared state touched by worker and maintenance thread | function-local `static RefusalLogThrottle` (internally mutexed; one worker at a time, ordered by `wait_for` ready → `get()` → next launch); `ResultSetStore` (holds `PgPool&` + constructor-set `open_`); `MetricsRegistry` (mutexed); `stop_requested_` (atomic, acquire) | — | — | — | worker-vs-`gc_sweep`/pin/delete/peer-replica races resolve through the `status='pending'` guards on `materialize` (result_set_store.cpp:1069-1095) and `mark_failed` (1159-1161) |
| PostgreSQL connections | `PgPool`, one lease per query | each `query_by_execution` attempt / store call | lease scope end | none | an attempt that fails returns no partial rows (`std::optional<std::vector<StoredResponse>>`); same `const ResponseQuery` keyset cursor on every attempt |

No new fd/HANDLE/SOCKET/FILE*/sqlite3*/OpenSSL/BCrypt/subprocess/temp path; no manual cleanup.
Sanitizer coverage owed: TSan over a busy fill plus `stop()` inside the server (G8F-TEST-1).

Combined b3f97c6724 (not in this range): same owner; the worker also borrows the maintenance-lambda locals
`pending_cursor` and `pending_end` by reference, which is safe only because they are declared before `fill_pass`
(server.cpp:21255-21256@b3f97c6724) and so are destroyed after the join; that ordering needs a comment (G8F-COMB-1).

External evidence files referenced by fill-pass-validation.md, hashed by this run (G8F-EVID-1 asks for these in the repo):
    2a1c05ca5daf6bb4977432cc1b642aacd932faad1c0c34f43559b14a19ac952d  /Users/nathan/Yuzu/.cache/instructions-ladder/evidence/8608/fill-pass-c204258208.cpp
    05e6d28b6d07ff8c245eb9ebdef97ac5b6b379905d3e384f3ac34861b7055b8a  /Users/nathan/Yuzu/.cache/instructions-ladder/evidence/8608/fill-pass-c204258208.log
    c2bc57b83e9acaabd086a4eee4e2726fa564c3ef5079b90720482b734f381dce  /Users/nathan/Yuzu/.cache/instructions-ladder/evidence/8608/fill-pass-c204258208.xml

## D73 response provenance, through 2abb3f0390

- `CommandContextImpl::response_frames` owns the execution UUID and ordinal. The plugin run creates the UUID with the same platform RNG as the agent identity store. Output flushes increment the ordinal under the output buffer mutex. The plugin command thread reads the final count after execute and flush complete. The encoded terminal stored for replay owns its own copy.
- Each `StoredResponse` owns its attempt string and value-typed evidence. Ingest holds the existing bounded PostgreSQL lease for store or finalize. The terminal marker index is scoped to instruction, device, execution and attempt. Response TTL removes the marker or data row together with its provenance. Resource ownership of the gRPC streams is unchanged.
- The quantified reader holds one bounded PostgreSQL page and one device's attempts. It groups by instruction and attempt inside the device, then by ordinal. Unique output bytes and assembly separators share the 2 MiB device budget. Identical ordinal retransmissions incur no extra retained output. An additional set records repaired positions and prevents replay of a repaired ordinal from contributing a witness. Container entries are bounded by the existing maximum stored frames read per set. The temporary reconstructed answer lives for one evaluation. Device boundaries release the preceding attempt maps.
- The gateway normalizer copies four scalar fields through its existing response envelope. Its wire codecs own the decoded values. The change adds no gateway process, listener, session, queue or retained remote capability.
