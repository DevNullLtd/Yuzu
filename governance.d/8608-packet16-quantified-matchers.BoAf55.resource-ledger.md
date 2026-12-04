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
