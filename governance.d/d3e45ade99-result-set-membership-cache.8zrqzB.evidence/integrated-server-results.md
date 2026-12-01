# Packet 1.2 integration test results

The first three sections record November suites at their named revisions. The dated December sections record subsequent focused runs and the source revisions or files each run verified.


## 580a0b8ba7

Big Tam Meson server entries on 2026-11-22. SHA-256 of the original JSON-lines report: `2697ae5db0ac51fe0ec7f7338ced4f3599423464eeb05c00e5e1db64ca4d63ca`.

- clock: All tests passed (40 assertions in 1 test case). SHA-256 `324c2f5354ab09217d467b8a8832119e11f8959883eaab415c48815a0ae0f777`.
- store: All tests passed (1497 assertions in 58 test cases). SHA-256 `a84c618c32ff7d70aa7d6f6708608e60e419271f0bcc4d6885ea0363843d2448`.

| Meson entry | Result | Seconds |
|---|---|---:|
| server+server-pg - yuzu:server pg unit tests shard E | OK | 110.43 |
| server+server-pg - yuzu:server pg unit tests shard A | OK | 134.28 |
| server+server-pg - yuzu:server pg unit tests shard I | OK | 171.42 |
| server+server-pg - yuzu:server pg unit tests shard F | OK | 190.10 |
| server+server-pg - yuzu:server pg unit tests shard O | OK | 51.55 |
| server+server-pg - yuzu:server pg unit tests shard G | OK | 92.12 |
| server+server-pg - yuzu:server pg unit tests shard D | OK | 146.52 |
| server+server-pg - yuzu:server pg unit tests shard L | OK | 67.55 |
| server+server-pg - yuzu:server pg unit tests shard B | OK | 94.41 |
| server+server-pg - yuzu:server pg unit tests shard H | OK | 132.95 |
| server+server-pg - yuzu:server pg unit tests shard M | OK | 114.23 |
| server+server-pg - yuzu:server pg unit tests shard K | OK | 53.29 |
| server+server-pg - yuzu:server pg unit tests shard N | OK | 89.65 |
| server+server-nonpg - yuzu:server unit tests shard C | OK | 41.98 |
| server+server-nonpg - yuzu:server unit tests shard D | OK | 13.07 |
| server+server-checks - yuzu:drogon build canary | OK | 0.01 |
| server+server-nonpg - yuzu:server unit tests shard A | OK | 71.65 |
| server+server-pg-smoke - yuzu:server pg smoke | OK | 1.26 |
| server+server-checks - yuzu:server pg shard partition invariant | OK | 2.19 |
| server+server-checks - yuzu:dex link no presentation symbols | OK | 0.27 |
| server+server-checks - yuzu:mcp bridge teardown allocation budget | OK | 0.01 |
| server+server-checks - yuzu:guardian cache allocation-failure sweep | OK | 0.01 |
| server+docs - yuzu:shell bell script behaviour | SKIP | 0.02 |
| server+docs - yuzu:tokens page rotate behaviour | SKIP | 0.02 |
| server+docs - yuzu:echo timeline script behaviour | SKIP | 0.02 |
| server+docs - yuzu:mcp http adapter behaviour | SKIP | 0.12 |
| server+docs - yuzu:swagger page behaviour | SKIP | 0.03 |
| server+platform - yuzu:healthcheck CLI contract (#5906) | OK | 0.21 |
| server+server-nonpg - yuzu:server unit tests shard B | OK | 93.66 |
| server+server-pg - yuzu:server pg unit tests shard C | OK | 171.51 |
| server - yuzu:reregistration audit budget allocation failure | OK | 78.66 |

## 4c6b286b68

Big Tam Meson server entries on 2026-11-22. SHA-256 of the original JSON-lines report: `1abdd980886ea7abd781de68c4f23509c27ece434c1708bf805e872085a54aa9`.

- clock: All tests passed (74 assertions in 2 test cases). SHA-256 `d69f5bee3dd000c808f910cac18aaddd33b246c8f2d86dfcd832d3976bdfae05`.
- store: All tests passed (1531 assertions in 59 test cases). SHA-256 `c4da9f7ccbaefd9b8a5a5a352cc484fc49e81b9bd9a5a31e59d14053df640ffe`.

| Meson entry | Result | Seconds |
|---|---|---:|
| server+server-pg - yuzu:server pg unit tests shard E | OK | 128.44 |
| server+server-pg - yuzu:server pg unit tests shard A | OK | 161.05 |
| server+server-pg - yuzu:server pg unit tests shard I | OK | 205.14 |
| server+server-pg - yuzu:server pg unit tests shard F | OK | 216.47 |
| server+server-pg - yuzu:server pg unit tests shard O | OK | 69.47 |
| server+server-pg - yuzu:server pg unit tests shard G | OK | 118.67 |
| server+server-pg - yuzu:server pg unit tests shard D | OK | 174.12 |
| server+server-pg - yuzu:server pg unit tests shard L | OK | 89.53 |
| server+server-pg - yuzu:server pg unit tests shard H | OK | 149.05 |
| server+server-pg - yuzu:server pg unit tests shard B | OK | 100.37 |
| server+server-pg - yuzu:server pg unit tests shard M | OK | 138.38 |
| server+server-pg - yuzu:server pg unit tests shard K | OK | 62.05 |
| server+server-pg - yuzu:server pg unit tests shard N | OK | 104.70 |
| server+server-nonpg - yuzu:server unit tests shard C | OK | 42.64 |
| server+server-nonpg - yuzu:server unit tests shard D | OK | 13.43 |
| server+server-checks - yuzu:drogon build canary | OK | 0.01 |
| server+server-nonpg - yuzu:server unit tests shard B | OK | 95.69 |
| server+server-pg-smoke - yuzu:server pg smoke | OK | 2.03 |
| server+server-checks - yuzu:server pg shard partition invariant | OK | 2.31 |
| server+server-checks - yuzu:dex link no presentation symbols | OK | 0.31 |
| server+server-checks - yuzu:mcp bridge teardown allocation budget | OK | 0.01 |
| server+server-checks - yuzu:guardian cache allocation-failure sweep | OK | 0.00 |
| server+docs - yuzu:shell bell script behaviour | OK | 0.11 |
| server+docs - yuzu:tokens page rotate behaviour | OK | 0.04 |
| server+docs - yuzu:echo timeline script behaviour | OK | 0.05 |
| server+server-nonpg - yuzu:server unit tests shard A | OK | 72.72 |
| server+docs - yuzu:swagger page behaviour | OK | 0.77 |
| server+platform - yuzu:healthcheck CLI contract (#5906) | OK | 0.23 |
| server+docs - yuzu:mcp http adapter behaviour | OK | 22.68 |
| server+server-pg - yuzu:server pg unit tests shard C | OK | 201.24 |
| server - yuzu:reregistration audit budget allocation failure | OK | 81.54 |

## d36086b147

Big Tam Meson server entries on 2026-11-22. SHA-256 of the original JSON-lines report: `4d444cd164e270f69bfe9482e3ec0e1cec7a3512bfa478526648e0fceb5738fe`.

- store: All tests passed (1569 assertions in 59 test cases). SHA-256 `7d54e7bcac08b38aa6053efffdff20bd8f6489085cf6fa5550ab530a4a4822da`.

| Meson entry | Result | Seconds |
|---|---|---:|
| server+server-pg - yuzu:server pg unit tests shard A | OK | 182.17 |
| server+server-pg - yuzu:server pg unit tests shard I | OK | 225.62 |
| server+server-pg - yuzu:server pg unit tests shard F | OK | 234.04 |
| server+server-pg - yuzu:server pg unit tests shard E | OK | 152.59 |
| server+server-pg - yuzu:server pg unit tests shard G | OK | 142.20 |
| server+server-pg - yuzu:server pg unit tests shard O | OK | 81.92 |
| server+server-pg - yuzu:server pg unit tests shard D | OK | 196.62 |
| server+server-pg - yuzu:server pg unit tests shard L | OK | 93.42 |
| server+server-pg - yuzu:server pg unit tests shard B | OK | 100.38 |
| server+server-pg - yuzu:server pg unit tests shard H | OK | 153.10 |
| server+server-pg - yuzu:server pg unit tests shard N | OK | 114.36 |
| server+server-pg - yuzu:server pg unit tests shard M | OK | 147.82 |
| server+server-pg - yuzu:server pg unit tests shard K | OK | 63.50 |
| server+server-nonpg - yuzu:server unit tests shard C | OK | 41.97 |
| server+server-pg - yuzu:server pg unit tests shard C | OK | 220.71 |
| server+server-nonpg - yuzu:server unit tests shard B | OK | 95.78 |
| server+server-checks - yuzu:drogon build canary | OK | 0.01 |
| server+server-nonpg - yuzu:server unit tests shard D | OK | 12.86 |
| server+server-pg-smoke - yuzu:server pg smoke | OK | 1.80 |
| server+server-checks - yuzu:server pg shard partition invariant | OK | 2.32 |
| server+server-checks - yuzu:dex link no presentation symbols | OK | 0.29 |
| server+server-checks - yuzu:mcp bridge teardown allocation budget | OK | 0.01 |
| server+server-checks - yuzu:guardian cache allocation-failure sweep | OK | 0.01 |
| server+docs - yuzu:shell bell script behaviour | OK | 0.05 |
| server+docs - yuzu:tokens page rotate behaviour | OK | 0.04 |
| server+docs - yuzu:echo timeline script behaviour | OK | 0.05 |
| server+docs - yuzu:mcp http adapter behaviour | OK | 22.63 |
| server+docs - yuzu:swagger page behaviour | OK | 0.67 |
| server+platform - yuzu:healthcheck CLI contract (#5906) | OK | 0.22 |
| server+server-nonpg - yuzu:server unit tests shard A | OK | 73.48 |
| server - yuzu:reregistration audit budget allocation failure | OK | 81.00 |

## Clock verification, 1 December 2026

At 602bf450da, Big Tam passed 30 batch-insert assertions, 1,637 assertions in 61 store cases and all 31 server-suite entries. After the database clock change at 0f3c2be4e1, the original clock fixture violated the table check that expiry must follow creation. With the corrected fixture from e8e681e4b8 applied, the focused tests passed 53 assertions in each of three separate runs. Application wall time was normal, two days fast and two days slow. PostgreSQL retained its native clock in all three runs. The store file passed 1,616 assertions in 61 cases, and the server suite passed 31 entries. These runs preceded the concurrent pin regression and pending-work age correction.

At e8e681e4b8 the Linux process ran with libfaketime while PostgreSQL kept its native clock. Each offset (+2 days and −2 days) passed 73 assertions across three cases covering alternating sweepers, quota expiry and async pending age. Logs are on Big Tam under `/var/tmp/yuzu-p12-e8e681e4b8/pending-and-clock{+2d,-2d}.log`. The same revision passed 1,660 assertions in 62 store cases. The full server run recorded fixture connection refusals on port 15442.

The focused build with the 48abfa10d8 GC changes passed 220 assertions in nine GC cases in `/var/tmp/yuzu-p12-a43d970565/locked-sweep.log`. The contention case checks that an eligible second row is collected while the oldest row is locked, and checks the retained row after committed pin, committed TTL extension and rollback. The full 7c82529aef archive has a separate validation directory at `/var/tmp/yuzu-p12-7c82529aef`.

On 1 December the `7c82529aef` archive passed 1,700 assertions in all 62 store cases and 6,495 assertions in all 314 cases tagged `[result_set]`. At each of the +2 day and −2 day process-clock offsets, 73 assertions in three cases passed against PostgreSQL's native clock. These server and test sources match `55bad594c8`. Logs on Big Tam are under `/var/tmp/yuzu-p12-7c82529aef` in `store.log`, `all-result-set.log`, `clock-+2d.log` and `clock--2d.log`.

The negative control at `e8e681e4b8` removed the outer deletion guard in the scratch fixture and recorded four failed assertions (the collector removed a retained row in both transaction variants). The later focused cohort build recorded nine failed assertions when `SKIP LOCKED` was removed: the second eligible row failed to drain in every transaction variant. Both fixtures were restored and rebuilt. Logs are `/var/tmp/yuzu-p12-e8e681e4b8/negative-pin.log` and `/var/tmp/yuzu-p12-a43d970565/negative-skip.log`. After restoration, the latter fixture's store implementation and store test matched the published head by SHA-256.

## Materialized sweep cohort and clock-step verification, 1 December 2026

At `3e54252c37`, a PostgreSQL 18.4 transaction used the production sweep SQL against a temporary table with hash and merge joins disabled. EXPLAIN ANALYZE showed the nested loop and its materialized cohort limit each ran once. Exactly 5,000 of 5,001 expired headers were removed. In a second case, 20 headers each represented two members and a budget of seven admitted the three oldest headers. The transaction rolled back. The captured plan is in `/var/tmp/yuzu-p12-7c82529aef/materialized-plan.log` on Big Tam.

The scratch Linux fixture at `/var/tmp/yuzu-p12-a43d970565` used the published sweep implementation and the store tests from `7b44ef2d04`. All ten GC cases passed (256 assertions). With the only expired header locked, two passes recorded wipe-only facts without deleting the header. After inserting an unlocked expired witness and moving the previous clock anchor back two days, the next pass logged `step facts=ews-`, declined deletion and preserved the witness. After lock release and stable clock readings both rows drained. See `clock-step-locked.log`. The in-tree command below passed 73 assertions in three cases at each of the +2 day and −2 day process offsets (`clock-harness.log`). Use a separate PostgreSQL test server and export `YUZU_TEST_POSTGRES_DSN` before running it.

```sh
bash scripts/test/result-set-clock-skew.sh build-linux /absolute/path/to/libfaketime.so.1
```

## Generation tracking on Linux, 1 December 2026

The PostgreSQL member-cache suite passed 607 assertions across 13 cases. It exercised INSERT, UPDATE, DELETE, nested-trigger DELETE, savepoint rollback, TRUNCATE, bulk inserts and uncached reads when startup verification detects altered triggers. The Linux fixture and branch at `b98552b900` had identical SHA-256 digests for the store implementation (`12e454401cd4919235d419f664fcd2598cb87b94f48f7a5dcf7c9f11d8367761`) and its test file (`beeb1d2d4183fa257f18976f1a282b9658aaa048c5c4bdf70e5a637e8c7006b5`). The log is `/var/tmp/yuzu-p12-a43d970565/up1-member-cache-b98552b900.log` on Big Tam. This run supplies the Linux evidence requested in UP-1.

The integrated build at `3e54252c37` passed 6,498 assertions in 314 result-set cases and 73 assertions in three cases at each of the two process-clock offsets (+2 and −2 days). Logs are `result-set-3e54252c37.log`, `clock+2d-3e54252c37.log` and `clock-2d-3e54252c37.log` under `/var/tmp/yuzu-p12-7c82529aef`. Its full server suite is in progress.

The clock-skew harness now checks the Catch2 JUnit report for executed, unskipped test cases at each offset. On Big Tam the revised harness passed 73 assertions in three PostgreSQL cases at each offset (`/var/tmp/yuzu-p12-a43d970565/clock-harness-noskip.log`). A negative control returned process success with a skipped JUnit case, and the harness rejected it with exit code 1.

## Migration v8 verification, 1 December 2026

The Big Tam store suite passed 1,774 assertions in 64 PostgreSQL cases. Tests cover old-schema migration, a fresh generation on a direct header update, null generation preservation, startup fallback when the header update trigger is disabled, and invalidation on member deletion. The store log is `/var/tmp/yuzu-p12-a43d970565/v8-store.log`.

A separate private PostgreSQL instance exercised the store table and index layout, the v8 header and member DELETE triggers, and the actual cascading foreign key. Deleting 50 headers with 100,000 members each took 15,754.440 ms and left zero members. The session used a 30 s statement timeout and 64 kB each for work_mem and temp_file_limit. The fixture measured the cascade alone. The SQL and plan are on Big Tam in `/var/tmp/yuzu-p12-v8-cascade.sql` and `/var/tmp/yuzu-p12-a43d970565/v8-cascade.log`.

The header-restore regression warmed a member cache, saved its header, removed the set and restored just the header in one transaction. The same server then observed a fresh generation and an empty membership. Both the insert and update sections passed (31 assertions; Big Tam `/var/tmp/yuzu-p12-a43d970565/v8-restore.log`).

On 1 December the manual Linux clock harness required the three named PostgreSQL
cases and cleared the report before each clock offset. On Big Tam, with a
dedicated PostgreSQL instance, both +2 and −2 days passed 73 assertions across
all three cases. The log is
`/var/tmp/yuzu-p12-a43d970565/clock-required-cases.log`. Synthetic JUnit reports
with a missing required case, skipped cases, and zero cases each exited 1. A
complete three-case report exited 0.

The private PostgreSQL integration run caught a stale Echo migration fixture.
Reconstructing schema v2 requires dropping the v8 header trigger function and
its dependencies before dropping the generation column. The test now checks
that the v3 rename survives the subsequent migrations through v8. It passed
30 assertions, and the result-set group passed 6,571 assertions in 316 cases
in `echo-v8.log` and `focused-echo-v8.log` under
`/var/tmp/yuzu-p12-7c82529aef`. That binary predates the header-only restore
section. Meson could not start the full suite while its binary was relinking.

## Combined v8 migration and result-set verification at 0a9c756849

The integrated test binary contained the header-only restore section. PostgreSQL
ran on a private Unix socket. The SHA-256 digests below were calculated from
the Git blobs at `0a9c756849` for all server and test paths changed relative to
the merge base with dev. All ten passed `sha256sum --check` in the Big Tam
checkout at `/var/tmp/yuzu-p12-7c82529aef`.

```text
3ffa016acbe93851d269add77de7a051492b22c5ade1134b4cb0c686f13f2706  server/core/src/agent_registry.cpp
bed1e3f76567628499c2b66f9357680d1ef1361fa7b11699149b7a69fc360300  server/core/src/dispatch_scope_ladder.hpp
f82f2826a8d5e8ff9ceadda7670ec22f748d0ba8dc2b898f427c0bf945a31679  server/core/src/result_set_store.cpp
076819d144d4b4f16e997f373759b4f325a4478bd127845c9a661cfcef7bd1f1  server/core/src/result_set_store.hpp
7adb8406875a59b4acfa4db9ede79d41041156424caa7b6e074764fa5dcf98de  server/core/src/scope_yaml.hpp
4c549746af9913dd5e2ad0b6e974ede16a2cb5f7155f697a89aaed3897003e70  server/core/src/server.cpp
0b0d462fd34d68a2716698b35c8f4595c241f45b44fb7a0923236c630a7b899d  tests/unit/server/test_echo_rename_migration_pg.cpp
ef8adc3207923eff4f4865e6055613f43767215456d2d04bc7bef068335013f2  tests/unit/server/test_rest_result_sets_async.cpp
663b336d9df4276f61804c7c3e16f0cfe8f387dc53de8d7cbe7e262178e98baa  tests/unit/server/test_rest_scope_v1_routes.cpp
ad131b97268e059dfcb6bc7dce9234cf491d52dbf465324d866108d23a4b0dcd  tests/unit/server/test_result_set_store.cpp
```

The full logs were copied to the local Instructions evidence directory
`.cache/instructions-ladder/evidence/8594/` and matched these Big Tam digests.

```text
314b36f803e6ead5c53fbbe253c27e2f18eb9a07eb1db7ea8dc9d3b7fbd2307e  focused-echo-v8-final.log
All tests passed (6586 assertions in 316 test cases)
6603a1baff1e5708ea0386bd6df6a50dc170672a1defe63756f0f02d8ff8c2a1  echo-v8-final.log
All tests passed (30 assertions in 1 test case)
```
