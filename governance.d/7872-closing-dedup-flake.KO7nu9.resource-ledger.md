# #7872 closing_dedup flake — Resource Ledger and evidence

Run `7872-closing-dedup-flake.KO7nu9`. Test-only: `tests/unit/test_echo_local_dispatcher.cpp`.

## Resource Ledger

| ID | Resource | Owner | Acquire | Release | Failure path |
|---|---|---|---|---|---|
| R1 | `std::ifstream` on `/proc/net/tcp` (Linux only) | local in `socket_table_lines_for_port` | constructor | destructor at scope exit | open failure returns a note string; called only when a count has failed (`table_if`) |
| R2 | SQLite handle in `raw_sql` | pre-existing `SqliteHandleOwner` (unchanged) | `raw_sql` | RAII | unchanged; now also reached through `loopback_tcp_rows` |
| R3 | `LoopbackPair` sockets | pre-existing RAII (unchanged) | `open()` | destructor | unchanged; socket lifetime and order in `[closing_dedup]` unchanged |

No threads, callbacks, subprocesses, temp paths, casts or manual cleanup added. Confirmed independently by
cpp-safety (Gate 3) and security-guardian (Gates 2 and 8).

## Root cause

`tcp_hourly`'s fold key is (remote_addr, remote_port, proto, process_name), with no local port or pid. A fresh
database's first committed tick diffs against an empty baseline, so every socket on the host whose peer is
127.0.0.1:<port> is a row. On shared runners an unnamed one (a closing socket no process owns: inode 0 on
Linux, pid 0 on Windows) made the second row seen in CI: `1||` beside `1|yuzu_agent_test|`.

## Evidence (Linux, gcc 15 debug; reproduction tools described, not committed)

Orphan flood: for each ephemeral port P (even ports only, to stay under the plugin's 20,000-key hourly set),
bind a client to 127.0.0.1:P, connect to a listener, close the server end first (it stays in TIME_WAIT with
peer 127.0.0.1:P, owned by no process), then close the client so P is free again. Same-name holder: a
process renamed `yuzu_agent_test` (prctl PR_SET_NAME) holding 13,000 auto-bound loopback connections.

| Check | Condition | Result |
|---|---|---|
| M0 unfixed test | orphan flood (full; and under the cap, case alone) | red 3/3 and 3/3, exact CI rows `1||` + `1|yuzu_agent_test|` |
| M1 fixed test | orphan flood (full; under the cap) | green 5/5 and 3/3 |
| M2 fixed test vs plugin mutated to keep the hour's seen-set after a failed insert (`tcp_batch.commit()`) | clean; under the cap | red 1/1 and 3/3 (0 own rows) |
| M2 in the overflow regime | full flood (>20,000 keys) | green: the set clears itself; recorded as a limit in the test comment |
| UP-1 A/B | same-name holder | d5b36fe0bb red 2/2 `"2" == "1"`; 31c421a4a9 green |
| CH-1 | orphan flood (14,112) then same-name holder (13,000) together | green 10/10 |
| M2 under the same-name holder | holder | green (a same-named socket supplies the row; pre-existing blindness, stated in the comment) |
| Clean repeats | none | 50/50 (initial), 25/25 (after 31c421a4a9) |
| `[local_dispatcher]` | none | 14/15; the one failure is #7039 (workstation-only, also fails on pristine dev) |
| `meson test --suite agent` | none | 58/59; shard C fails on the same #7039 case |

Cross-platform (from CI logs, run 50696098266 Windows MSVC debug and 50560976921 macOS debug): `[pidname]`
already compared the enumerated name with the stored name and passed, so the name filter matches on every OS.

The test file is byte-identical on origin/main; all commits cherry-pick cleanly onto origin/main (merge-tree).

Scope: Refs #7872 item 1 only. Not addressed: the macOS `0 == 1` sighting, the SQLITE_PROTOCOL sighting, item 2
(exit 42). Follow-ups for #7872: chaos CH-2..CH-5; binding the client to 127.0.0.1:0 so the port is exclusive
on Linux (would restore an exact count and cover the retry tick); the process-lifetime seen-set lead.
