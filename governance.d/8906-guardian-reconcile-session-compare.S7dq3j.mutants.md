# Mutation record - Guardian reconcile session compare (#8906)

Code under test: `a49822e374` (on `90387f7558`). The commits after it change documentation and governance
evidence only. Files mutated: `server/core/src/guardian_directory_route.hpp` (the resolver) and
`server/core/src/guardian_reconcile_flow.hpp` (the flow).

**Every figure here is author-attested.** The runs were made by hand on a local working tree; no CI job or
second party re-ran them and the run logs are not in the repository. A reviewer can replay any row by
applying the edit named in the table, rebuilding `tests/yuzu_server_tests` and running the named filter.

## Method and limits

- One mutation at a time: edit the production header, rebuild the server test binary
  (`ninja -C build-linux tests/yuzu_server_tests`), run only the filtered Catch2 cases, restore the file with
  `git checkout -- <file>` and check `git status --short` is empty before the next mutation.
- Runs were made against a local PostgreSQL test database (the route cases are tagged `[pg]`). Linux debug
  build only; no Windows, macOS, sanitizer or release run.
- Round 1 of governance added R-7a, R-7b, R-8a and R-8b and M14 (see the table). After that, the route cases
  `guardian directory route*` pass with 215 assertions in 22 cases with a Postgres DSN (0 skipped), and 7 run and
  15 skip without one. The flow cases are unchanged.
- Baseline before any mutation (the 18-case state at `a49822e374`, before round 1): the route cases `guardian directory route*` passed with 182 assertions in 18
  cases, and `GuardianReconcileFlow*` passed with 904 assertions in 52 cases.
- Mutations M1 to M7c, M12 and M13 were run by editing and restoring the working tree at `a49822e374`. The
  tree was verified green after the restore (see "Restored-green evidence").
- A mutation is "red" when at least one assertion fails in the named cases. Each row names the cases that
  went red and whether that matched the prediction made before the run.

Case labels used below (the `TEST_CASE` names are in `tests/unit/server/test_guardian_directory_route.cpp`
and `tests/unit/server/test_guardian_reconcile_flow.cpp`):

| Label | Case |
|---|---|
| R-1 | a session re-registered after the flow started is no_route even when the row matches the new session |
| R-2 | an expected session equal to the current one is routed |
| R-3 | a stale expected session is no_route, not unreadable, when the directory is degraded |
| R-4a | empty expected session is refused for an agent with no local session |
| R-4b | empty expected session is refused against an empty row session |
| R-4c | empty expected session is refused even when the local session and row match |
| R-5a | no store and a matching expected session is not_needed |
| R-5b | no store and a superseded expected session is no_route |
| R-5c | no store and an empty expected session is no_route for a session that has an id |
| R-5d | no store and an empty expected session is no_route for a registered session with no id |
| R-5e | no store and an empty expected session is no_route for an agent with no session at all |
| R-6 | a non-empty expected session never matches an empty row session |
| R-7a | a live stream with a store wired refuses a superseded expected session (added in fix round 1) |
| R-7b | a live stream with a store wired refuses an empty expected session (added in fix round 1) |
| R-8a | no store and a non-empty expected session is no_route for an agent with no session at all (added in fix round 1) |
| R-8b | no store and a non-empty expected session is no_route for a registered session with no id (added in fix round 1) |
| F-1 | push carries the session id read at the start |
| F-2 | re-registration after the pre-send check still sends, with the OLD session id |
| F-0 | unchanged session still sends |

## Mutation table

| ID | Edit | Predicted red | Actual red | Match |
|---|---|---|---|---|
| M1 | resolver: delete the whole top statement (`if (expected_session_id.empty() \|\| registry.session_id_of(agent_id) != expected_session_id) return no_route;`) | R-3, R-5b, R-5c, R-5d, R-5e (R-1 and R-4c stay green) | R-3, R-4b, R-5b, R-5c, R-5d, R-5e: 6 cases failed, 12 passed; 176 of 182 assertions passed | DIFFERS: R-4b is also red (see below) |
| M2 | resolver: top statement `expected_session_id.empty() \|\| registry.session_id_of(agent_id) != expected_session_id` becomes `registry.session_id_of(agent_id) != expected_session_id` (the empty clause removed) | R-4b, R-5d, R-5e (R-4a, R-4c, R-5c stay green) | R-4b, R-5d, R-5e: 3 failed, 15 passed; 179 of 182 | MATCH |
| M3 | resolver: the same line becomes `expected_session_id.empty()` (the registry compare removed) | R-3, R-5b | R-3, R-5b: 2 failed, 16 passed; 180 of 182 | MATCH |
| M4 | resolver: move the top statement below the `not_needed` early return | R-5b, R-5c, R-5d, R-5e (R-3 stays green) | R-5b, R-5c, R-5d, R-5e: 4 failed, 14 passed; 178 of 182; R-3 green | MATCH |
| M5 | resolver: delete the top statement AND the post-read compare, and change the row match from `!= expected_session_id` to `!= registry.session_id_of(agent_id)` | R-1, plus the reds of the earlier mutations | R-1, R-3, R-4b, R-4c, R-5b, R-5c, R-5d, R-5e: 8 failed, 10 passed; 172 of 182 | MATCH. R-4c is red only here, because it needs both the top statement and the post-read compare removed |
| M6 | flow: the fourth argument of the `send_push_` call, `session_id_at_start`, becomes `session_id_(agent_id)` (a fresh read) | F-2, possibly F-0 | F-0 and F-2: 2 failed, 50 passed; 900 of 902 assertions | MATCH (both) |
| M7a | flow: the fourth argument becomes `agent_id` | F-1 | F-1 and F-2: 2 failed, 50 passed; 901 of 904 | DIFFERS: F-2 is also red (see below) |
| M7b | flow: the fourth argument becomes `std::string{}` | F-1 | F-1 and F-2: 2 failed, 50 passed; 901 of 904 | DIFFERS: F-2 is also red (see below) |
| M7c | flow: swap arguments two and four (`send_push_(agent_id, session_id_at_start, bytes, command_id)`; the types allow it and it compiles) | F-1 | F-1, F-2, and two existing cases: "a successful reconcile pushes exactly the applicable rules, labelled with the FRESH generation" and "C5, a replica restart loses the claims, and the duplicate is bounded by the budget": 4 failed, 48 passed; 898 of 904 | DIFFERS: two more cases are red (see below). All four die, so the swap is caught |
| M12 | resolver: delete only the post-`lookup_routes` session compare | nothing red | nothing red: 182 assertions in 18 cases passed | SURVIVOR, accepted |
| M13 | resolver: change the row match from `!= expected_session_id` to `!= registry.session_id_of(agent_id)`, keeping the top statement and the post-read compare | nothing red | nothing red: 182 assertions in 18 cases passed | SURVIVOR, accepted (equivalent) |
| M14 | resolver (fix round 1, run on the tree with R-7a, R-7b, R-8a and R-8b added): insert, ahead of the top statement, `if (store != nullptr && store->is_open() && !registry.needs_directory_consult(agent_id)) return not_needed;`, so the store-present live-stream arm skips the session gate | R-7a, R-7b only (the no-store cases keep the original order) | R-7a and R-7b: 2 failed, 20 passed; 213 of 215 assertions passed | MATCH. Author-run, not independently re-observed |

## The four predictions that differed

- **M1 (R-4b also red).** With the top statement gone and no local session, the expected id `""` equals the
  row's `""`, and the post-read compare `session_id_of("") == ""` passes, so the row routes. The prediction
  missed that case. R-1 and R-4c stayed green as predicted, because the post-read compare still refuses them.
- **M7a and M7b (F-2 also red).** F-2 asserts that the stand-in's recorded session equals `"sess-1"`, so any
  wrong value for the fourth argument fails it as well as F-1. The prediction treated F-1 as the only
  assertion on that value.
- **M7c (two further existing cases red).** Two existing cases read the command id off the send stand-in.
  Swapping arguments two and four hands them the session id, so they fail too. The swap is caught by four
  cases rather than one.

M5's note on R-4c is not a differing prediction but is worth stating: R-4c alone does not pin the top
statement's empty clause (M1 leaves it green); R-4b, R-5d and R-5e do, and M2 shows it.

## Accepted survivors

- **M12, the post-read compare removed.** No seam exists in production code that lets a test change the
  registry's session between the top statement and the return of the directory read (the read is a direct
  PostgreSQL call inside `GatewayRouteStore`), and none is to be added for it. A test is feasible without one:
  hold an ACCESS EXCLUSIVE lock on the route table from a raw connection so the read blocks, and re-register the
  agent while it waits. That test is timing-sensitive and was not added. The compare is kept as defence in
  depth. M1 and M5 show it is what keeps R-1 and R-4c green when the top statement is absent. The run result is
  a fact; the reason it is accepted is an inference.
- **M13, the row matched against a fresh re-read.** Equivalent once the top statement exists: the post-read
  compare has already proved the registry session equals `expected_session_id`, so a fresh re-read returns the
  same value unless a re-registration lands between that compare and the loop. That difference is the
  documented residual (that gap is not covered by one lock, and its duration has not been measured). Making a
  test see it needs the same blocked-read approach as M12, which is timing-sensitive and was not added. Accepted
  as an equivalent mutant.

## The lexical gate, M8 to M11

M8 to M11 are mutations of the server wiring that `tests/test_guardian_reconcile_wiring_lexical.py` is meant
to catch. **They were not run as code edits, and no manual run of them is claimed.** The only evidence for M8 to
M11 is the gate's own self-test, which applies in-memory mutations to a copy of the source and requires the gate
to flag each one
(`test_flow_mutations_are_caught`, `test_wiring_mutations_are_caught_first_half` and
`test_wiring_mutations_are_caught_second_half`). The entries that concern the new argument chain are:

- in the flow: "a second send decides the outcome", whose replacement text is the four-argument
  `send_push_(agent_id, command_id, push.SerializeAsString(), session_id_at_start)` call;
- in the `send_push` lambda: "push dependency swaps the agent id and the session id", "forwards a registry
  re-read instead of its session id parameter", "forwards an empty session id" and "forwards the agent id as the
  session id", beside the existing "sends to the wrong agent_id";
- in `ServerImpl::send_guardian_push`: "passes the agent id to the resolver as the session id", "passes a
  registry re-read to the resolver as the session id", "passes an empty session id to the resolver",
  "signature swaps agent_id and session_id", beside the existing "takes the route from another agent".

This file does not map those entries to M8 to M11 one to one. The gate does not read the resolver; the
resolver's own behaviour is pinned by the route cases above.

R-8a and R-8b were NOT mutation-checked individually. Their value is guarding a mutant that special-cases an
empty registry id; no such mutant was run.

## Restored-green evidence

- After the last route-file mutation (M13) was restored, the rebuilt `guardian directory route*` cases passed
  (182 assertions in 18 cases).
- After the last restore (M7c), the rebuilt `GuardianReconcileFlow*` cases passed (904 assertions in 52 cases)
  and `guardian directory route*` passed (182 assertions in 18 cases).
- On the restored tree the lexical gate, `python3 -I tests/test_guardian_reconcile_wiring_lexical.py` with
  every part selected, ran 21 tests and passed. Per-part runs were not made.
- `git status --short` was empty and `HEAD` was `a49822e374` at the end.
- After M14 (round 1) the inserted lines were removed by hand (the header also carried uncommitted comment
  edits, so `git checkout` was not used), the test binary was rebuilt, and `guardian directory route*` passed
  again with 215 assertions in 22 cases.

## Cases that were green at the C1 stub

At the plumbing commit (`90387f7558`, resolver ignores the new argument) the cases red were R-1, R-3, R-4c and
R-5b to R-5e (author-attested from the Gate 1 summary; the stub run log is not in the repository). R-2, R-4a,
R-4b, R-5a, R-6 and F-1 are regression pins, green by design at the stub, and carry a comment saying so.
