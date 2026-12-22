# Governance run 9384-wave0-g2a-register-once.3kpDSC

Read rule for the .jsonl: field-wise last-write-wins per finding_id, ordered by recorded_at (SKILL.md Gate 8 step 3). Every reviewer is a subagent of the orchestrating session (independence is asserted, not enforced).

Step 0: SKILL.md, access-control, security-posture tables and CLAUDE.md match origin/dev (d3f3d5686). routed-concerns.md and routed-concerns-software-estate.md DIFFER in unrelated plugin rows; routing used git show origin/dev: copies.

# Gate 1 Change Summary: perf/gateway-wave0-g2a-register-once (branch 4 of the wave-0 gateway memory set)

Worktree: /Users/nathan/yz/wave0-mem-4-g2a-register-once (LOCAL ONLY, never pushed).
Review range: 8d4e9533a..b14a04478 (8d4e9533a = branch 3 governance head; branch 4 is stacked on branch 3).
Merge-base with origin/dev: 3f4eea595.

## Commits in scope (none pushed)
| sha | subject |
|---|---|
| d31016229 | perf(gateway): store the RegisterRequest once; the replay reads the owner row (Phase 1c G2a) |
| b711d3723 | test(gateway): replay and restart work from the one stored RegisterRequest |
| 50a2e7dfb | merge of branch 3 (changelog only) |
| 90b4cf5bf | merge of branch 3 (code_change/4 tuple fix) |
| b14a04478 | merge of branch 3 governance head 8d4e9533a; CONFLICT in yuzu_gw_owner_restart_tests.erl resolved by keeping both test entries and both functions (G2a restarted_owner_replay_reads_one_copy; G1 restarted_owner_keeps_hostname + row_hostnames/1). The conflict resolution is in scope. |

`git diff 8d4e9533a..b14a04478` is the net change (7 files, +142/-25).

## Files touched
| path | delta |
|---|---|
| gateway/apps/yuzu_gw/src/yuzu_gw_agent.erl | registering/3 and register_again/1 pass replay_ref(Data) instead of register_req; new replay_ref/1: `{owner, Key}` for a supervised owner (owner_key set), the request itself for a directly-started owner; drop_request comment |
| gateway/apps/yuzu_gw/src/yuzu_gw_agent_sup.erl | new exported owner_register_req/1: ets:lookup_element(OWNERS, Key, 2) -> the start-args map's register_req, `#{}` on no row / no table / non-map |
| gateway/apps/yuzu_gw/src/yuzu_gw_registry.erl | registry row position 8 is now stored_request() = map() \| {owner, reference()}; register_agent/6,7 and recover_agent/7 specs widened; entry_for_session/1 and all_register_reqs/0 resolve via new stored_request/1 (owner -> owner_register_req, map -> itself, other -> #{}); module doc |
| gateway/apps/yuzu_gw/src/yuzu_gw_upstream.erl | comment only (walk_chunk/1 row-shape description) |
| gateway/apps/yuzu_gw/test/yuzu_gw_agent_registration_tests.erl | new register_request_stored_once/0: registry row holds `{owner, Key}`, no copy of a marker token in the registry row or the owner process state, lookup/entries_for_sessions/all_register_reqs resolve to the full request, after the owner ends owner_register_req(Key) = #{} |
| gateway/apps/yuzu_gw/test/yuzu_gw_owner_restart_tests.erl | new restarted_owner_replay_reads_one_copy/0 (after kill+restart the key is kept, the registry row still names it, replay reads resolve to the request); merge kept branch 3's restarted_owner_keeps_hostname/0 |
| changelog.d/PENDING-gateway-register-request-once.changed.md | new fragment (rename to <PR#>-<slug> owed once a PR exists) |

## Interfaces affected
- Internal Erlang only: yuzu_gw_registry row element 8 changes meaning (map -> map | {owner, Key}); register_agent/recover_agent accept stored_request(); new yuzu_gw_agent_sup:owner_register_req/1; new exported type yuzu_gw_registry:stored_request().
- No proto, no wire, no REST/MCP, no config, no metric change. The re-proxied RegisterRequest bytes are meant to be identical.
- Consumers of the registry row that must stay correct: the registration replay (yuzu_gw_upstream walk_chunk -> entries_for_sessions), all_register_reqs/0, and the three management reads ListAgents / GetAgent / QueryInventory (yuzu_gw_mgmt_service; decision 97 keeps them served, so they must still answer correctly). Any other reader of element 8 or of the 8-tuple shape (pattern matches on the row elsewhere, cross-node rows, code_change).

## Security surface
- The stored RegisterRequest carries enrollment token, machine certificate, CSR. Fewer copies is net-positive. Questions: the re-proxied request must be the same bytes as before (including the gateway-overwritten `gateway_observed_peer`, origin-trust row clause 3); crash redaction (yuzu_gw_crash_redact, yuzu_gw_safe_call) of a row that now holds `{owner, Key}`; no path by which a replay reads ANOTHER agent's owner row (key reuse, stale key after restart, superseded session).
- Related prior LOW from branch 2's governance, G2-SEC-3: an accepted=false Register stores a pending row under an empty session. Check whether this branch touches that path or changes how it interacts.

## User-facing impact
- None operator-visible except memory: about -26 KiB live per agent at 69 plugins (measured 99.5 -> 73.3 KiB at 3,000 agents). A row whose owner has ended is skipped by the replay (as an empty request already was). Interim until ADR-0073 slice 7b (owner decision 98 accepts the throwaway work).

## Resource Ledger
No C++. Erlang-only; no new process, port, socket, ETS table or file. New ETS read (lookup_element on the existing owner table, owned by yuzu_gw_agent_sup / yuzu_gw_sup) in the replay path.

## Prior validation
- eunit `rebar3 eunit --dir apps/yuzu_gw/test` on b14a04478's tree: All 2486 tests passed (OTP 28.4).
- `rebar3 dialyzer`: exit 0, no warnings.

## Routed concerns (matched row by row against `git show origin/dev:` of all four tables; the working-tree copies of routed-concerns.md and routed-concerns-software-estate.md DIFFER from origin/dev in unrelated plugin rows, so origin/dev was used)
- No row matches any changed path by name. Closest rows checked: PKI/internal CA (access-control; names yuzu_gw_authz, yuzu_gw_mgmt_service, yuzu_grpc_* and sys.config, none touched); Gateway origin trust (security-posture; names yuzu_gw_agent_service.erl, not touched, but clause 3 about RegisterRequest.gateway_observed_peer is semantically relevant to what the replay re-sends: checked as a question, not a trigger); Gateway mgmt-plane peer authorization (not touched); Gateway-upstream peer authorization (server C++, not touched).
- docs-writer runs at Gate 2 regardless.

## Governance domains triggered
- Gate 2: security-guardian, docs-writer (mandatory).
- Gate 3: gateway-erlang (gateway/, *.erl), quality-engineer (test files), architect (cross-module contract change of the registry row between yuzu_gw_agent / _agent_sup / _registry / _upstream / _mgmt_service), performance (gateway scaling: the replay now does an extra ETS lookup per agent). No C++, so cpp-expert/cpp-safety not triggered.
- Gate 4: happy-path, unhappy-path, consistency-auditor. Gate 5 conditional. Gate 6: compliance-officer, sre, enterprise-readiness.

## Gate log
- Gate 1: PASS (written by orchestrator), 2026-11-03.
- Gate 2: PASS, no blocking. security-guardian: 7 questions answered, no defect (same bytes incl. gateway_observed_peer; no cross-resolution; no new leak; mgmt reads list_agents/get_agent/query_inventory never return element 8; G2-SEC-3 path untouched; empty request skipped by upstream stored_request/2); 1 NICE (g2-sec-1). docs-writer: 3 NICE + 1 INFO (g2-doc-1..4), no missing required doc.
- Gate 3: PASS, no blocking. gateway-erlang: no findings (ran owner_restart + registration modules 22/22; lifetimes, slim_args, cross-node, merge resolution verified). quality-engineer: 1 SHOULD (g3-qe-1, no end-to-end replay test from an owner row) + 2 NICE. architect: 2 NICE (g3-arch-1 module cycle, g3-arch-2 branch 5 must merge); decision 97 reads ListAgents/GetAgent/QueryInventory confirmed unchanged (never read element 8). performance: 1 NICE (g3-perf-1); memory claim plausible, no new serialisation point.
- Gate 4: PASS, no blocking. happy-path: no findings (7 normal paths traced, incl. decision-97 mgmt reads). unhappy-path: 1 NICE (g4-up-1); risk register R1-R9 (no half-state, skip only for ending agents, owner table owned by yuzu_gw_sup, skip counted via emit_replay_outcome; G2-SEC-3 path unchanged: an empty-session row is not indexed so never replayed, before or after). consistency-auditor: 1 NICE (g4-con-1); two resolution sites are layered, not duplicated; A1-A5 n/a.
- Gate 5: DONE. chaos-injector ran owner_restart, registration_replay, replay_concurrency, agent_registration (93/93). CH-a kill between walk and resolve, CH-b reconnect during escalation, CH-b2 start_agent failure vs resume_orphans, CH-c yuzu_gw_sup restart, CH-d R9: all survive; no live agent left routable but never re-registered. Filed g5-chaos-1 NICE (folds into g3-qe-1) and g5-chaos-2 (R8 hot load, speculative -> resolved likely, SHOULD, same class as branch 3 g4-up-2).
- Gate 6: PASS, no blocking. compliance-officer: 1 NICE (g6-co-1, cite decision 98 in PR); CC8.1 traceable, CC6.1 net-positive (one stored copy), no audit/evidence surface. sre: no findings (registration_replay_outcomes_total{skipped} adequate for interim, no alert; rolling restart clean, ETS only). enterprise-readiness: no new findings (no upgrade note owed; do not quote 73.3 KiB as a sizing figure).
- Gate 8 pass 2: no blocking. Re-ran security-guardian (PASS, none), docs-writer, gateway-erlang, quality-engineer (none; 3x stable; mutant reproduced), consistency-auditor (none), enterprise-readiness on fix diff eb58a4ba4..b5deb6f67 (src comment-only; no routed row matches). happy-path, unhappy-path, sre, compliance-officer, architect, performance not re-run: no logic, error-path, metric, probe, thread, audit, contract or hot-path change. All 10 Gate 7 claims confirmed closed. New NICE: g8-ent-1..3, g8-doc-1, g8-doc-2, g8-gw-1.
- Gate 8 pass 3: no blocking, no new findings. Fix diff e0d8a7714..585443b52 (comments and the fragment only; no code, spec or export change; eunit 2488/2488 and dialyzer clean at 585443b52). Re-ran security-guardian, docs-writer, gateway-erlang, enterprise-readiness: all PASS, none. No other gate's domain touched (no test, logic, error path, metric, contract or hot path; no routed row matches). g8-ent-1, g8-ent-3, g8-doc-1, g8-doc-2, g8-gw-1 confirmed closed; g8-ent-2 refuted (only production starter is yuzu_gw_agent_sup:start_agent/1). Observation, not raised: all_register_reqs/0 (test-only) returns #{} rather than omitting a row whose owner row has gone.
- Dispositions: g6-co-1 fixed (draft PR body quotes decisions 95 and 98 verbatim); g4-up-1, g5-chaos-2, g3-arch-1 (with g3-qe-3 folded in) deferred-to-issue #? (to file; fill by superseding row before merge); g3-arch-2 split (branch 5 merges this head). No open row remains. Also to file (not a ledger row): `.gitignore` lacks `*.coverdata`.

## Verdict

PASS. No blocking row raised or open. Code head 585443b52; eunit 2488/2488, dialyzer clean, ledger lint clean. LOCAL ONLY.

## Gate 8 pass 5 — origin/dev merge (2026-12-03)

Range `2632c5341..2d99780f25`: clean merge of origin/dev `b8f1014dc6` (#7144 landed; brings #8356 WP01, #9223, #8183, F29 into the branch's files). Step 0: SKILL.md, CLAUDE.md and three routed tables match origin/dev; routed-concerns-software-estate.md differs only in the Forensics-tier row (origin/dev moved to `2c2c807169`), so rows were matched against origin/dev. Routing set: branch files the merge changed (yuzu_gw_agent, yuzu_gw_registry, yuzu_gw_upstream) plus the request producer yuzu_gw_agent_service. Matched rows: PKI / re-registration (the stored request now carries #8356's gateway witness fields: security-guardian + cpp-safety + gateway-erlang + docs-writer) and Gateway origin trust (yuzu_gw_agent_service.erl: + architect).

- Gate 2: security-guardian PASS (witness fields stored and replayed byte-identically to pre-branch; server re-validates a replayed PEM on every ProxyRegister and fails closed; redaction whole-request; no cross-agent row read; WP01 refusal breaker-neutral, stored copy untouched). docs-writer: g8p5-doc-1 LOW, g8p5-doc-3 INFO.
- Gate 3: gateway-erlang PASS (F29 guard callers handle invalid_session; register-once holds; PEM ~0.9 KiB for P-256 leaves); a late first instance raised g8p5-gw-2 (refuted, see ledger) and reported eunit 2956/2956. cpp-safety PASS (16 KiB cap, RAII BIO/X509, fail-closed re-validation). architect PASS + g8p5-arch-1 NICE (ADR-0073 slice 7b predates #8356; deferred, the coordinator raises the issue).
- Gate 4: unhappy-path PASS, risk register R10-R13 (R10 WP01 refusal of a replay leaves the agent connected but unknown upstream until it re-registers: pre-existing #8356 behaviour, follow-up outside this branch; R11 F29 safe; R12 expired stored cert at owner restart gives disconnected_only, pre-existing; R13 #9223 adopt coherent). Gate 5 skipped (no Gate 4 findings). happy-path, consistency-auditor, quality-engineer, performance and Gate 6 not re-run: no normal-path logic, contract, test, hot-path, metric, alert, audit or upgrade-note change in the branch's files.
- Gate 7: `6bf2f0cf67` (doc-1, doc-3), `e4f0807f32` (g8p5-gw-1, raised on the first fix diff). Comments and fragment only.
- Gate 8 fix diffs: docs-writer and gateway-erlang re-ran on each fix diff: all closed, no new findings.

Verdict pass 5: PASS. No blocking row raised or open.
- Post-pass (2026-12-04): fragment and ledger renamed to PR #9384 (run_id in every row). R10 recorded as g8p5-up-r10 and filed as #9385 (owner decision 114). g8p5-arch-1: resolved by an ADR-0073 amendment (owner decision 113); its superseding row is added when that PR's number is known.
