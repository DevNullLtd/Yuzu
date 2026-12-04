# Evidence ledger — packet 1.6 (#8608), Gate 8 pass 4, 17484880de..c51f7d1cfc (recorded 2026-12-04)

## Source identity
- HEAD c51f7d1cfc51c37a19891c7bed486509fb6410dd, branch resume/instructions-16, tree clean throughout; repo not modified.
- Range commits: one (c51f7d1cfc, git author The Much Honoured Nathan Dornbrook, 2026-12-04 19:11:32Z), 3 files +3/-3.
- origin/dev = CACHED ref 0770d53337 (no fetch: local-only brief). All four routed-concern tables differ from it
  (branch behind); routing used the union of both copies (gate1-c51f7d1cfc.md).

## Actor provenance (verified from local transcripts under
## ~/.claude/projects/-Users-nathan-Yuzu--cache-instructions-ladder-1-6/ and git)
| actor | session / agent id | role in K2 / UP-* | evidence |
|---|---|---|---|
| Commit author | human (git name above) | author | `git log --format=%an` over 93bc3c4e5b..c51f7d1cfc: one author. No Claude transcript in any ~/.claude/projects dir ran `git commit` (jq scan of every tool_use command in this project's 5 sessions + subagents; the only hit was this session's own grep). The c51f7d1cfc subject appears only in this session's git-log output. |
| unhappy-path (pass 1) | session 7b61980a | RAISED K2 (UP-3), UP-1, UP-2, UP-4, UP-5 | ledger raising rows; /private/tmp/gov-p16/gate4-findings.md |
| compliance-officer (pass 1) | session 7b61980a | raised COMP-3 | ledger |
| governance orchestrators, passes 1-3 | sessions 7b61980a, 850374e6, de36fcb1 (+ workflow-orchestrator subagents) | ARGUED UP-1/UP-2 MEDIUM, UP-4/UP-5 refutations (unsigned) and K2 status | /private/tmp/gov-p16/gate6-and-adjudication.md, gov-p16-final/disposition-trail.md |
| K2 requester | session fd5624ed (18:05:36-18:12:36Z) | enlisted the K2 adjudicator; no `git commit`; condensed the ruling into .cache/reviews/packet16-k2-adjudication-f6db4b2f15.txt | transcript; condensed text checked against the adjudicator's own final message (VERDICT: REJECT, conditions 1 and 2, same wording) |
| K2 workflow-orchestrator | agent afd8c34b21ffcc9df (spawnDepth 1, parent fd5624ed) | intermediary | subagents/*.meta.json |
| K2 adjudicator | enterprise-architect agent aac5fb7604790d8bd (spawnDepth 2, model claude-fable-5-2) | SIGNED K2 ruling | meta.json parentAgentId afd8c34b21ffcc9df; appears in no earlier K2 material; transcript has no UP-1/2/4/5 mention |
| This governance session | fee4c06d (started 19:31:26Z, after every commit) | recorder; spawned pass-4 reviewers | — |
| Fresh adjudicator | enterprise-architect agent afc5650fa815312e0 (model claude-fable-5-2, spawned by fee4c06d) | SIGNED UP-1/2/4/5, COMP-3, CO9-1/2 rulings | roles/adjudicator-up/report.md |
Independence of both adjudicators is ASSERTED, not enforced: both are subagents of Claude sessions acting for the
owner. Neither spawning session authored a commit. No owner waiver exists or was used.

## K2 ruling conditions (verified this pass)
1. Ledger row: recorded (disposition `rejected`; exact signed phrase "rejected (inapplicable — trigger wholly
   outside the supported population)" preserved in adjudication_rationale because the closed enum admits no suffix;
   band HIGH, provenance introduced unchanged; full ruling text embedded, per CO9-2's condition). Spawning session
   fd5624ed is not the authoring session (table above).
2. Clause-8 doc fix: met at c51f7d1cfc upgrading.md:20; re-reviewed by docs-writer and security-guardian (both: met),
   concurring architect, dsl-engineer, consistency-auditor, unhappy-path, enterprise-readiness, compliance-officer.
Class-level residual (#3894: unenforced contract + warn-only boot check, pg_migration_runner.cpp:459-478,
ADR-0012:394, postgres-store-playbook.md:667) is documented in upgrading.md:20 and in the K2 row's rationale; it is
NOT accepted. No separate gating row was created for it (the ruling places it outside its scope). Whether #3894 is
still open is unverified offline (P4-3894-1).

## Executed evidence this pass (all read-only / disposable)
| who | what | result |
|---|---|---|
| cpp-expert | literal lexer + JSON parse of both edited literals and the whole openapi_spec() chain; Apple clang 21 `-fsyntax-only` of mcp_server.cpp and rest_api_v1.cpp | well-formed; valid JSON; max piece 14,777 B < MSVC 16,380; exit 0 both (7 pre-existing warnings in rest_api_v1.cpp, none on edited lines). GCC/MSVC not run; not the meson flags. |
| security-guardian, dsl-engineer, happy-path | compiled quantified_matcher probes at c51f7d1cfc | new tool text true for JSON, declared-column, Echo-framed; count_where >1 never selects |
| fresh adjudicator | two probes from unmodified quantified_matcher.cpp | UP-4: 20/20 identical verdicts under duplication; UP-5 quantified: lost frames -> CoverageUnproven/RowBound/Malformed |
| compliance-officer | read-only query of ~/.local/share/yuzu/test-runs.db | 0 rows at c51f7d1cfc, 17484880de, f6db4b2f15 |
NOT run: meson build, Catch2, PostgreSQL, REST/MCP end to end (no supported server), GCC/MSVC, chaos CH-2R/CH-4R,
older-server reproduction (out of contract; forbidden by brief).

## Resource Ledger (C++ in range)
Two string-literal edits: mcp_server.cpp:1773 (element of `static const ToolDef kTools[]`, static storage) and
rest_api_v1.cpp:2973 (raw-string piece of the function-local `static const std::string spec`). No fd, HANDLE,
SOCKET, FILE*, sqlite3*/stmt, OpenSSL, BCrypt, C-string allocation, thread, callback, subprocess, mapped library or
temp path. Confirmed by cpp-safety; no policy floor.

## Ledger correction (lint error fixed at source)
- Cause: tools/build_ledger.py (pass 1-2 generator) stamped rows synthetically at start+1 s per row (18:15:52Z ..
  18:17:23Z) although all 92 rows were written at ~18:15:51Z. UP-1 correction #1 (real 18:15:59Z) therefore sorted
  BEFORE its raising row (stamped 18:16:34Z), and the strict lint reported `native-mutated` on UP-1.
- Fix: the generator now stamps true wall time with 1-µs tie-break steps, never ahead of the clock
  (tools/build_ledger.py, diff vs /private/tmp/gov-p16-final/tools/build_ledger.py). Re-emitted with
  YUZU_LEDGER_EPOCH=2026-12-04T18:15:51Z (the original run's true start = first stamp − 1 s): rows 1-92 are
  content-identical to the prior file except `recorded_at` (scripted field-by-field comparison: 0 diffs). Rows 93-131
  copied verbatim. True event order restored; UP-1 severity_native "HIGH" unchanged (the reporter's word).
- Audit history: prior file preserved unmodified, sha256 3be5237fb1be76549ebbe0c6b1f34476cfd9460606012c0225a913b9c2bbb27a
  (/private/tmp/gov-p16-final/ledger/). Pre-pass-4 corrected base kept at ledger/.pre-pass4.bak.
- A first pass-4 append wrote `exposure: "unresolved"` (scalar) on CO9-1/CO9-2; lint flagged it; the script was
  fixed to `["unresolved"]` and the append re-run from .pre-pass4.bak before anything was published.
- Final: ledger/8608-packet16-quantified-matchers.BoAf55.jsonl, 164 rows, 115 findings, sha256
  4a2d5772852605c793a12fc2014c288257267f213e3ada783d3115e6a1eb8d46; lint OK (rc 0); park check rc 4 (clean).
- Not committed (read-only repo; COMP-4 stays open).
