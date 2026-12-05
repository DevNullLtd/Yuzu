# Packet 1.6 Gate 8 — fill-pass fix for UP-2 (947bad1d2d..8641ed3349)

Signed: Claude Opus 5.5 (claude-opus-5-5), governance orchestrator/recorder, session a00d19d7, 2026-12-05.
I authored none of the commits under review. Every reviewer below was spawned by this session, so independence is asserted, not enforced.
Scratch only. No repo, GitHub, CI, VM, push or build actions were taken. The only executions were `git show`/`git diff`, sha256 hashing of the external evidence files, the advisory ledger linter run over a scratch copy, and the reviewers' throwaway probes under `roles/`.

## Decision

**Gate does NOT pass yet.** UP-2 is FIXED (independently adjudicated), but two blockers remain from this round, and one pre-existing HIGH needs an owner ruling.

| Blocking | Why | Fix (scratch-proposed, not applied) |
|---|---|---|
| G8F-LEDGER-1 | Policy floor: Resource Ledger omission on a C++ diff. The committed ledger still says there is no new thread. | Append `resource-ledger-pass5.md` (written for pass 6) to `governance.d/...resource-ledger.md` |
| G8F-EVID-1 | HIGH (I3/E3, recorder-derived): `fill-pass-validation.md` overstates its closure evidence and is not reproducible from the repo. | Reword the "27 sweeps", "scheduler joined" and transient-test claims; record the sha256s (in `evidence-sha256.txt`), the sha, `SELECT version()` and the command; commit the harness or label it scratch. Docs/evidence only, no code. |
| G8F-REAP-RESID-1 (pre-existing) | HIGH (I3; E4/E5/E0): an agent whose frames are all reaped while its set stays pending at least a full retention period vanishes silently. Not introduced or worsened by this range. | Owner ruling: fix, or record a scope decision. Not filed (no GitHub this run). |

## UP-2

FIXED in c204258208 and in b3f97c6724, on the **code leg only**. The adjudicator was an enterprise-architect agent on claude-fable-5-2, spawned cold and shown no other review. Its report is `roles/adjudicator-up2/report.md`.
- I5(b) no longer applies: no security or data-integrity work waits on the walk. Attempts are capped and end in `mark_failed`. Removing the walk from the tick does the job the budget criterion was meant to do.
- The measurement leg is NOT met: the evidence never runs the daemon tick under injected failures. The chaos agent's claim that CH8-1 gates the push is therefore not adopted, since the settlement criteria were either-or. CH8-1 is recommended as P1.
- Slice 2 provenance, UP-1 and every other previously open row are untouched and stay open.

## Verified clean
- **Lifetime:** `~future` blocks, and `stop()` joins the maintenance thread (12584) before the tracker, stores and pool are reset.
- **Races:** worker versus GC, pin, delete or a peer replica is safe because of the `status='pending'` guards.
- **Forensics tier:** the tier filter still applies on every path.
- **No false empty:** `read_failed` is never published as an empty membership.
- **Retry cursor:** the same keyset cursor is used on every attempt.
- **Retention:** cadence holds and the clock guards are unchanged.
- **Moved code:** the moved body is equivalent under `git diff -w`.
- **Combined branch:** it preserves 1.6 retry and join, the 1.7 keyset, fence and budget, and the 1.2 independent GC.

## Resolved this round
- G8F-CE-1: REFUTED. The tick's `catch (...)` at `server.cpp:21564` catches the non-std throw; the recorder checked the line.
- G8F-UP8-2 and G8F-UP8-11: REFUTED by the independent investigator (`roles/investigator/report.md`).

## Non-blocking (SHOULD)
G8F-RETRY-1 (no backoff, so a failover terminally fails sets; 5 independent wave-1 reporters), G8F-DOC-1 (fragment and operator docs omit the new `failed`), G8F-CONTRACT-1 (OpenAPI/REST "reason in log" is false and the branch is silent), G8F-TEST-1 (no test drives the server wiring; combined lacks the 8641ed3349 test), G8F-BUDGET-1 (standalone pass has no budget or liveness signal), G8F-REWALK-1, G8F-LEDGERLABEL-1 (pass-5 rows say "PROPOSAL only" but are committed). Also combined-only: the first set of a pass is not covered by the 1 s budget (synthesis S-12).
NICE: G8F-COMMENT-1, G8F-REGISTRY-1, G8F-ASYM-1, G8F-METRIC-1, G8F-STOPFLAG-1, G8F-COMB-1, G8F-SHUTDOWN-1.

## Orchestrator rulings (not de-escalations of any recorded row)
- **Resource ledger:** the floor applies until the committed ledger is updated.
- **DW-1 changelog floor:** not adopted, because the PR's fragment exists. The content gap is I7 MEDIUM.
- **CO8-1 claimed floor:** not adopted, because it cites a memory rule rather than a closed source. The finding still gates as derived HIGH, consistent with that rule.
- The remaining 15 band disagreements are listed in `synthesis.md` (D-1..D-15) and left unresolved.

## Deliverables (all in /private/tmp/gov-p16-fillpass)
- `proposed-ledger-rows.jsonl`: 24 append-only rows, pass_ordinal 6. The linter run over the full ledger plus these rows exits 0, and the park check exits 4 (clean).
- `resource-ledger-pass5.md`: append block for the committed resource ledger, with evidence sha256s.
- `gate1-change-summary.md`, `synthesis.md` (37 provisional clusters plus verbatim appendix), and `roles/*/report.md` (17 reports).
- `scripts/gen_rows.py`: the row generator. It opens its output exclusively, and timestamps are wall-clock.

Deviation: the shared severity preamble was supplied as a file each agent had to read and quote back, not pasted inline. Every agent echoed its assigned line.
