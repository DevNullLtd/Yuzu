**Verdict: FAIL.** Commit a34a312d2f puts the steps in the right order: start the backup first and pause in parallel. But the backup section it links to can't support the new procedure. 12 blocking items remain open across the six IDs you asked about and the new findings.

All 11 review roles ran as separate subagents under an actual workflow-orchestrator: security-guardian, docs-writer, architect, dsl-engineer, happy-path, unhappy-path, consistency-auditor, chaos-injector (a plan only, no execution), compliance-officer, sre and enterprise-readiness. Nothing in the repo or wiki was changed. There were no network, GitHub, VM or CI actions, and no exploit testing.

## Target IDs

| ID | Instructed by the runbook, or old code? | Verdict |
|---|---|---|
| **S08** | Runbook | **Partly fixed, stays open.** The order is fixed (server-admin.md:5128-5133) and pinning is no longer how sets are preserved. Reviewers split 4 "fixed" to 6 "partly". Still open because of dw04, X03 and X13. |
| **C3** | Runbook | Follows S08; open. |
| **X01** | Old code | All 11 reviewers agree the runbook no longer relies on pinning. The only "pin" left is "without waiting for owners to pin", and old membership now comes from the snapshot. It stays a HIGH, already-existing code defect. "A pinned set cannot be deleted" lives at rest_api_v1.cpp:1861, outside this diff; mcp.md, scope-walking-design.md and roadmap.md also still make that promise. Whether X01 still blocks this docs-only range is left open, not waived. |
| **X02** | Runbook | **Fixed**, and nobody disputed it. The backup needs no owner. It is safe only if the dump starts within an hour of the last dispatch, which is now g8r8-dw04. |
| **X03** | Runbook | **Still blocking (HIGH).** A replacement created under the old name takes over live name references before anyone has verified it. If the replacement expires, the name falls back to the old suspect set. The only way to retire a name is to delete every set that carries it. Aliases belong to one owner, and the text doesn't say so. |
| **X26** | Runbook, now wider | **Not resolved; still blocking.** Under the new text the DBA, host root, whoever holds the dump file and anyone who can read the scratch database can reach `source_payload`. security-guardian found that instruction parameters are stored verbatim (rest_api_v1.cpp:17143), which contradicts the redaction claim in sensitive_instruction_params.hpp. That makes it a candidate for the secrets-at-rest policy floor (ADR-0010). |

**X06 rises to HIGH (blocking).** I checked this myself. The only restore recipe in the linked section is `pg_restore --clean --if-exists` against the live database (server-admin.md:5306-5311). That contradicts "restore only to an isolated scratch database".

**Other old-procedure findings.** X21 is fixed per consistency-auditor; that is waiting for independent confirmation. a34a doesn't change X05, X07, X13, X17, X19, X20, X22 or X27. D71, K1, UP2, up-1 and L1 were not touched.

## New findings

**Blocking (HIGH):**
- **dw04:** the dump must start within an hour of the last dispatch (band disputed).
- **dw01:** the dump covers the whole database, not just the result-set tables.
- **co01:** no way to control who holds the dump.
- **co02:** the dump file itself is never disposed of.
- **uh01:** the dump's file name collides with the routine daily dump.
- **uh02:** the dump's file mode and location aren't specified.
- **ar01:** failed or pending sets are called "complete" (band disputed).
- **hp02:** no rule for what to do when memberships differ (band disputed).
- **uh03:** the lineage walk doesn't say which database to use (band disputed).

There are also 10 MEDIUM findings and one wording nit; they're listed in `synthesis.md`. A suspected duplicate-member issue (uh05) was refuted from the code and kept out of the rows.

## Ledger state and next steps

The prior run's raising rows (the C and X series) and its two evidence files are still uncommitted. The committed ledger has 99 rows and none of them. In order:

1. Commit the prior run's 37 proposed rows and both untracked evidence files, under the conditions attached to the L1 approval.
2. Then append the 26 new superseding rows. They mark six existing findings as still open or raise their band; the other 20 are new findings. None weakens a band or carries a self-made sign-off. `recorded_at` is 2026-12-04T22:06:41Z (the current time when written) and the SHA is the full a34a312d2fe4384460254d403682df02ea8a3a1c.

**These need sign-off from someone other than the author, so I left them out of the rows:**
- S08 and C3 → fixed
- X02 → fixed
- X21 → fixed
- Any change to X01's blocking status or origin
- Moving X26 off an unknown exposure
- The uh05 refutation
- Raising ca01 to HIGH
- The four band disputes above

**Checks:** on a 162-row trial copy (99 + 37 + 26), the ledger lint exits 0 and the parked-finding check exits 4, which is the clean result. The first lint run failed because three rows changed the reporters' own severity words, which the linter treats as fixed. The orchestrator removed those fields; the new bands are carried in the mapped severity and the rationale.

Files are in `/private/tmp/gov-p13-a34a/out/`:
- `synthesis.md`
- `proposed-superseding.jsonl`
- `reports/` (11 files, one per reviewer)
