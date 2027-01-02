# Governance 3031a28a80..872e2a3f7a: FAIL, with 4 blockers in scope

The orchestrator was launched (agent `a03385f6ae12decd8`) and ran 11 separate reviewer agents: security-guardian, docs-writer, architect, dsl-engineer, consistency-auditor, happy-path, unhappy-path, chaos-injector, compliance-officer, sre and enterprise-readiness. Each has its own agent id. D71 was not reopened. Nothing was written to the ledger and nothing touched the network.

## Named findings

| ID | Ledger status now | Effect of this diff | Who confirmed it |
|---|---|---|---|
| **g8r6-A1** | open, blocking | **Resolved.** The doc now names the lineage loss and says to treat sets whose lineage can't be proved as suspect. | architect (original reporter); no other agent reopened it |
| **g8r6-S08** | open, blocking | **Disputed, so not resolved.** security-guardian, dsl-engineer and docs-writer say resolved. sre, the original reporter, says only partly: pausing starts the 1-hour clock that deletes unpinned sets, and the doc never says to pin first. | Split |
| **g8-S02** | open, blocking | **Resolved.** The unit, the literal value, the source of the window and the members route are all stated now. | sre (original reporter), security-guardian (checked against code), docs-writer |
| **g8r5-L1** | open, blocking | **Partly fixed.** The new rows point at a real commit. Rows 63 and 64 still give "Nathan, product owner" as `adjudicated_by` and still have `tree:` anchors. Those fields can't be overridden by a later row, and no row naming an independent adjudicator has been added. | compliance-officer, consistency-auditor |

## Remaining blockers

1. **C1 (uh-01), HIGH.** If the set is deleted between `load_owned` and `members_checked`, the members route returns 200 with an empty list and no cursor. That looks exactly like a real end of list, so the doc's step "export before expiry" (`server-admin.md` ~5132) can silently give a short export.
   - The two calls are separate reads (`rest_api_v1.cpp` lines 17503 and 17544).
   - `ResultSetStore::get()` (`result_set_store.cpp:439-456`) has no expiry filter. I checked this in the source myself.
   - Two agents found it independently (unhappy-path, then chaos-injector from its own code trace), and three others repeated it.
2. **C2 (uh-02), HIGH.** The doc (~5129-5131) says to find when the problem started from "host package or image deployment history". It doesn't say this means the PostgreSQL server host.
   - On managed PostgreSQL, after a failover, or if the operator reads the Yuzu image instead, they get a confident but wrong start time.
   - The "start unknown" fallback then never applies.
   - Found by unhappy-path, chaos-injector and enterprise-readiness.
3. **C3 (sre-01 / sg-01), HIGH but disputed.** The doc has no "pin, or take a PostgreSQL backup, before pausing" step and doesn't mention the 1-hour expiry. There is a 50-set pin limit, so above that a backup is the only way to keep the sets.
   - sre rates it HIGH (harmful guidance plus data loss).
   - security-guardian rates it MEDIUM (missing documentation).
   - It keeps **S08** open.
   - One pin-first sentence would satisfy both reviewers and would also reduce C1.
4. **g8r5-L1.** This needs a new `fixed` row with a full commit SHA, an `adjudicated_by` who is neither the author nor whoever records the row, and a rationale saying rows 63 and 64 are not attestations.

Outside this diff, the ledger still has open blocking rows **up-1, g8r3-K1 and g8r3-UP2**. **A1** and **S02** also need closing `fixed` rows.

## Non-blocking (MEDIUM)

- **sre-04:** nothing detects a missed collation repair. The collation-version alerts stop once a refresh has run, even one run too early.
- **hp-01 / er-03:** the doc doesn't say the export is owner-only or what access the operator needs.
- **co-03:** the doc doesn't say how the export should be classified or how long to keep it.
- **er-04:** the doc gives no caution about what can be claimed in a customer security questionnaire.

Various LOW and INFO items were also raised, including the audit-log doc wrongly saying `target_id` is empty on create.

## Ledger checks

- `check-governance-ledger.py` passed with exit 0.
- The check for blocking-class findings parked on the roadmap found none (exit 4, which means clean).

No policy floor was hit: there is no C++ change, `CHANGELOG.md` is untouched, and the changelog fragment is present.

All four routed-concern tables differ slightly from the cached `origin/dev`, and I couldn't fetch a newer copy. The orchestrator compared the matching rows in both versions and found the same agents selected either way.

The quickest path to green is to edit the runbook section around `server-admin.md` 5128-5134 (pin or back up first, name the PostgreSQL server host, warn that an empty final page may be a deleted set), then append the ledger rows. Do you want me to draft those?
