# Gating verdict — packet 1.6 (#8608), Gate 8 pass 4 at c51f7d1cfc: **FAIL**

Read rule: field-wise last-write-wins by recorded_at across rows sharing a finding_id; attestation fields exempt
(tools/live_view.py -> live-view.tsv). Lint OK; park check clean.

## Live gating rows (3)
1. **UP-2** — HIGH/BLOCKING, introduced. Upheld by the fresh independent adjudicator on I5(b): an uncapped retry of a
   walk of up to ~12,500 queries on result_set_maint_thread_, which also runs the retention reaps and the
   deadline sweep. It clears only through one of two routes:
   - code: a per-set attempt cap or backoff ending in mark_failed, plus a per-tick walk budget or a resumable cursor;
   - or the in-contract CH-2R measurement (roles/chaos-injector/report.md), run on a supported server, then
     re-adjudicated.
2. **UP5-LEGACY** — HIGH (I3, E5, likely), pre-existing.
   - The legacy column/op/value and echo_rows_ge matchers record a false negative after a RUNNING drop, a failed
     tracker upsert and a server restart. The restart sequence is unconfirmed.
   - The adjudicator surfaced it and did not dispose of it.
   - It is open at its derived band. No ruling in this run says whether a pre-existing HIGH on code this packet does
     not touch gates the packet. That needs a fix, the CH-4R reproduction, or a separate non-author ruling.
3. **P4-SPEC-1** — speculative I3 (Echo duplicate-frame plus lost-frame case). This is a mandatory investigation: it
   must resolve to verified, likely or refuted before the gate passes.

## Closed this pass (with who closed it)
- **R3-SG8-1:** fixed by c51f7d1cfc. Eight reviewers confirmed it in the pass-4 wave.
- **R3-ARCH8-1:** fixed in the tool text, confirmed by probes. The remainder is P4-DOC-1, which is SHOULD.
- **K2:** `rejected`, per the independent signed ruling of agent aac5fb7604790d8bd.
  - Both conditions were verified met.
  - The band stays HIGH and the provenance stays introduced.
  - This is not a risk acceptance. The #3894 class residual is documented, not accepted.
- **COMP-3:** reconciled separately by the fresh adjudicator (agent afc5650fa815312e0). The in-contract facet was
  fixed in f6db4b2f15. The out-of-contract remainder is `rejected` (inapplicable), with the band staying HIGH.
- **UP-4, UP-5:** `refuted` by the fresh adjudicator, with probe evidence. UP-5's legacy-kind residual was split out
  as UP5-LEGACY.
- **UP-1:** de-escalated to MEDIUM/SHOULD by the fresh adjudicator (E2 declined). It stays open.
- **CO9-1, CO9-2:** raised this pass. They derived HIGH because EXPOSURE was unresolved. The adjudicator
  de-escalated both to INFO/NICE. CO9-2's condition (the full rationale text inside the ledger) is met.

## Also blocking release of the gate, beyond the derived-band rows
- **54 NICE and 37 SHOULD rows are still `open`.**
  - "Open is not a resting place": each needs a terminal disposition (fixed, filed, linked or parked) before the gate
    passes.
  - Filing and dedupe need GitHub, which is outside this run. No issue was filed or searched.
- **COMP-4:** the ledger is not committed under governance.d/ (the repo is read-only for this run). Per CO9-2, until
  the ledger lands with the PR, the K2 and COMP-3 dispositions are unretrievable by a third party.
- **R3-CO8-1:** no executed test evidence is tied to HEAD. test-runs.db has 0 rows for this range.
- **Integration routes:** the REST and MCP routes need a supported server, and none was available.

## No waiver
No `waiver_rationale` is recorded anywhere, and no owner waiver exists. Both adjudicators state that their
independence is asserted, not enforced.
