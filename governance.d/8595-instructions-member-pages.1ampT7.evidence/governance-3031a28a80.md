Both agents are still running. I'll write the reconciliation report once they finish.

I checked the adjudicator's S03 claims against the source and they hold:

- IDs are generated only by `rs_%011llx%016llx` (`result_set_store.cpp:123-138`, with one call site at :355), so every ID is fixed-width lowercase hex.
- `member_set_owned` has no `device_id` predicate and no cursor.
- The `ON CONFLICT` probe at :284 runs after deduplication in C++.

Still waiting on the Gate 8 orchestrator.

I've confirmed the lineage trap in the source. The GC sweep (`result_set_store.cpp:1503-1506`) deletes unpinned expired sets without checking for children, and `parent_id` is declared `ON DELETE SET NULL` (:171). Waiting on cpp-safety and dsl-engineer.

cpp-safety passed, with one note (NICE). dsl-engineer is still running.

# Packet 1.3 Gate 7 reconciliation and Gate 8 re-review of `f28caafc46..3031a28a80`

**Verdict: FAIL.** None of the six open blockers can be released. The adjudication supports de-escalating only one of them, g8-S03, to LOW. The fix commit itself adds one new blocker: the new runbook's recovery procedure misses child sets whose parent has expired.

The run was read-only. Nothing was edited, committed, pushed or sent to GitHub, and I did not fetch. The governance skill and CLAUDE.md match the cached `origin/dev`. The four routed-concern tables differ from it, but only by this branch's own edit to the Device-CI collation row and by rows that exist only on dev, none of which match the fix diff's paths. The branch is 550 commits behind the cached dev.

## Evidence checks (done myself)
- **Linux source manifest:** all 22 paths match `git show f28caafc46:<path>` byte for byte.
- **ICU run (macOS):** the three source hashes in the ICU environment file match `f28caafc46`. The XML reports 993 successful assertions, 0 failures and 0 skips, with no case skipped. It includes the version-mismatch/unreadable-version, invalid-index and catalog-fault refusal sections. This closes g8r3-K3 (CH-7) on that machine and PostgreSQL version.
- **Linux suite log:** it only summarises shards (31 OK). It shows no per-test skip counts, so it does not separately prove the refusal tests ran on Linux.
- **Adjudicator's S03 claims:**
  - Set IDs come only from `rs_%011llx%016llx` (`result_set_store.cpp:123-138`, used once at :355).
  - `member_set_owned` has no `device_id` predicate and no cursor.
- **New lineage blocker:** I confirmed the mechanism. `parent_id … ON DELETE SET NULL` (:171), and the GC sweep deletes unpinned expired sets with no check for children (:1503-1506).

## Adjudication

The adjudicator was the `enterprise-architect` agent (sign-off: "independent adjudicator, Gate 7 packet 1.3, 2026-12-04"). It neither raised nor argued any of these findings. Two limits on that independence:
- It is an AI agent, not a human.
- I launched it from this review session. Its independence is asserted, not enforced.

| Finding | Ruling |
|---|---|
| **g8r3-K1** | **Stays HIGH; no de-escalation.** The code gives the right result when the D71 sequence is followed. K1's trigger, refreshing the version before rebuilding indexes, falls outside that sequence. But that only limits scope, and Test 2 does not apply to a gating finding. Add I2 to the impact, because the short child is stored durably. Being outside the supported procedure does not prove the bad outcome can't happen (no E6): the new runbook itself describes the missed-maintenance case. |
| **g8r3-UP2** | **Stays HIGH.** D71's text presupposes that the operator knows a locale change happened. In UP2 nothing signals one. |
| **up-1** | **Agrees** that the remainder is exactly K1+UP2. It should close once both have `fixed` rows. |
| **g8-S03** | **De-escalation to LOW authorized.** Facts: I3, exposure E5+E6, `likely`, `pre-existing`. E7 does not apply: this is production code fed production data. It can be deferred to an issue, and roadmap parking stays barred because it carries I3. The issue must also name `contains` (:739-741) and the public `members_checked` keyset; this ruling does not cover those two. |

**Sufficiency:** D71 together with this adjudication does **not** release K1 or UP2. D71 approves a maintenance precondition; it is not a merge waiver. Rows 63 and 64 name the git author as adjudicator, so they fail the self-naming check.

**What must change:** in `build_members_page_sql`, or a dedicated producer statement, compare `device_id COLLATE "C" = ANY($2::text[])` without paging. Matches are already capped by the 5,000-row inventory candidate limit, so paging gains nothing here. Keep the same-transaction check and the refusal tests, as D71 requires. Then correct ADR-0036 and `server-admin.md` where they say the indexed keyset "relies on" the maintenance sequence. That closes K1, UP2 and up-1 together.

## Gate 8 re-review of the fix diff

Reviewers:
- The orchestrator ran security-guardian, docs-writer, cpp-expert, sre, compliance-officer, consistency-auditor, enterprise-readiness and architect.
- It omitted the routed cpp-safety and dsl-engineer reviews, so I ran both afterwards.
- happy-path and unhappy-path were skipped because the only C++ change is a comment.

Mechanical checks:
- The ledger lint exited 0.
- The park probe exited 4, which is the clean result.

**Closed by `3031a28a80`:**
- External H1: `upgrading.md:400` now carries the fresh-deployment sentence and no longer says "no migration".
- External M2: SQLSTATE 42501 returns `RESULT_SET_CATALOG_PERMISSION_DENIED` with a null retry hint, on both REST and MCP.
- E-2 (changelog).
- The stale `.hpp` comment. cpp-safety confirmed the new one is true and the resource-ledger line is correct.
- g8r3-K3, from the ICU run above.

**New blockers:**
- **g8r6-A1 (HIGH, introduced):** `server-admin.md:5128-5136`. The recovery procedure tells operators to follow `parent_id` to find affected children. Once an unpinned parent expires (default TTL 1 hour), the GC sweep deletes it and its children's `parent_id` becomes NULL. A pinned short child then reads as an unaffected, parentless set, and the operator resumes using it, including under `NOT`. Derived as I4+I3, exposure E3+E5. Found independently by architect and dsl-engineer.
- **g8r6-S08 (gating pending adjudication):** "Suspend scope use" names no mechanism, and none exists. Delete or TTL expiry destroys the very lineage and device lists the procedure then needs. Schedules can't be edited, only disabled, deleted and recreated. sre rates this HIGH (I4); dsl-engineer rates it MEDIUM (I7). Under the runbook the disagreement resolves upward.

**g8-S02:** three of its five sub-items are met: children are suspect, same-version change, and reindex after a libc/ICU update. The other two are partial:
- **Finding the sets:** the doc gives no unit for `created_at` (epoch seconds), no `source_kind='inventory_query'` and no source for when the window started.
- **"Compare":** no members route is named.

It stays BLOCKING. Recording it as SHOULD would be a de-escalation, and no one has authorized that.

**g8r5-L1:** still open. The new rows are anchored at a commit, but no row is anchored at the head `3031a28a80`, and rows 63/64 stay as history. It becomes fixable once a head-anchored row is committed.

**Non-blocking items to fix alongside:**
- MEDIUM: catalog privileges appear only in the failure paragraph, not in provisioning docs.
- MEDIUM: the external-review transcript has no review id or URL and no hash.
- MEDIUM: "31 successes" in the verification note counts shards, not test cases.
- LOW: the 42501 sentence should be limited to the catalog read.
- LOW: the privilege list is missing `current_database()`, `regclass` input and USAGE on `pg_catalog`.
- LOW: the pre-trim log hash can't be reproduced from the committed copy.
- LOW: "D71 applies to…" is the recorder's reading, not D71's text.
- INFO: the evidence files contain your machine name and home-directory paths.

## Proposed JSONL supersessions (not written)

Shared fields for every row: `"schema_version":1`, `"run_id":"8595-instructions-member-pages.1ampT7"`, `"recorded_by":"claude-governance-lead (packet 1.3 Gate 7/8 local review)"`, `"recorded_at":"2026-12-04T17:30:17Z"`, `"pass_ordinal":0`, `"reviewed_at_sha":"3031a28a80; merge-base 93bc3c4e5b"`, `"commit_range":"93bc3c4e5b..3031a28a80"`. Each line below shows only its own fields.

**The one de-escalation (g8-S03), with every fact restated:**
```json
{"finding_id":"g8-S03","disposition":"open","severity_mapped":"NICE","impact":["I3"],"exposure":["E5","E6"],"epistemic_status":"likely","provenance":"pre-existing","policy_floor":null,"classification":"truth-contradiction","adjudicated_by":"enterprise-architect (independent adjudicator, Gate 7 packet 1.3, 2026-12-04; AI governance agent launched by a review session, not the authoring session; did not raise or argue S03; separation applied: de-escalation rule, non-author)","adjudication_rationale":"Wrong outcome structurally unreachable at the three named sites. (a) ids come only from generate_id (result_set_store.cpp:123-138, sole assignment :355) as rs_ + 27 fixed-width lowercase hex, whose order is collation-version-invariant, so a first-column B-tree range for one set stays contiguous. (b) member_set_owned (:765-776) joins on result_set_id only, has no device_id predicate and no cursor. (c) ON CONFLICT DO NOTHING (:284) can only miss an existing byte-equal duplicate; members are deduplicated in C++ first (:336-349, :1124-1135), create uses a fresh id, and materialize is guarded by status='pending'. E7 not applicable (production code and data). Reasoned, not measured: CH-3 on disposable PostgreSQL is the definition of done for the issue. Not covered: contains (:739-741) and the public members_checked keyset. D71 not relied on.","summary":"De-escalated to LOW by an independent adjudicator; to be superseded to deferred-to-issue #N restating impact and severity_mapped once filed. roadmap remains barred (I3)."}
```

**Restatements at head (no de-escalation):**
```json
{"finding_id":"g8r3-K1","disposition":"open","severity_mapped":"BLOCKING","impact":["I3","I2"],"exposure":["E3","E5"],"epistemic_status":"likely","provenance":"newly-reachable","summary":"Independent adjudication 2026-12-04: stays HIGH; adds I2 (short child stored durably as complete). Correct under the D71 sequence, but the out-of-order refresh trigger is scope only; Test 2 is closed to gating findings; no E6. D71 plus adjudication releases nothing. Exit: unpaged device_id COLLATE \"C\" = ANY producer statement with refusal tests retained, ADR-0036/server-admin 'relies on' wording corrected."}
{"finding_id":"g8r3-UP2","disposition":"open","severity_mapped":"BLOCKING","impact":["I3","I2"],"exposure":["E5"],"epistemic_status":"likely","provenance":"newly-reachable","summary":"Independent adjudication: stays HIGH; D71 text presupposes a detected locale change. Note: recorded-null gives NotApplicable (pg_collation_check.cpp:25-26), so a provider that records no version has no detection; shipped Debian glibc/ICU records versions. Same exit as g8r3-K1."}
{"finding_id":"up-1","disposition":"open","severity_mapped":"BLOCKING","impact":["I3"],"exposure":["E3","E5"],"summary":"Adjudicator concurs remainder = g8r3-K1 + g8r3-UP2; close after both are fixed."}
{"finding_id":"g8-S02","disposition":"open","severity_mapped":"BLOCKING","impact":["I7"],"exposure":["E3"],"summary":"At 3031a28a80 server-admin.md:5119-5138: sub-items children-suspect, same-version, reindex-after-libc/ICU MET; set identification PARTIAL (no created_at unit, no source_kind literal, no window source); compare PARTIAL (no members route). Not de-escalated."}
{"finding_id":"g8r5-L1","disposition":"open","severity_mapped":"BLOCKING","impact":["I3"],"exposure":["E0"],"summary":"Partial: rows from 2026-12-04 anchor commits. Becomes fixable once a review row anchored at the head is committed; rows 63/64 remain as history."}
{"finding_id":"g8r3-K3","disposition":"fixed","severity_mapped":"SHOULD","impact":["I6"],"exposure":["E4"],"summary":"Fixed by evidence: store-icu-f28caafc46.xml, 993 assertions, skips=0, refusal sections present; sources hash-match f28caafc46. Linux leg shard-level only."}
```

**New findings:**
```json
{"finding_id":"g8r6-A1","reporter":"architect","source":"governance-agent","file":"docs/user-manual/server-admin.md","line":5128,"severity_native":"MEDIUM","severity_mapped":"BLOCKING","trigger":"missed maintenance; unpinned suspect parent expires (GC result_set_store.cpp:1503-1506) so pinned child's parent_id is NULLed (:171 ON DELETE SET NULL)","impact":["I4","I3"],"exposure":["E3","E5"],"epistemic_status":"verified","independent_reporters":2,"policy_floor":null,"provenance":"introduced","classification":"truth-contradiction","classification_rationale":"Runbook's parent_id walk silently omits descendants of expired sets; dsl-engineer found it independently (not shown the architect report). Native MEDIUM disagrees with the derived HIGH.","summary":"Recovery procedure misses children of expired parents; operator resumes use of short sets. Fix: state parent_id is insufficient; export lineage before any delete or expiry; add a source_payload.scope_input_id route (verify in code first).","disposition":"open"}
{"finding_id":"g8r6-S08","reporter":"sre","source":"governance-agent","file":"docs/user-manual/server-admin.md","line":5127,"severity_native":"HIGH","severity_mapped":"BLOCKING","trigger":"operator follows 'suspend scope use'; only lever is result_set.delete or TTL, which destroys lineage and stored lists","impact":["I4","I7"],"exposure":["E3"],"epistemic_status":"likely","independent_reporters":2,"policy_floor":null,"provenance":"introduced","classification":"absence","classification_rationale":"sre I4 HIGH vs dsl-engineer I7 MEDIUM; resolved upward pending adjudication.","summary":"No suspend mechanism exists; schedules have no edit route. Fix: say suspend = disable dependent schedules and pause ad-hoc use; record device lists and lineage before deleting.","disposition":"open"}
```

## What must still change before Gate 8 can pass
1. **Code:** the `COLLATE "C"` producer fix plus a test, then an ADR-0036/runbook wording fix. That closes K1, UP2 and up-1. This is the only route the runbook leaves, short of withdrawing or re-cutting the packet.
2. **Runbook:** fix the lineage trap (A1), the suspend wording (S08) and the two partial S02 sub-items.
3. **S03:** file the issue (GitHub, so your call), then supersede to `deferred-to-issue #N` with impact and `severity_mapped` restated.
4. **Ledger:** commit a review row anchored at the head (closes L1), and terminal rows for g8r4-C1 and g8r4-A1, which reviewers report resolved at the head but which I didn't verify.
5. **Next round:** after those changes, run Gate 8 again on that fix diff. Include the routed cpp-safety and dsl-engineer reviews this time.
