<!-- Source: output of local Claude governance review of 93bc3c4e5b..f28caafc46. SHA-256 of the original text following the blank line: 5058dffb5a279f27c7859951d82dd8c9eb8d4657f26f25befc5189c9f0ed4e37 -->

Seven Gate 2+3 reviewers are running in parallel: security-guardian, docs-writer, architect, cpp-expert, cpp-safety, quality-engineer and dsl-engineer. Gate 4 starts once they report.

The docs review is already recorded above. Still waiting on the other six Gate 2+3 reviewers.

Quality-engineer reported no blocking test findings. One risk carries forward: the D71 refusal tests skip when the test database role isn't a superuser or PostgreSQL is older than 15, and no run log on record shows they actually ran. That keeps g8r3-K3 open. Five reviewers are still running.

cpp-safety found nothing blocking. Its one note: the committed resource ledger wrongly calls the test pool's 150 ms lock timeout a production setting. Four reviewers are still running: security-guardian, architect, cpp-expert and dsl-engineer.

dsl-engineer independently confirms that the K1/UP2 failure is real: under `NOT from_result_set`, a child that is short of members but stored as complete gets more devices targeted than intended. That is HIGH and still within the operator's own reach.

It also argues g8-S03 is weaker than filed. The scope evaluator reads membership in one statement with no keyset cursor, and set IDs are hex. It reads D71 as not clearly covering UP2. Three reviewers are still running: security-guardian, architect and cpp-expert.

cpp-expert passed it. A syntax-only compile with local Apple Clang 21 gave zero warnings, and there are two NICE items. The first is a stale header comment on `matching_parent_members` that doesn't mention the 42501 → `CatalogPermissionDenied` case added by 4acf60b1e3. The second is that member order is now nondeterministic when there is no parent. Waiting on security-guardian and architect.

Architect reports two blockers:

- **The keyset is unnecessary.** Candidates are already capped at the 5,000-row inventory limit, so a single unpaged statement using comparator-independent byte equality (`device_id COLLATE "C" = ANY(...)`) would close K1 and UP2 together.
- **The D71 acceptance cannot release a derived HIGH.** Under the runbook only a fix, a re-cut or an independent rejection can, and the adjudication names the range's own author.

Two of its claims I've checked myself:

- **"R10.2 mandates the keyset" comes from the ledger, not D71.** The phrase appears only in the pass-4 ledger row's rationale. D71 itself says only that the keyset "can rely on" the maintenance sequence.
- **Its provenance call is too strong.** It says the keyset exposure was introduced. The old code already used a keyset cursor for parents over 5,000 members, so newly reachable is the accurate label (dsl-engineer and the pass-2 ledger row agree).

There is also a live disagreement on g8-S02: architect calls it closed, docs-writer says it is still partly open. I'll adjudicate that in the final pass.

Waiting on security-guardian before launching Gate 4.

Gate 4 is running with three reviewers in parallel: happy-path, unhappy-path and consistency-auditor. Gate 5 (chaos) and Gate 6 (compliance, SRE, enterprise-readiness) follow once they report.

The happy-path review passes, with one new LOW item. If a parent is supplied, the inventory query matches nothing and the collation check fails, the request now returns 503 where it used to return an empty 201. That is the safe direction. The periodic device-CI collation check behaves the same after the extraction. Waiting on unhappy-path and consistency-auditor.

I've confirmed it. Three of the ledger's recorded SHAs (`dc0f1eb635`, `d37928a216`, `8226066538`) are git tree objects, not commits, and none matches the tree of any commit in this range. The last reviewed tree, `8226066538`, differs from `ca7cb69d49` in 15 files. No ledger row mentions `4acf60b1e3`, the commit that added the catalog-permission handling. So that commit, and part of `ca7cb69d49`, have never been through a recorded governance pass. This run is the first to review them. Waiting on unhappy-path.

Gate 5 (chaos design) and Gate 6 are now running: compliance-officer, SRE and enterprise-readiness. The workflow-orchestrator synthesis (Gate 6b) and the final per-finding disposition table come after.

Enterprise-readiness found no blocker. It raised three SHOULD items:

- **E-1:** the database privileges the new check needs are not documented anywhere. A hardened role that worked before would now get a terminal 503.
- **E-2:** the changelog fragment omits `RESULT_SET_CATALOG_PERMISSION_DENIED`.
- **E-3:** `rest-api.md` and `mcp.md` should state that drift with an unchanged reported version is not detected.

Still waiting on chaos, compliance and SRE.

Reading the paragraph myself: it does now state the hazard. Operators are told to "compare or recreate affected result sets before using them as scopes, including exclusions". It is still missing three things:

- what to compare against;
- how to find the sets created in the drift window (`created_at`, `parent_id`, the audit rows);
- that a child built in that window is stored as complete but may be missing members.

Waiting on chaos-injector and compliance-officer, then the orchestrator synthesis.

The chaos design is in. It names three scenarios to gate this PR:

- **CH-1:** a real drifted index on a disposable database, verified with `amcheck`, proving the narrowed child.
- **CH-2:** the `COLLATE "C"` fix proven on a table large enough that the planner actually uses the index; a small fixture would be a false green.
- **CH-7:** a run log showing zero skips on the D71 refusal tests.

Everything else goes to follow-up issues. Waiting only on compliance-officer now.

# Packet 1.3 independent governance review: PR #8595, `93bc3c4e5b..f28caafc46`

**Verdict: not clean. Four ledger blockers stay open, plus g8-S02 and one new ledger-integrity blocker.**

The code is sound in what it does. The detectable collation drift is now refused inside the same database snapshot as the reads, and no reviewer found a lifetime or ownership defect. A syntax-only compile with local Apple Clang 21 gave zero warnings. The remaining blockers are an undetectable-drift problem, a runbook gap and a ledger defect. Nothing was edited, committed, pushed, fetched or queried on GitHub.

## Run setup

- **Reviewers:** 15 agents.
  - Gates 2+3 ran as one parallel wave: security-guardian, docs-writer, architect, cpp-expert, cpp-safety, quality-engineer, dsl-engineer.
  - Gate 4: happy-path, unhappy-path, consistency-auditor.
  - Gate 5: chaos-injector.
  - Gate 6: compliance-officer, sre, enterprise-readiness.
  - Gate 6b: workflow-orchestrator synthesis.
- **Routed rows matched:** Device-CI collation gate, scope walking, C++ conventions and ownership, PostgreSQL substrate, agentic-first A1–A5, MCP server, ADR-1005 parity, observability (audit token), unit-test conventions.
- **Deviations from the runbook:**
  - Gates 2+3 merged into one wave. This makes the reviewers more independent, not less.
  - Gates 5 and 6 ran in parallel.
  - The orchestrator worked from my condensed digests, not the full reports.
  - No `git fetch`, because GitHub queries were ruled out. The cached `origin/dev` is 539 commits ahead of the branch, so "this is absent" claims were only checked against that cached copy.
  - No Gates 7 or 8, because the run is read-only.

## PR #8595 H1, M1, M2: cannot reconcile

The text of the formal review (changes requested at `d6ca11ad8f`) isn't anywhere on disk, and I couldn't query GitHub for it. I have not guessed at its content.

The only code commit after that review is `4acf60b1e3`. It makes a PostgreSQL permission error (SQLSTATE 42501) on the collation check return `RESULT_SET_CATALOG_PERMISSION_DENIED` with no retry hint. If H1, M1 or M2 was about that, the current state of that change is:

- **Correct:** REST and MCP behave the same, and the tests use a real 42501.
- **Never governed until now:** no ledger row covers `4acf60b1e3`.
- **Stale comment:** `result_set_store.hpp:373-375` still says a catalog error returns `DbError`. Three reviewers found this independently.
- **Audit gap:** the permission case is audited as `store_degraded`, the same token as a transient fault, and no test checks that audit detail.
- **Undocumented privileges:** nothing says which grants the PostgreSQL role needs, so a hardened role that worked before now gets a terminal 503.

Paste the H1/M1/M2 text and I'll map each one properly.

## D71

D71, as written, approves a maintenance rule: rebuild affected indexes before refreshing the recorded collation version. It does not adjudicate K1 or UP2, and under the runbook neither D71 nor a `waiver_rationale` can release a derived-HIGH finding. Three more problems:

- **UP2 isn't covered.** D71 never mentions a sort change under the same reported version. dsl-engineer, architect and compliance-officer all read it that way.
- **It isn't in the repo.** `git ls-files | grep -ci D71` returns 0. ADR-0036 cites it, but an auditor can't retrieve it.
- **A claim attributed to it isn't in it.** The pass-4 ledger row says "R10.2 mandates the maintained-index keyset". That phrase appears in neither D71 nor the work packet, which only asks to reuse the keyset for consumers that stream membership.

## Per-finding reconciliation

| Finding | Original evidence | Current implementation (`f28caafc46`) | Independent disposition |
|---|---|---|---|
| **up-1** | unhappy-path at `96154512e6`: the keyset cursor over a drifted index can skip members, and a narrowed child is stored as a complete 201 | Detectable drift (version mismatch, unreadable version, invalid index) is refused in the same transaction, `result_set_store.cpp:603-631` | **Open, BLOCKING.** The remainder is exactly K1+UP2. Mark it `split` only once both of those are terminal. |
| **g8r3-K1** | security-guardian at tree `d37928a216`: a refresh before reindex reads as Ok over a stale index | Unchanged. Three independent reviewers confirm it. Both the keyset range scan and the `= ANY` equality probe can miss, because a B-tree descent uses the current sort rules. Under `NOT from_result_set` the child widens the targets (dsl-engineer: `agent_registry.cpp:2446`, completeness inherited from the parent), but only within the operator's own reach, so this is a wrong result, not an authorization escape. | **Open, BLOCKING (HIGH), newly reachable.** The old code already paged parents over 5,000 members with the same cursor. Exits: (a) one unpaged statement, `device_id COLLATE "C" = ANY(...)`, proven by chaos scenarios CH-1 and CH-2 on a real drifted index at a scale where the planner would otherwise use the index (an EXPLAIN on a small fixture is a false green); or (b) acceptance by a human who is not the author, on a row that performs the act. |
| **g8r3-UP2** | unhappy-path: locale or libc data swapped while the reported version stays the same | Unchanged; it can't be detected | **Open, BLOCKING.** Same exits as K1. The fix in (a) closes both. |
| **g8-S03** | chaos-injector: the `result_set_id` descent, the `ON CONFLICT` insert probe and `member_set_owned` all use the same sort rules | Untouched by this range | **Open, BLOCKING, pre-existing.** Its band is disputed: I3 per security-guardian and architect, versus I9 per dsl-engineer, because set IDs are `rs_` plus hex and `member_set_owned` is a single statement with no cursor. Exits: file an issue and supersede the row to `deferred-to-issue #N` with an adjudicator who is not the author, or run CH-3 and record `refuted`. `roadmap` parking is barred because it carries I3. |
| **g8-S02** (live, not in your list) | sre: the collation runbook says nothing about result sets | `server-admin.md:5111-5121` now states the refusal and says to "compare or recreate affected result sets… including exclusions" | **Open.** Architect and security-guardian say it's closed; docs-writer says it's still HIGH. sre agreed with docs-writer, but sre had already seen both positions, so that counts as an echo, not independent confirmation. My view: the hazard is now stated, but the recovery can't be acted on. It doesn't say how to find suspect sets (`created_at`, `parent_id`, `result_set.create` audit rows), what "compare" means, that children of a suspect set are also suspect, that a same-version change goes undetected, or to reindex after an OS libc/ICU package upgrade. Adding those few sentences closes it cleanly. Recording it as SHOULD without them is a de-escalation and needs an adjudicator who is not the author. |
| **g8r5-L1** (new) | compliance-officer and consistency-auditor; I verified it with `git cat-file` | Ledger rows 63/64 name Nathan in `adjudicated_by` (he is the git author of every code commit in the range) on rows that perform no act. Row 64's rationale is the recorder's own reading, filed under the owner's name. The review anchors `dc0f1eb635`, `d37928a216` and `8226066538` are git tree objects matching no commit. The last reviewed tree differs from `ca7cb69d49` in 15 files. | **Open, BLOCKING** (it misstates the evidence an auditor would rely on). Leave rows 63/64 as history. Compliance-officer proposed overwriting their attestation fields, but the runbook says attestation fields belong to their row and a later row cannot clear them. The correct record is this new finding. |

## Proposed superseding rows

They are in `/tmp/gov-p13/proposed-superseding-rows.jsonl`, outside the repo, and they parse as valid JSON. Each row carries:

- the eight mandatory fields;
- `reviewed_at_sha: f28caafc46`, an actual commit;
- `pass_ordinal: 0`, meaning recorded outside the run's rounds;
- `impact` and `severity_mapped` restated.

None of them de-escalates anything. The existing fragment still lints clean, and the park check exits 4 (clean).

## What should happen before merge (SHOULD, non-blocking)

- **Zero-skip D71 test run:** attach a run log showing zero skips on the refusal tests. They skip without a superuser role or on PostgreSQL below 15. This is g8r3-K3, and offering skipped tests as D71 closure would be a false-green policy floor.
- **Privileges:** document the catalog privileges the role needs.
- **Changelog:** add `RESULT_SET_CATALOG_PERMISSION_DENIED` to the changelog fragment.
- **Retry hint:** give the ordering refusal its own retry-hint constant. It currently borrows the device-CI 60-second hint, whose rationale doesn't fit a condition that needs operator repair.
- **Refusal causes:** describe the invalid-index refusal and how to recover from it, and record the cause in the audit detail.
- **Committed resource ledger:** fix the line saying production uses a 150 ms lock timeout. That value belongs to the test pool; production defaults to 10,000 ms.

**Owner decision needed:** close K1 and UP2 with the `COLLATE "C"` fix (the clean path, since it removes the dependence on D71), or record an acceptance under a reviewer who is not the author. That reviewer is what the runbook requires before an acceptance can count. Scratch artefacts are in `/tmp/gov-p13/`.

Nothing left to collect. This was the scheduled fallback check, and the whole run finished after it was set: Gates 2–6 and the orchestrator synthesis are done, and the final report is in my previous message.

The verdict stands as reported: **not clean**.

- **Still open and blocking:** up-1, g8r3-K1, g8r3-UP2, g8-S03 and g8-S02.
- **New blocker:** g8r5-L1, about the ledger. Rows 63 and 64 name the author as adjudicator, and the recorded review anchors are git tree objects rather than commits.
- **H1/M1/M2:** still unreconciled, because the review text isn't on disk and GitHub was off-limits.

The proposed superseding rows are in `/tmp/gov-p13/proposed-superseding-rows.jsonl`; the repo is unchanged.

Paste H1/M1/M2 and I'll map them. Separately, decide whether K1/UP2 close by the `COLLATE "C"` fix or by acceptance from a reviewer who isn't the author.
