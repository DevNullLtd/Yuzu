# Governance 872e2a3f7a..0651a0c13e: FAIL

I ran Gates 2–6 and 6b. The orchestrator launched 11 separate reviewers: security-guardian, docs-writer, architect, dsl-engineer, happy-path, unhappy-path, consistency-auditor, chaos-injector, compliance-officer, sre and enterprise-readiness. Its report file is complete, but its completion notice hadn't arrived when I stopped. Nothing was written to the repo and nothing touched the network. All output is in `/private/tmp/gov-p13-0651/`.

## S08, C1, C2 and C3

| Item | Verdict | Basis |
|---|---|---|
| **C2** | Fixed | All 11 reviewers agree. The doc now names the PostgreSQL server hosts, every host after a failover, and managed-service records. |
| **C1** | Doc side fixed | The new sentence is true but incomplete: the list can be cut short on any page, including page 1, and by expiry as well as deletion. The code race behind it is still there and is recorded separately as **X05**. |
| **S08 / C3** | Partly fixed; stays open | All reviewers now rate the old text HIGH, so the band dispute is closed. The new pin-or-backup guidance is itself undermined by X01, X02 and X03 below. |

**Recovery paths, checked against code:**
- Pinning and member paging are owner-only on REST, MCP and the dashboard. No admin can pin or page someone else's sets (X07).
- Schedules can only be disabled by their owner, and schedule lists don't show which set a schedule uses (X13).

**Audit retention:** `result_set.create` success rows carry the set id. After the 365-day retention they're gone, and the doc names no fallback such as the set's `owner_principal` column (X21).

**Deployment contract:** security-guardian, architect, consistency-auditor and sre each checked Forensics clause 8. The backup is a same-build copy used only for comparison, so it doesn't break the hard-cutover contract. The doc never says where to restore it, though (X06).

**One reviewer conflict I settled myself:**
- sre said reads hide expired sets.
- `result_set_store.cpp:385,865` are only quota counts, and `get()`/`load_owned` (`:439-456`) have no expiry filter.
- So an expired but not-yet-swept set can still be pinned through REST, which means X01 is reachable.

## L1

A new enterprise-architect agent adjudicated L1. It had not raised, argued or recorded L1 before. Its verdict is **FIXED-ON-CONDITIONS**.

The signed rationale says:
- Rows 63 and 64's `adjudicated_by`, `adjudication_rationale` and `waiver_rationale` attest no act and release nothing.
- The `tree:` values are unreachable tree objects, not commit anchors.
- Rows 1–99 stay unchanged as history (sha256 `99563c4e…` is the check).
- K1, UP2 and up-1 stay open BLOCKING, and D71 is untouched.

The closing row uses full SHAs (`reviewed_at_sha` `0651a0c13e60b07ee8c18c94bbd4bb62c354cd8c`, merge-base `93bc3c4e5b729fd2e2528d0704ce5295f7be67e8`), and the attestation text is copied verbatim from its file.

Conditions to note:
- The approval only holds if the row is committed exactly as written.
- `l1-adjudication.md` must be committed into the `.evidence/` directory as `l1-adjudication-0651a0c13e.md`.
- Its independence is asserted, not enforced. It also couldn't rule out that this session descends from the one that wrote L1's original rationale; I can't prove that either.
- It also suggested `recorded_at` match the commit time. Changing it would technically void "exactly as written", so you'd need to decide that or get it re-confirmed.

## Proposed JSONL

The 37 rows are in `/private/tmp/gov-p13-0651/out/proposed.jsonl`. I appended them to a copy of the ledger at `out/8595-instructions-member-pages.1ampT7.jsonl`. The ledger lint passes (exit 0), and the parked-finding check is clean (exit 4).

What the rows cover:
- **C1, C2, C3:** a row raising each one, since the earlier run never put them in the ledger, then superseding rows that close C1 and C2. C3 is marked as the same defect as S08.
- **S08:** a superseding row that keeps it open.
- **X01–X28:** new findings, except X23, which is in the report but not ledgered.
- **A1 and S02:** rows that re-anchor rows 98 and 99 to the full `872e2a3f…` SHA.
- **L1:** the adjudicated closing row.
- **Not touched:** K1, UP2, up-1, D71 and S03.

## Blockers still open

1. **g8r3-K1, g8r3-UP2, up-1:** already adjudicated, preserved as is.
2. **g8r6-S08 / g8r7-C3**
3. **X01 (verified twice):** the cleanup sweep's DELETE checks `pinned=false` only inside its subquery (`result_set_store.cpp:1503`). It can therefore delete a set that was pinned at the same moment, after the pin returned success and was audited. The fix is a code change plus a two-session test.
4. **X02 (disputed HIGH):** "preserve before pausing" leaves suspect schedules running while owners pin. The better order is: backup first, then pause, then pin.
5. **X03 (one reporter):** a pinned suspect set keeps resolving through `from_result_set:<name>` indefinitely.
6. **X04:** the earlier run's findings were never recorded in the ledger. Committing these rows fixes that, but X04 then needs its own `fixed` row.
7. **X05 (HIGH, old code):** the members route returns 200 with an empty list when the set disappears mid-read. Nobody has decided whether this blocks a docs-only change, and I haven't waived it.
8. **X26:** `source_payload` is copied into the backup, and nobody has established who can reach it. Per the rules that unknown blocks until someone investigates.
9. **g8r5-L1:** closes once its row is committed exactly as approved.

**Limits of this run:**
- No reviewer ran PostgreSQL 18; the race tests used PG 16.16.
- No REST, MCP or dashboard route was run end to end.
- `origin/dev` wasn't fetched, and all four routed-concern tables differ slightly from the cached copy.
- dsl-engineer's X03 finding was checked by only one reviewer.

The orchestrator confirmed that its completed report matches this verdict. Full local report SHA-256: `ee455b0baab85a6f8c5a6f94d2253043ac5deb413d5e6e26de37479c0842e6a6`.
