# g8r5-L1 adjudication (enterprise-architect, 2026-12-04)

Read at HEAD 0651a0c13e60b07ee8c18c94bbd4bb62c354cd8c. Ledger sha256 at that commit: 99563c4e98d1c9f520dbd67cb3fa1834369868705c4b5832e5a704d025340756 (99 rows).

VERDICT: FIXED-ON-CONDITIONS

## adjudication_rationale (889 chars)
L1 upheld and closed by declaration; no byte of rows 1-99 changes. Verified at 0651a0c13e: rows 63/64 restate rows 18/19 unchanged (open, BLOCKING, I3), so their adjudicated_by, adjudication_rationale and waiver_rationale attest no act and confer no release, waiver or de-escalation; they name the git author of every commit in range, and row 64's rationale is the recorder's reading. The tree: values on rows 13-82 are unreachable tree objects matching no commit; they are not commit anchors and support no git-author check. All those rows remain as immutable history; a reader binds nothing to them. Rows 83+ anchor commits, as the raiser asked. This closes L1 only: g8r3-K1, g8r3-UP2 and up-1 stay open BLOCKING and D71 is untouched. Dispositions last written on tree-anchored rows are not re-verified here. Independence asserted, not enforced. Signed: enterprise-architect, 2026-12-04.

## adjudicated_by (292 chars)
enterprise-architect (AI subagent, agent id unknown, 2026-12-04; launched by a review session, not the authoring session). Not the author, not this row's recorder, not L1's raiser, not a prior arguer of L1. Separation: de-escalation rule (non-author), held to Gate 7's. Asserted, not enforced

## Conditions on the closing row
1. Appended (>>) as row 100+; rows 1-99 byte-identical (prefix sha256 above). New commit, no amend/rebase.
2. finding_id g8r5-L1, disposition fixed; all eight mandatory fields.
3. reviewed_at_sha = "0651a0c13e60b07ee8c18c94bbd4bb62c354cd8c; merge-base 93bc3c4e5b729fd2e2528d0704ce5295f7be67e8"; commit_range = "93bc3c4e5b729fd2e2528d0704ce5295f7be67e8..0651a0c13e60b07ee8c18c94bbd4bb62c354cd8c". The row cannot name the commit that contains it.
4. adjudicated_by and adjudication_rationale verbatim as above; recorded_by is the launching session, not me.
5. No waiver_rationale, no refuted_* fields; severity/impact/exposure not weakened.
6. No new row on g8r3-K1 / g8r3-UP2 / up-1 in the same act; they stay open BLOCKING.
7. Approval is void if the row differs from this text, if rows 1-99 change, or if the launching session is the code's authoring session.

Full reasoning and remedy defects: see the handback message.
