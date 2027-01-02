# Packet 1.3 · CH-3 · 2 January 2027

The Rocky9 experiment confirms the missing-range part of g8-S03 on
`2c5e034d572151d9c6ab0e7d1318af8ffe6f0b67`. The prior claim that generated-format
hexadecimal keys always retain their relative order was too strong. The stored
count stayed correct in the materialisation tests. A separate experimental
correction is local to branch `local/8595-ch3-scope-count` at `aa255247f0`.
The published PR still requires a fix and review.

## Method

Rocky Linux 9.8, PostgreSQL 18.4, glibc 2.34, GCC 15.2. The test used a fresh
cluster with a private Unix socket, no TCP listener, synthetic records and an
in-memory agent registry. No instructions went to real devices. It exercised
the PR's C++ result-set store, scope engine and agent registry, with support
libraries from Rocky9's existing Meson build. This was a focused test.

The experiment copied a stopped en_US.utf8 cluster for each run and changed
only the server process's locale data. It substituted the C.utf8 and da_DK.utf8
comparison tables separately, leaving the recorded and actual versions at 2.34.
These are controlled changes to the comparison rules. They establish what can
happen when ordering changes without index maintenance. They do not measure
the likelihood or magnitude of a particular distribution upgrade.

Each test used 4,096 synthetic sets with 12 members each. Their IDs were
`rs_` plus 27 lowercase hex digits. A separate set created by the store had
2,304 distinct members from 4,609 entries including duplicates and an empty
string. Bytewise reads and the input sets provided the reference. PostgreSQL
amcheck confirmed the order violations before repair and passed afterward.
The repair ran REINDEX SCHEMA result_set_store before refreshing collation
metadata. The paired run collected all membership results before evaluating
discrepancies so that scope usage timestamps could not affect subsequent counts.

## Measured results

| Comparison rules | Exact reads | Header unavailable | Wrong success | Aborted on count |
|---|---:|---:|---:|---:|
| Original or either repaired state, both builds | 4,096 | 0 | 0 | 0 |
| Stale C, both builds | 4,096 | 0 | 0 | 0 |
| Stale Danish, published head | 3,996 | 73 | 27 | 0 |
| Stale Danish, candidate fix | 3,996 | 73 | 0 | 27 |

For one 12-member set the index plan found one header and zero member rows.
The published store returned an empty success. Scope evaluation returned zero
matches and the negation selected 2,306 agents instead of 2,294. Reindexing
restored 12 and 2,294. The candidate read the stored count in the same statement
and returned DbError on disagreement with the distinct IDs. The set of 27
affected IDs matched exactly between runs. Both scope forms aborted with
StoreDegraded for each one. A count check cannot detect equal-size substitutions
or restore missing headers.

Creation and pending materialisation preserved the exact reference and counts.
Repeated fills including a novel ID were rejected and left the original intact.
Missing, foreign, pending and incomplete sets all aborted under negation.
The inventory producer refused the inconsistent intersection on both stale
fixtures and matched the reference on both repaired fixtures.

## Separate reads

For the 2,304-member control, contains returned 1,755 false negatives under
stale C and 1,278 under stale Danish rules. Public members_checked returned
1,642 and 1,000 distinct IDs respectively at page size 1,000. Both builds
showed these separate failures. All reads recovered after maintenance.
The candidate addresses scope evaluation only. D71 and the index maintenance
requirement remain in force.

## Verification

The new regression failed on the base at its first truncated read. The
candidate passed all 13 cases and 658 assertions in test_scope_walking_authz.cpp.
A separate review attempt was interrupted. No independent approval is claimed.
The local paired run used `bash run.sh paired` and `python3 check.py`.
The [paired execution summary](rocky9-ch3.txt) includes the relevant plan
excerpts. The complete local logs, fixture, patch and rerun notes are retained
in the Instructions evidence directory referenced in the wiki.
