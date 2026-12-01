# Commit id map for the #3844 PR 1 history rewrite

Companion to `governance.d/3844-outbox-delivery-hardening.bJDlDg.jsonl` (same stem). Recorded 2026-11-30.

## Why this exists

On 2026-11-30, before any push, the branch history was rewritten at the maintainer's request to withhold
the text of one record line, finding `C11`, which was reported privately. A rewritten commit and every
commit above it get a new id, so record rows written before the rewrite, and some public comments and
issue descriptions, quote ids that are not in the repository. Use the table below to translate them.
Rows written after the rewrite quote the new ids in `commit_range` and `reviewed_at_sha`; `summary` text
carried forward from earlier rows can still quote old ids, which the table also translates.

## What changed

- One line of the record: the `C11` row first written on 2026-11-29. Its `trigger` and `summary` now read
  "Withheld: reported privately." and its `file` and `line` read `unresolved`. `impact` and `exposure`
  were kept on the maintainer's instruction. No other field changed, including `recorded_at`.
- This is an exception, made at that request, to the rule that record rows are superseded and never
  edited, and that history is not rewritten.
- A later appended row records the rating and the deferral.

## What was checked

- At the time of the rewrite there were 27 branch commits not on `dev`: 6 unchanged, 21 with a new id.
- Each of the 21 old and new pairs differs only in that one record line.
- Commit messages, authors, author dates and committer dates are identical across each pair.
- The withheld wording was searched for and not found in any rewritten commit.
- The old commits were never pushed.

## Table, oldest first

| old | new | subject |
|---|---|---|
| `c61ac78240` | `d52596157a` | governance(#3844): run ledger for PR 1 |
| `8e40dd0a48` | `020b0f9809` | Merge branch 'dev' into fix/3844-outbox-delivery-hardening |
| `4e65212c11` | `251cb132ab` | governance(#3844): correct the connect-timeout note in the run ledger |
| `045632809f` | `ee09e1593a` | Merge branch 'dev' into fix/3844-outbox-delivery-hardening |
| `9fe312f109` | `bb04abca73` | executions: refresh the drawer after completion; call an unconfirmed write unconfirmed |
| `ae68a7634e` | `4a3afa6dbc` | executions: send no late counts, show a finished run, correct the cancel text |
| `5af639e6d7` | `5b6722c57a` | executions: order the drawer re-read after the first load; review points |
| `912ccd91f1` | `660a2d3e25` | executions: do not read events again after a failover or restore |
| `56aacc7895` | `8ac5df0415` | governance(#3844): record the reviews of 9fe312f109 and ae68a7634e |
| `40cc1211cf` | `5edfa21c27` | Merge branch 'dev' into fix/3844-outbox-delivery-hardening |
| `303ae4b58f` | `91d972a78d` | governance(#3844): record the review of 40cc1211cf |
| `992a01ed25` | `aa30ad896e` | executions: correct the failover, audit-row and event-example text |
| `9bbbfa7109` | `768f0f7647` | governance(#3844): record the text corrections and the two decisions requested |
| `f8059d1f45` | `1293c7236f` | executions: say the failover guarantee holds only on the same database server |
| `1cdf0b71a4` | `6cd18b33cf` | governance(#3844): record the maintainer's two deferrals (#9106, #9107) |
| `9bb4ee0b52` | `0aa12a54ce` | Merge branch 'dev' into fix/3844-outbox-delivery-hardening |
| `94d6e0bbc6` | `1540b66701` | executions: keyboard drawer load, late-publish isolation, wording and tests |
| `4fa3143727` | `e1804b7791` | governance(#3844): record the changes agreed from the open findings |
| `dc0cdc1791` | `20c34ed0c0` | test(executions): cover the first poll after a failed boot cursor read |
| `4ae30ac7bc` | `f79268e67c` | Merge remote-tracking branch 'origin/dev' into fix/3844-outbox-delivery-hardening |
| `dc67991147` | `be4de83ee0` | executions: return the database connection before the late send |
