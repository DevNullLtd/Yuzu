# Packet 1.3 verification and review response

## Review scope

Reviewed `7ed6365cb5..0e9190cab1`. The integration merges current dev and the candidate into the local evidence commit, preserving both `54a0fe6386` and `aa255247f0`. The Linux tests ran at `775adc8f0b`. Only the ADR, administrator guide and release fragment changed at `0e9190cab1`. Subsequent evidence changes do not alter the binaries.

## PostgreSQL acceptance

On Linux arm64 with GCC 15, all changed source and test paths matched their SHA-256 manifest before the build. The test run used a fresh PostgreSQL 17.12 cluster with a private Unix socket, ICU en-US, UTF-8 and migration DDL enabled. The focused Catch2 XML reports 1,180 cases and 98,544 assertions, zero failures or skips. All 39 targets passed with `meson test -C build-linux --suite server --no-rebuild --num-processes 5 --timeout-multiplier 3 --print-errorlogs`. The disposable cluster stopped after the tests.

| Requirement | Evidence |
| --- | --- |
| Full reads and visibility | The scope preload in `AgentRegistry::evaluate_scope` needs the full set for arbitrary membership tests. REST and MCP inventory producers use `matching_parent_members`. Dashboard, REST and MCP lists use `members_checked`. Visible IDs determine page boundaries. The dashboard fixture walks alternating visible and hidden IDs and checks the complete sequence. |
| Page continuity | Store tests compare all 2,250 expected matches across three pages. The last returned ID advances the keyset in one repeatable-read snapshot. An independent bytewise comparison detects missing and substituted matches. |
| Interrupted continuation | An error after the first page fails the operation. REST and MCP verify no partial child is created. The dashboard reports an incomplete read. |
| Ownership and status | A foreign read of even a corrupted set returns NotOwner. Missing, pending and failed references abort. A genuine zero-member set succeeds. Incompleteness from unanswered agents is separate from missing stored rows. |
| Scope integrity | The regression removes one row at a time while retaining the header. Both the partial and empty reads return DbError. Plain and negated evaluation return StoreDegraded. The [paired Rocky9 experiment](rocky9-ch3.md) found the same 27 false successes refused with the candidate. The saved paired measurements passed `python3 check.py`. |
| D71 and parity | Detectable mismatch, invalid index, catalog access denial, coverage failure and transient store faults exercise refusal paths. Rebuild affected indexes before refreshing collation metadata. See the administrator guide and ADR-0036. |

The 13 standalone Python checks passed, including the HTTP adapter with loopback enabled. The MCP retry-hint diff check passed. One parallel promtool shard exceeded 240 seconds. The four CI slices then passed and the aggregate verified all 755 cases and the broken-rule canary.

Local evidence under `.cache/instructions-ladder/evidence/8595/775adc8f0b/` includes the harness, manifest and logs. SHA-256 of `contracts.xml` is `f314d8dd9240cc86f442f3bdff7c9e53ce159f8fc81a5a716af194b32454ec07`. SHA-256 of `full.log` is `6f98bf72862e38ae58df11c9c460af01f63649c36af89ddc29ac3ec4dcfec228`.

## macOS

[Job 164813109459](https://github.com/DevNullLtd/Yuzu/actions/runs/53221487893/job/164813109459) at the previous PR head ended with 851 passes and a cancellation. The archived shard log at lines 438–446 shows `unchanged_publishes_nothing/1` timing out at line 230 while starting the public_key mock in `meck_proc:start/2` and `proc_lib:sync_start/2`. The cause of the delay is unknown. The archive matched the job digest. The same case passed locally in 0.305 seconds. No gateway change or CI rerun was made.

## Local gate results

The Linux agent suite also passed all 71 targets without skips. The local macOS `/test --quick` gate did not pass. The first wrapper inherited a positional argument as the OTP version. With OTP 28.4 selected explicitly, run `8595-1798888863-41114` passed both builds, EUnit and Dialyzer. The unit step lacked GNU timeout and two targets timed out. Run `8595-1798889310-63917` used five Meson workers, three times the default test timeout and GNU timeout. Both builds, Dialyzer and 3,566 EUnit tests passed. Meson reported 375 passes, one expected failure, four skips and two failures. The image gate subsequently passed with GNU realpath, GNU sed and a canonical temporary path.

Tracked separately in [#11350](https://github.com/DevNullLtd/Yuzu/issues/11350). Agent shard B still fails `test_files_reserved_paths.cpp` lines 1146 and 1148 in isolation. The files plugin reported two ordinary hard links as reserved. The system Yuzu service directory is inaccessible to the test identity, consistent with the plugin refusing to classify links when it cannot inspect a reserved tree. No permissions changed. The agent sources, test and build rules match dev. The existing dev binary lacked this case, so there is no separate macOS baseline result. The targeted and full PostgreSQL passes do not imply a green macOS gate.

## Governance

The coordinator checked the branch against current dev and the routed tables. The only routing change concerns the device-CI collation row. The SQL change uses the existing lease, result and statement. No new wire, CLI, dependency, CI, plugin ABI or schema surface. See the [resource ledger](../8595-scope-count.I20HO8.resource-ledger.md).

| Gate | Independent assessment | Open blockers | New deferrals |
| --- | --- | --- | --- |
| 1 | Coordinator reviewed both commits, resource ownership and the integrated diff | 0 | 0 |
| 2 | Security passed. Docs identified one stale ADR description and one missing release note | 0 | 0 |
| 3 | C++ correctness and safety, quality, platform, architecture, DSL, REST/MCP, PostgreSQL and performance passed | 0 | 0 |
| 4 | Happy path, unhappy path and consistency passed. Scope aborts before matching. Producers discard partial reads | 0 | 0 |
| 5 | Chaos design review mapped omissions, substitutions, deletion and continuation faults to tests and the saved experiment | 0 | 0 |
| 6 | Compliance, SRE and enterprise readiness passed. The bytewise check can scan membership and caps each statement at the tighter of 30 seconds and the session limit | 0 | 0 |
| 7–8 | Both introduced documentation findings resolved at 0e9190cab1. Docs rechecked the fixes. Security, domain and operational reviews covered the corrected contract. Independent review confirmed the unrelated macOS fixture failure does not meet the introduced-failure floor | 0 | 0 |

**Packet governance PASS.** Review was static and independent of the coordinator’s test execution. The original pre-existing g8-S03 mismatch is fixed. No new findings were deferred. The earlier ledger and Rocky9 evidence remain intact. The two separate observed public and single-device read problems remain outside the scope fix. Neither is waived by D71. The local macOS repository gate remains red and GitHub approval is outstanding.

## Response to FortitudeEtc’s review of d6ca11ad8f

- **H1** — The parent-membership section of `docs/user-manual/upgrading.md` now requires a fresh deployment with every writer on this build. There is no promise to carry older data forward.
- **M1** — The original run ledger retains the history. For g8r3-K1, g8r3-UP2 and up-1, the producer compares indexed matches with an independent bytewise intersection in the same read-only repeatable-read snapshot. Missing, repeated or substituted IDs prevent child creation. For g8-S03, the Rocky9 experiment disproved the original assumption about hexadecimal IDs. All 27 observed false successes became refusals with the fix. We saw no count inflation on insert or materialization. The owner read now compares distinct IDs with the header in one statement after ownership and readiness checks. A mismatch stops both polarities. It cannot detect equal-size substitutions. D71 still requires rebuilding before refreshing versions and covers producer reads only. Separate stale-index results for public paging and single-device lookup are recorded in the Rocky9 report.
- **M2** — PostgreSQL 42501 while reading catalog facts maps to `RESULT_SET_CATALOG_PERMISSION_DENIED` on REST and MCP. Both give remediation with a null retry hint. A transient read failure retains the 5,000 ms hint.
- **Deletion during creation** — A lost parent identified by SQLSTATE 23503 and the parent constraint now returns not found through both transports. Other insertion failures retain their existing handling.
- **Ownership and readiness** — The store checks the parent again in the paging snapshot, including expiry. Route checks still provide early feedback.
- **Output parameter** — `read_collation_facts` returns structured facts or an error. It has no database output pointer.
- **Audit documentation** — The failure list in `docs/scope-walking-design.md` includes `ordering_unavailable` inline and describes the cause field.
