# Packet 1.3 refresh and independent review

Base `824612a0a44ea5094bf8df043e1b0fe6e88a2bce`. The branch incorporated
43 dev commits at `e2736d16a67a97ab98a7dd81c417279d9e5089f2`. The corrective
commit is `cf675f2247e8116ecf7e2b147164a6c09f05b668`. Its tree is
`e579bae4502abfc0a2f89d74dad63e8813dac559`. The only differences from
the native test tree `f9226611bfa3158536762f5656556e444df08cd0` are in
ADR-0036, the scope-walking design and the administrator guide.

## Review

This review supersedes the pending recheck in the
[previous local report](8595-parent-coverage.uFVegk.resource-ledger.md).
The [original ledger](8595-instructions-member-pages.1ampT7.jsonl) retains all
prior findings and appends their dispositions. The [refresh ledger](8595-refresh.DIFuFh.jsonl)
records the eight findings reconfirmed in this review. Static review was separate
from central test execution and from the repository owner's GitHub merge decision.

| Review | Result | Open blockers | Linked follow-up |
|---|---|---:|---|
| Security and documentation | Owner, visibility, snapshot and failure controls passed. Repeated alias, TTL, sweep and audit descriptions corrected and rechecked. | 0 | None |
| C++ expert, safety and portability | Pool, transaction, result and callback lifetimes checked. Rechecked enum mapping, string lifetime and MSVC literal size. | 0 | None |
| Architecture, scope DSL and performance | Exact candidate comparison, explicit incomplete counts and membership scope confirmed. Retained D71 and existing scan-cost warning. | 0 | None |
| Quality, build and release | Fixture isolation, multi-page reads, rollback and paired protocol assertions checked. Alert tests cover two replicas, another job and recovery. | 0 | None |
| Happy path, unhappy path and consistency | Rechecked the refusal paths, operator guidance, wire code, audit causes and metric parity. | 0 | None |
| Chaos analysis | Designed combined duplicate/missing, audit outage and late deletion checks. The constituent faults have regression coverage. No claim these additional combinations were executed. | 0 | None |
| Compliance | Assurance limited to detected faults. Four fixed cause tokens avoid client text. Successful creation and refusals distinguished. | 0 | Parent attribution across producers [#4088](https://github.com/DevNullLtd/Yuzu/issues/4088) |
| SRE and enterprise readiness | Pre-seeded counter and operator action checked. No timed retry for an ordering refusal. Sample alerts require loading and routing. All writers must run the reviewed build. | 0 | None |

The recheck covered the correction diff including the metrics registration and
sample rule. No new endpoint, permission, schema, public cursor, ABI, protocol
or CI workflow was introduced. The historical pin write-error response question
remains in [#3999](https://github.com/DevNullLtd/Yuzu/issues/3999). Neither tracked
issue is a waiver of a blocking finding.

## Resource ledger supplement

The [initial ownership table](8595-instructions-member-pages.1ampT7.resource-ledger.md)
and the previous local report apply. A timed pool lease transfers to the synchronous
transaction. Its rollback restores the session settings on failure. Each SQL result
is owned by PgResult and fixture connections by PgConn. Views into the candidate set
are consumed before the set is destroyed. The four audit tokens and repair text
borrow literals. The existing registry owns the zero-seeded counter. Both handlers
borrow it for one synchronous call. The MCP fixture declares its registry before
the test server. The REST removal callback runs during the synchronous request.
The MCP server is destroyed before the borrowed store bundle, seed and atomic flag.
There are no new background threads, raw resource owners or filesystem artifacts
owned by the application.

## Separate review units

These are outside the accepted producer correction. They are not claims of
implementation, retesting or issue creation.

- **CH-3, other collation-sensitive consumers (g8-S03).** In an isolated PostgreSQL
  fixture with pre-maintenance and repaired index states, compare owner reads,
  contains, materialization, stored counts and public keysets with an independent
  bytewise reference. Cover repeated input IDs, missing parents and negation.
  Compare results before and after maintenance. Report any divergent operation
  separately for its owning consumer. Retain the prior independent LOW assessment
  and I3 impact. D71 applies only to the inventory producer.
- **P1, candidate encoding (G-7).** Measure encoding and lease duration for 1,
  1,000 and 5,100 candidates. Any reuse must preserve exact independent verification
  and discard partial pages on failure.
- **P2, general parent read telemetry (G-8).** Separate SQL and lease failures from
  ordering refusals. Require bounded labels, one increment per failed operation,
  and no increment on a healthy empty result.
- **P3, creation write errors (G-10).** The named parent FK case is fixed.
  Independently test parity for generic write errors across all create routes,
  including rollback, retry safety and failure auditing.
- **P4, allocation failures (g8r3-UP8).** Exercise allocation failures inside and
  outside the transaction. Verify rollback, pool release and feasible error/audit
  behavior under memory pressure across the common transport boundary.

## Local verification

- The first refreshed build, `e2736d16a6`, passed 460 focused server cases but
  failed one of 39 server targets. The concurrent rotation test at
  `test_api_token_store.cpp:1668` checked an error message. Two of 20 isolated
  repeats reproduced that failure. The symptoms are consistent with
  [#10479](https://github.com/DevNullLtd/Yuzu/issues/10479). The credential
  store and its test are unchanged from dev. The full suite on the corrected
  source passed all 39 targets, including shard H.
- On the corrected source, Linux arm64 GCC 15 with PostgreSQL 17 ICU passed
  460 focused cases, 18,153 assertions and no skips. The libc C locale test
  confirmed a NULL actual version and passed eight assertions. Run the server
  suite with `meson test -C build-linux --suite server --no-rebuild --num-processes 5 --timeout-multiplier 3 --print-errorlogs`
  after building the test and server targets with an isolated test database.
- The metrics HELP check and all 13 static checks passed. The pinned promtool
  checked 307 rules. One initial parallel test group exceeded 240 seconds.
  The repo's four-slice procedure covered all 755 cases, including the
  deliberate broken-rule control. The rule and test files did not change afterward.
- The unchanged agent and Echo suites passed 75 targets. Gateway EUnit passed
  3,566 cases using `rebar3 eunit --dir apps/yuzu_gw/test`. Dialyzer exited zero.
  These are offline checks. No production gateway or live stack was deployed.

## Final integration after dev advanced

On 2 January the branch included dev through #11333 at
`842d5058ac57aadc846248b56da7184678ae9744`. Integration head
`cd0e872b09cd2a3a0e22f1383f617a3963c6efe8` preserves the packet's stable patch ID
`0375c441950cbdc7bd07114a9da66a8d3024c67b` on the new base. The shared
OpenAPI and manual changes upstream concern outbound jobs. Independent reviewers
confirmed the earlier conclusions on this merge, including the updated outbound
routing row. All 14 static checks passed, including the outbound content check.
The integrated GCC 15 build passed all 460 focused cases with 18,079 assertions
and zero skips.

The final integrated server suite passed all 39 targets without failures, skips
or timeouts, including the credential-rotation shard. All three governance
fragments passed the structural and strict ledger checks. Unresolved blocking
findings in this packet: zero. Local governance **PASS WITH DEFERRED**.
The linked and separate work is listed above. This verdict does not imply
GitHub approval or permission to merge.
