# Packet 1.3 pre-publication review, 1 January 2027

**Decision — BLOCKED.** The new code has local review and test evidence. The last
independent security, C++ safety and compliance recheck did not complete. The
published review requested changes on an older commit. Require re-review of the
actual branch before release. No owner acceptance of an omitted member is assumed.

Review base `120219d2daa761204593304026b44834a6b42f42`. Source and tests at
`f07523e5440ba507b233faa4c5acd0c60da7ec63`, documentation through
`ccff4b528e681d469a194e5ed179b50bf158367a`. See also the
[original resource ledger](8595-instructions-member-pages.1ampT7.resource-ledger.md).
The adjacent JSONL records this run. Appends to the original fragment record
corrections to earlier findings.

## Change and resources

- REST and MCP refuse a partial parent intersection. The same repeatable-read
  transaction checks owner, status, expiry and ordering. A named parent FK
  violation during child creation rolls back and returns the audited missing-parent
  result. The generic inventory read checks retrieved payloads against selected keys
  before narrowing. The API contract and operator instructions describe these cases.
- A single leased connection owns the parent transaction. Each statement uses
  the shorter of 30 seconds and any existing positive timeout. Commit or rollback
  clears the local override. Each PgResult owns its values. No libpq view escapes.
- The indexed set borrows keys from the immutable candidate set. Verification
  consumes those keys in the same snapshot. A single query returns at most one
  more ID than the indexed result. An extra ID, a duplicate or any key left over
  rejects the result. The inventory join checks both raw and decoded counts.
  Empty pages can carry one metadata row. Public cursors and schema stay unchanged.
- Test-only views, sequences, catalog changes and insert triggers live in isolated
  database clones. RAII releases connections and results. The fixture drops the
  clone. The trigger sequence lets the test distinguish a rolled-back insert from
  an early refusal.

## Review checkpoints

| Role | Result | Blocking findings still open in this run | Deferred |
|---|---|---:|---:|
| Security and documentation | S1, S2 and D1–D3 corrected. Security recheck of the inventory delta pending. | 0 | 0 |
| Architecture, C++, performance and QA | A1, Q1 and P1 corrected. Architecture confirmed the inventory change. Final C++ safety sign-off pending. | 0 | 0 |
| Happy path, unhappy path and consistency | Parent omission corrected. D4, C1 and C2 corrected. UP-INV1 found upstream and fixed. | 0 | 0 |
| Chaos | Parent check confirmed. Independent follow-up confirmed both inventory counts and failure handling. | 0 | 0 |
| SRE, enterprise readiness and compliance | SRE confirmed the existing generic degradation alert. E1 corrected and rechecked. Final compliance review pending. | 0 | 0 |

The store and transport changes address the historical `up-1`, `g8r3-K1`
and `g8r3-UP2` findings. The independent comparison covers the supplied
candidates. It cannot recover historical omissions or certify other uses of an
index. D71 still requires rebuilding affected indexes before refreshing a version.
Older unresolved nonblocking findings remain in the original ledger, including
observability of parent refusals and maintenance assumptions outside this producer.
No new issue, deferral or risk waiver was authorized.

## Local measurements

PostgreSQL 17.12, Linux arm64, ICU. Single illustrative executions on disposable
synthetic data. These are plan checks, with no production latency guarantee.

- On 300,000 members divided among three parents the independent bytewise query
  scanned the table. It took 19.9 ms with one candidate, 36.0 ms with 5,000 and
  40.1 ms with 100,000. One comparison runs per nonempty candidate set.
- The plugin-only inventory key selection can lose its locale-ordered index seek.
  On 300,000 inventory rows with a 5,001 key limit, the rare plugin (1%) changed
  from 3.0 ms to 18.3 ms using a parallel sequential scan. The common plugin (99%)
  changed from 1.2 ms to 1.1 ms. The test measured only the initial key selection.
  Measure this shape on representative deployments before drawing capacity conclusions.

## Verification

- Control `59182f1944` failed five assertions on silent omissions and verification
  failures. The fixed `1524a35f3a` build passed 459 focused cases. Its server suite
  passed 37 of 38 targets. PostgreSQL shard H failed the error-text assertion at
  `test_api_token_store.cpp:1668`. Both credential count checks passed. The test
  and its store were unchanged from dev. Ten isolated repeats passed on the same
  binary. The original failure remains unexplained.
- Ten static checks passed on both the source and documentation revisions.
  They cover OpenAPI segments and authoring, issue docs, upgrade notes, inventory
  scope and warning behavior, collation wiring, the MCP adapter, Swagger and MCP
  retry hints.
- The revised source passed 460 focused cases (18,062 assertions, no skips) on
  PostgreSQL 17 ICU. These include the inventory join, both failure envelopes,
  insert rollback, catalog errors, paging and deadlines. A separate database
  created with the libc C locale returned NULL for the actual version. The
  version-unavailable section passed eight assertions there.
- The revised Linux server suite passed all 38 targets with zero failures,
  skips or timeouts, including PostgreSQL shard H. GCC 15, PostgreSQL 17.12
  and an ICU en-US cluster. Meson used five processes and a timeout multiplier
  of three. This is local evidence, with no remote CI or merge approval implied.
