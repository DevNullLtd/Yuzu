# Resource Ledger: outbound destination policy parameter (one tier, `legacy_delivery`)

Range reviewed: `b4fb17abe4..working-tree (uncommitted)`, four files:
`server/core/src/outbound_destination_guard.hpp`, `server/core/src/webhook_store.cpp`,
`server/core/src/offload_target_store.cpp` and `tests/unit/server/test_outbound_destination_guard.cpp`.
Companion to the `0000-outbound-destination-policy.*.jsonl` fragment.

Resource Ledger: complete

## Production code

No fd, HANDLE, SOCKET, `FILE*`, SQLite object, OpenSSL object, BCrypt handle, allocated C string, mapped library
(dlopen), temp path, subprocess, callback, thread, detached work, raw cast or manual cleanup was added or modified.

| Item | Kind | Ownership and lifetime |
|---|---|---|
| `DestinationPolicy` | one-enumerator tier, a trivially-copyable value | passed by `const&`; owns nothing, borrows nothing; it is a REQUIRED argument with no default at the guard's entry points, so an omitted policy is a compile error |
| policy read at the two call sites (`webhook_store.cpp`, `offload_target_store.cpp`) | argument expression | read on the CALLER thread only; the resolver worker captures host, lookup, pool and state only and never sees the policy |
| `class_ruling` and the `static_assert`s pinning it to `decision(c, true)` | `constexpr` functions and compile-time assertions | no runtime state, no storage, no allocation |
| new include `<optional>` | header | used (not dead) |

Ownership at the two call sites is unchanged: the same leases, strings and views as before, with one extra
by-reference argument that does not outlive the call.

## Test code (`tests/unit/server/test_outbound_destination_guard.cpp`)

| Item | Kind | Ownership and lifetime |
|---|---|---|
| new guard cases (unknown-tier fall-through, 6to4 never-allowed, per-class oracle) | Catch2 cases over literals and `constexpr` values | no fixtures, no temp path, no thread, no network |

## Notes

- Gate 5 (chaos-injector): SKIPPED. Rationale: the unhappy-path register contained only future-caller scenarios and one
  finding (a dormant tier) that was fixed by removal; chaos output is a planning document; the operator agreed to skip
  on 2026-12-03. The ledger schema has no gate-skip row form, so the skip is recorded here only.
- Disposition vocabulary: the eight non-blocking findings that were ACCEPTED or not required are recorded with the
  disposition `rejected` because the enum has no `accepted` value; each row's `summary` says `ACCEPTED` or
  `accepted` so the intent is not lost. None of them is a false claim except where the row says inapplicable.
- Evidence, stated as proven and no further. The address verdicts for `legacy_delivery()` were proven byte-identical
  to the previous header on a differential of about 530k lines (security-guardian, final tree) and are pinned by a
  hard-coded per-class test oracle. Call-site wiring is compiler-enforced (a required argument, one tier) and is
  exercised by the PostgreSQL-backed store tests. The default `/test` on the final tree passed (run
  1796320261-2781977, 21 gates PASS, perf SKIP by design) BEFORE the final comment-and-test-only cleanup; after that
  cleanup the guard tag (23 cases, 779 assertions), `egress_parity` (3 cases, 774281 assertions) and
  `destination_guard` (1 case, 4100 assertions) were re-run green.
- Follow-up edit after the external review: a banner clause naming the still-open #4816 and a rename of one
  `TEST_CASE` string, so the name states only what its six type-trait checks pin. The header is byte-identical to the
  previous commit once comments are stripped, and the test file differs only in that name string. After it, the guard
  tag was re-run green (23 cases, 779 assertions); `egress_parity` (3 cases, 774281 assertions) and
  `destination_guard` (1 case, 4100 assertions) were re-run after the banner edit and before the rename, which does
  not touch their files. Scoped governance on this edit (security-guardian, docs-writer, cpp-expert, cpp-safety,
  quality-engineer, consistency-auditor) returned no findings. The default `/test` was not re-run for it.
