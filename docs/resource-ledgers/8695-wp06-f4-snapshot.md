# Resource Ledger - #8695 WP06 F4: the authorised-pair snapshot on policy fragments

This ledger lists every connection lease, callback context, durable claim and in-memory map the WP06
F4 diff introduces or changes, with its owner and release path. A Resource Ledger is a policy-floor
artifact (CLAUDE.md standing rule 2), so it is a standalone file. Format follows
`docs/resource-ledgers/4666-log-handoff.md`.

The diff opens no file descriptor, socket, subprocess, temp path, OpenSSL object or thread.

## Postgres leases and results (`server/core/src/policy_store.cpp`)

| Resource | Owner | Acquire | Release | Failure path |
|---|---|---|---|---|
| Pool lease in `reapprove_fragment` | RAII `PgLease`, function scope | `pool_.try_acquire_for(kAcquireTimeout)` | lease destructor on every return | no lease: an error is returned, nothing written |
| Pool lease per chunk attempt in `set_agents_error_status` | RAII `PgLease`, loop-iteration scope | `pool_.try_acquire_for(kAcquireTimeout)`, once per attempt | lease destructor at the end of the attempt; a lease whose connection failed is discarded by `PgPool::release` | no lease in time: the chunk fails, its ids are reported in `failed_ids`, counted in `lease_timeouts`; no further wait for that chunk |
| Query results | RAII `pg::PgResult` | each `PQexecParams` | destructor, always before its lease | none needed: no raw `PQclear` anywhere in the diff |
| `MarkBlockedProgress*` out-parameter of `mark_blocked` | the caller | caller-owned, optional | not owned by the store; reset at entry, written only | a failed chunk lists its ids in `unwritten_ids` |

## Callback contexts (`server/core/src/server.cpp`, the routes, the evaluator)

| Resource | Owner | Acquire | Release | Failure path |
|---|---|---|---|---|
| `authorize_instruction` closure (captures `this` and `authorize_dispatch` by value, which itself captures only `this`) | `std::function` copies held by `PolicyAdminRoutes` and the workflow routes' deps | built once in `ServerImpl` route wiring | with the routes; `stop()` joins `web_thread_` before `policy_store_` is reset, and `instruction_store_` / `auth_routes_` are never reset in `stop()` | invoked only on httplib worker threads; an unwired closure refuses (fail closed); a wedged listener ends in `_Exit` |
| `caller_visible` closure (captures `this`) | as above | as above | as above | a read it cannot make answers `available = false`, which the route turns into a `503` |
| `install_fn` in the product-pack route (captures `&req`, `&audit_fn`, `&installer`, the authorise closure) | handler-local | per request | end of the handler | synchronous inside the handler only |
| `RemediateCaller::authorize` (captures `&req`) | handler-local | per `/remediate` request | end of the handler; never copied into an `InFlight` entry | invoked without `mu_` held; an exception from it propagates after `RemediationClaimGuard` releases the claim |

## Durable claim and evaluator state (`server/core/src/policy_evaluator.cpp`)

| Resource | Owner | Acquire | Release | Failure path |
|---|---|---|---|---|
| Durable per-(policy, agent) remediation claim | `RemediationClaimGuard`, `remediate_impl` scope | `claim_remediation` | `release()` on each early-return arm (after any fenced write that must precede it), or the destructor on any other exit including an exception; `disarm()` once the fix is sent, when the `FixWait` entry owns the delivered ids and undelivered ids are released by id | a release that fails is logged and counted (`phase="remediate_release"`); the claim then ages out after `fixing_stale_seconds`; once the send may have started (`watch_send`), the destructor keeps the claim instead, marks the claimed ids `fixing` fenced on the claim generation and counts `phase="remediate_after_send"`; the destructor never throws |
| `unwritten_` map (policy -> agent -> time) and `unwritten_total_` | `PolicyEvaluator`, under `unwritten_mu_` | `note_unwritten` on a failed verdict write | `clear_unwritten` when a verdict for that agent is written; `prune_and_publish_unwritten` drops a disabled or deleted policy (its read is made without the lock) and entries older than 24 hours | in memory only; empty after a restart |
| `missing_written_at_` map (policy -> time of the last complete instruction_missing write, or in progress) | `PolicyEvaluator`, under `mu_` | set in `kickoff_check` before the write | a scope guard replaces the in-progress mark with the time (complete) or erases it (incomplete or exception); erased when the check dispatches again | one entry per policy whose check instruction is missing; in memory only |

## Test-only hooks (`server/core/src/policy_store.hpp`)

`set_chunk_fault_hook_for_test`, `set_reapprove_before_write_hook_for_test` and the error-writer
budget override (`set_error_verdict_budget_for_test`) are members set only by tests and called synchronously inside the
store call; production never sets them.
