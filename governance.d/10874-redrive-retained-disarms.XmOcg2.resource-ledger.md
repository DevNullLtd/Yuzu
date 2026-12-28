# Resource Ledger - redrive retained Spark disarms (#10874 Part A and C)

Range: `b983945e4e..HEAD` (branch `fix/10874-redrive-retained-disarms`)

## Summary

No new thread, subprocess, socket, file descriptor, handle or temp path. All new state is
memory owned by `GuardianSparkRuntime`. The redrive runs on the executor completion worker
that freed the slot.

## New owned state

| Resource | Type | Owner | Lifetime and release | Guard |
|---|---|---|---|---|
| `retained_disarm_waiters_` | per-class `deque<weak_ptr<KeyClaim>>` | runtime | weak only (`claims_` owns); stale entries trimmed on push, cleared by `begin_stop()` and by a release while stopping | `registry_mu_` |
| `class_release_epoch_` | per-class `uint64_t` | runtime | value | `registry_mu_` |
| `KeyClaim::redrive_queued`, `release_epoch_at_flip` | `bool`, `uint64_t` | claim | with the claim | `registry_mu_` |
| `disarm_redrives_on_release_`, `arms_expired_behind_retained_disarm_`, `arm_capacity_refusals_`, `disarm_capacity_refusals_` | atomics | runtime | value | atomic |
| `disarm_post_submit_hook_for_test_` | `std::function` | runtime | test only; moved out on first fire | `registry_mu_`, run off-lock |

## Existing resources touched without an ownership change

| Resource | Interaction |
|---|---|
| Executor workers and quota slots | A disarm is now also submitted from the completion of another claim. The captures are unchanged: `self` (`shared_from_this`), key, claim, backend. |
| Compensation permits | `release_compensation_and_drain_locked` takes `slot_freed`; a permit-only release can admit a parked arm, never a retained disarm. |
| Claim in `Dispatching` | A claim taken for redrive is handed back to `Queued` if the submit path throws (`dispatch_retained_disarm_guarded`). |

## Mutation table (each applied alone, run against `[10874]`)

Recorded at ea22b7640f and not re-run after later commits.

M1 no disarm take on release; M2 take without the Dispatching flip; M3 redrive from the
claim's own completion; M4 enqueue while stopping; M5 take moved off `registry_mu_`; M6 enqueue a
non-redrivable refusal; M7 no release-epoch recheck; M7b recheck on the first refusal only;
M8 no same-class refill skip; M9 no compensating-disarm count; M10 release hook only in
`on_disarm_complete`; M12 a permit-only release takes a disarm; M13 a stale pop keeps the
queued flag; M14 a hand-back goes to the back.

| Mutation | Result |
|---|---|
| M1, M2, M3, M4, M6, M7, M7b, M8, M10, M12, M13, M14 | killed |
| M9 (drop the compensating-disarm count) | killed |
| M5 | not run (needs ThreadSanitizer) |
| M11 | dropped by the kickoff |

M7 and M12 survived or crashed on the first run; the tests were tightened and both were then killed.

## Not covered by a test

- A hand-back throwing while the runtime is stopping.
- The permit-only route on the arm-callback-already-ran path in `dispatch_arm_off_lock`. It needs a refused arm submit and the claim removed before the re-lock. From reading the callers that remove a claim, none was found that removes a Dispatching arm claim outside a stop, where no parked arm is taken; this was not proven, and a test would need a new fault point.
- The ceiling refusal is pinned through `is_redrivable_refusal` only.

## Allocation failure

`yuzu_guardian_disarm_alloc_tests` (Linux, unsanitised builds only) fails each allocation of a detach and of a retained disarm sweep in turn, then requires the key to arm again. With the disarm drive's key copied by value again, both cases fail.
