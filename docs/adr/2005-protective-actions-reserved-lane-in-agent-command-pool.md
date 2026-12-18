---
status: accepted
owner: Fraser Jarvis (@fjarvis)
---

# ADR-2005 - Protective actions have a reserved lane in the agent command pool

**Authors:** Fraser Jarvis (@fjarvis)
**Date:** 2026-11-18
**Relates to:** ADR-0047 (quarantine store, the containment gate), `common/include/yuzu/protective_actions.hpp`
(the closed protective set), `agents/core/src/thread_pool.hpp`, #4816, #8204, `docs/user-manual/upgrading.md`
("Bounds, and what they do not promise")

## Context

The agent runs every command on one bounded worker pool (4 to 32 workers, sized from
`hardware_concurrency`). `firewall.quarantine` and its release shared that pool with every other plugin.
A command that blocks in the kernel (a stalled network mount, an unanswered resolver) holds one worker
until the call returns, so enough of them left no worker for a containment action: the security
decision to contain a device could be starved by unrelated commands.

## Decision

The owner ruled on 2026-11-18, in-session, accepting the recommendation ("All recs") that containment
must not be starvable by ordinary commands. The agent command pool therefore has a **reserved lane**:

1. **One admission rule, in one place.** `ThreadPool` starts an ordinary task only while fewer than
   `workers - reserved` ordinary tasks are running. Protective tasks have their own queue, are taken
   first, and may use any worker. No caller decides this; a caller only labels the task.
2. **The label is `yuzu::protective::is_protective_action(plugin, action)`**, the ONE predicate (the
   closed four-action `firewall` containment set plus `__guard__.push_rules`). Widening that set is a
   security decision and is not made here; the lane inherits it. The label is computed at the single
   submit site in `agent.cpp`.
3. **The reserve is one worker** (`kReservedProtectiveWorkers = 1`), clamped so at least one worker
   always remains for ordinary commands. With the pool minimum of 4 workers, 3 stuck ordinary commands
   leave the fourth free for containment.
4. **Separate bounds.** A full ordinary queue never rejects a protective task (own queue, same bound).
5. **Observability.** The heartbeat carries `yuzu.command_pool_busy` (`running/workers`) and
   `yuzu.command_pool_queued`, read from a lock-free gauge that outlives every pool (a reconnect
   destroys and re-creates the pool). The agent has no `/metrics` endpoint, so the tag is the signal.

## What this does NOT establish

Owner decision, Fraser Jarvis, 2026-11-18: the pool-teardown join (#8247), the bounded-helper unload
residual (#8204), the ~60 s `patch_connectivity` ordinary-worker hold and the ordinary-lane filesystem
stall are documented residuals the owner accepted for this change. Protective-lane starvation (#8288) is
not owner-accepted: it is tracked in #8288.

- **Pool teardown is not bounded.** The reserved lane governs worker admission while a pool is running. It does not bound pool teardown. When the stream drops the agent destroys the pool. A queued ordinary task that has not started is answered REJECTED ("agent reconnecting") without running and an ordinary command's stagger sleep ends within about a second. A queued protective action is never rejected: it runs, with no stagger sleep, before the pool is destroyed. The agent then waits, with no bound, for every task already RUNNING its plugin to return before it reconnects; a command blocked in the kernel holds that wait, the reserved lane does not help, and a quarantine or `__guard__.push_rules` sent after the drop is not received until it returns (#8247). The 20 s shutdown watchdog does not cover this wait. On Linux the `yuzu-agent` unit sets `TimeoutStopSec=60`: a stop still waiting at 60 s ends in SIGKILL (`status=9/KILL`), and the unit is left `failed` (`Result=timeout`) and stopped: systemd does not restart a unit whose stop was requested, so it stays down until it is started again. A reconnect teardown has no such budget.
- **Independence is asserted, not verified.** The reserve guarantees a WORKER is available to a
  protective command. It does not prove the protective action's own blocking calls (a firewall
  backend, a resolver, the filesystem it touches) are independent of whatever stalled the ordinary
  commands. A protective command that itself blocks holds its worker; the reserve is one worker.
- **No protective-versus-protective reserve.** A protective task has its own queue, is taken first and
  may use ANY worker, so `workers` stuck protective tasks leave no worker for a further protective task
  or for an ordinary one (four stuck protective tasks on `ThreadPool(4, .., 1)` were verified to block
  both). Capping protective running at `workers - 1`, or one in-flight protective task per
  `(plugin, action)`, is a follow-up tracked in #8288, not part of this change.
- **A protective action never sleeps a stagger or delay.** An ordinary command carrying `stagger_seconds` or
  `delay_seconds` (up to 600 s) sleeps on its worker in slices of at most one second, and the sleep ends when
  the pool is closing for a reconnect or the agent is stopping: the command is then not started, is answered
  REJECTED ("agent reconnecting" or "agent stopping") and its claim is released so a redelivery can run it.
  A protective action skips the sleep and, while the pool is closing, is not rejected: it starts at once
  (`command_start_gate.hpp`, the same `is_protective_action` predicate that picks the lane).
- **A protective action is never rejected as expired.** An ordinary command whose `expires_at` has passed
  when its stagger or delay ends is answered REJECTED ("command expired after stagger/delay"). A
  protective action is exempt (`command_may_expire`, `command_start_gate.hpp`, the same predicate): a
  protective command that was queued longer than its expiry still runs. The stored-state reconciler stays
  the authority and re-applies drift, so a late containment is applied rather than dropped.
- **The protective drain is not bounded, and it is counted.** A protective task that is queued or starts
  while the pool is closing runs to completion, and the pool destructor waits for it. During a systemd
  stop that wait is inside the `TimeoutStopSec=60` budget, so a long protective drain ends in SIGKILL
  (`status=9/KILL`); on a reconnect teardown there is no budget. The
  agent counts each such run on `yuzu_agent_protective_commands_run_closing_total` and logs a WARN for the
  first five and then every hundredth run. There is no bounded drain.
- **Result writes share `stream_write_mu_`.** A protective result waits on the same stream write mutex as
  every ordinary result.
- **The `firewall` plugin has no plugin-level mutex**, so two protective commands can enter it together.
- It does not bound a stall inside an ordinary command (that is the helper-thread work in the plugins)
  and does not free a worker that is already stuck: the lane guarantees a worker, not a bounded pool,
  so a Linux/macOS `filesystem` stall can still hold ordinary workers. A bounded helper can itself stay
  blocked in the kernel until the plugin is unloaded; the host drain barrier is tracked in #8204. A
  `windows_updates.patch_connectivity` dispatch holds an ordinary worker for up to about 60 s. These
  are accepted residuals.
- A wedge is still visible only as commands that never finish; the tag above makes the pool state
  readable from the server, nothing more.

## Update (2026-12-13): the same lane on the server's gateway forwarder

The server's gateway forwarding pool (`server/core/src/gateway_forward_executor.hpp`, invariant
6) applies this pattern to whole forwarding calls: a protective call waits in its own queue,
taken first, and an ordinary call starts only under `ordinary_may_start_locked` (fewer than
`workers - reserved` ordinary calls in flight). Membership is the same `is_protective_action`,
through `is_protective_forward`. The reserve is 8 of 64, not 1, because a protective call there
is usually one device and the containment reconciler can re-apply several at once, while an
ordinary call can hold its worker for up to 360 s. The invariants below hold for it too, with
`GatewayForwardExecutor::ordinary_may_start_locked` as its one admission rule.

Governance F1 (same day) found the reserve alone was not enough there: a compromised,
quarantined agent can accept every protective command and never answer, and the containment
reconciler sends each such device a status read every 300 s and a re-apply after 60 s, so a few
such devices could hold every reserved worker for 360 s at a time and queue a new quarantine for
another device behind them. Invariant 7 of that header adds three measures the agent pool does
not need (there the agent's own commands are the only callers): a protective call has a 60 s
gateway time limit (75 s with its deadline margin for one device, plus 150 ms for each further
device of the call, whose answers are read one after another: up to 225 s for 1,000); at most one protective call is in flight per
agent, so an unanswering device holds at most one worker and its later protective calls wait
until the whole call that names it has ended, even when it has answered already, a call naming it and other devices sending the others at once; and a
containment call that finds no idle worker starts one more, up to 64 past the pool. Gate 3
(2026-12-13) split the protective queue in two: containment (`is_firewall_control_plugin`) is
taken before a Guardian rule push, which carries one command id per agent (so a fleet push is one
one-agent call per device) and may hold at most half the reserve (4) plus half the ordinary bound
(28), never an overflow thread. A new containment call for a device with nothing protective in
flight is then taken at once, whatever the rule-push backlog, unless 68 or more other devices
each hold an unanswered containment call; it then waits for one of those to end, each held at
most 75 s (one device; 225 s for 1,000) once sent, plus, before sending, the connection wait and backoff on an unreachable
gateway (about 21 s by default) and, after the stream ends, the ingest of that call's outcomes.
Gate 4 (same day, invariant 8) bounds that connection wait across clusters: at most one worker per
gateway connection waits for one that is not ready, and for 15 s after a failed wait that
connection's calls are resolved not delivered at once, so an unreachable cluster cannot occupy the
reserve or the overflow while another cluster's containment waits.

## Invariants (catastrophic-if-violated)

- The admission rule exists only in `ThreadPool::ordinary_may_start_locked`; a second copy at a call
  site is how the reserve silently erodes.
- The lane's membership is `is_protective_action`, never a second list.
- `reserved` is clamped below `workers`; the pool never reserves its last ordinary worker.
- Tests assert exact numbers (pool of 4, reserve 1: 3 stuck ordinary tasks start, a 4th does not, a
  protective task runs promptly); removing the reserve must turn them red.
