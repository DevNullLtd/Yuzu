# Four-eyes (two-person integrity): preview flag

> **Preview. Do not enable in production.** This build can turn four-eyes on but has no way to
> approve a change. With it on, every action that changes a device is refused, except three
> actions the server sends on its own (see "What still changes devices"). A server started
> without the flag against a database that records four-eyes as on **refuses to start**. This
> release is not a control you can cite to an auditor: it blocks changes, it does not approve
> them. The approval path arrives in later releases (ADR-1009, epic #6060).

Four-eyes means that an action which changes a device needs a second person. This release ships
the switch, its durable state and the one place it is enforced. It does not yet ship a way to ask
for, or give, the second person's approval.

## Turning it on

| Flag | Environment | Default | Effect |
|---|---|---|---|
| `--four-eyes-mandatory` | `YUZU_FOUR_EYES_MANDATORY` | off | Enforce four-eyes. The first start with it records four-eyes as on in the database (a `four_eyes.enabled` critical audit row). |
| `--four-eyes-acknowledge-disable` | `YUZU_FOUR_EYES_ACKNOWLEDGE_DISABLE` | off | Turn four-eyes off in the database when an earlier start turned it on (a `four_eyes.disabled` critical audit row, and the `YuzuFourEyesDisabled` alert). Does nothing when four-eyes is already off, or when `--four-eyes-mandatory` is also given (including through its environment variable). Remove it after use: a later start that still carries it turns four-eyes off again whenever it finds the database recording it as on. |

Both are booleans: `1` or `true` turns them on, `0` or `false` leaves them off.

## What is refused

Every action whose catalogue row changes a device (dispatch class Mutating or Destructive) is
refused while four-eyes is enforcing, except three internal, server-only actions
(`__guard__.push_rules`, `asset_tags.sync`, `__sync__.settings`). That is 49 actions an operator
can reach today. Read-only actions are not affected.

The refusal applies to every caller that passes the permission check: an administrator, an
elevated operator, an API token of any kind, every MCP tier, an approved request, and the
server's own background work (policy remediation, schedules, workflows). It is made at the one
dispatch check every surface shares. For an operator caller the permission check still runs
first, so a caller who lacks the grant is told `forbidden`, not `second_person_required`.

The refusal has its own reason:

| `reason` | HTTP | Meaning |
|---|---|---|
| `second_person_required` | `403` | Four-eyes is enforcing and the action changes a device. No grant lifts it, and this build has no way to approve one. |
| `four_eyes_state_unknown` | `500`, retryable (`retry_after_ms` `5000` where the surface carries one) | This server's own flag is off and it has not read the four-eyes state for more than 180 seconds, so it enforces. It clears on the next successful read. A server whose flag is on never answers this: it answers `second_person_required`. |

Both are counted in `yuzu_server_dispatch_denied_total{reason}`. The REST dry run, the MCP dry
run, the workflow pre-check and the send itself all answer by cause, with the reason token in the
body; the workflow pre-check no longer reports them as a plain `dispatch_denied`.

### Refusals while you author

Creating or approving a policy fragment, and installing a product pack, that names a Mutating or
Destructive instruction is refused `403 second_person_required` at that moment, while four-eyes
is enforcing, not only when the instruction is later sent. The fragment or pack is not stored. The
token is in `error.reason`. If the server cannot read its four-eyes state at that moment (`four_eyes_state_unknown`), authoring answers `503` with `error.reason` `authorization_unavailable`, which is retryable, and not a `second_person_required`.

### Who sees a refusal

A request-driven surface (REST, MCP, the dashboard) answers the caller and writes a `denied`
audit row naming the reason. Background callers (schedules, policy remediation, `/auto` Deploy,
workflows run by the server) do not write a `denied` audit row: they count the refusal in
`yuzu_server_dispatch_denied_total{reason}` and write a log line. A scheduled occurrence that is
refused `second_person_required` is recorded as a missed occurrence and the schedule moves on;
one refused `four_eyes_state_unknown` is retried with back-off, as for a secret-store outage, until
the state can be read. A workflow that is already running when four-eyes turns on stops at its
first refused step that stays refused, whatever that step's `onFailure` says, and the steps before it
stay applied; the steps after it are not sent and are recorded `skipped` with the refusal's reason
token. A step refused `four_eyes_state_unknown` is retried first, as its retry count allows, and stops
the run only if it is still refused: a refusal that a retry gets past does not stop the run. The
dashboard route `POST /api/workflows/{id}/execute` answers a run stopped this way with the refusal, not
the started-run answer. When nothing had been sent it answers `403` or `500` (with `error.reason` and
`error.execution_id`) and an error toast. When an earlier step had been sent it answers `202` with
`status: "aborted"`, the `reason`, `retryable: false`, a message and a remediation, and a warning toast:
the same word and status the REST v1 route and MCP `execute_workflow` use for a run that sent something
and then stopped (their top-level `reason` is the refusal token too, and their message says the later
steps were skipped). That answer carries no retry hint: the earlier steps stay applied, and running the
workflow again repeats them. A client branches on the body `status`, not on the HTTP code, because the
`202` of a started run and the `202` of a stopped one differ only in the body.

### Device quarantine

While four-eyes is enforcing, an operator's request to quarantine a device, to release one, or to
end its record with `DELETE ... ?force=true` is refused before any record changes. A device quarantine the server has already stored keeps being re-applied, and a
release it already owes is still sent, by the quarantine reconciler with the stored whitelist,
and nothing else gets that exemption. So a quarantined device stays contained until four-eyes is
turned off. To release one, restart the server with `--four-eyes-acknowledge-disable` (see
[Recovery](#recovery)) and release it as usual.

### What still changes devices

Three internal actions are exempt on purpose, because refusing them would stop the server's own
convergence: `__guard__.push_rules` (the Guardian rule push), `asset_tags.sync` (tags) and
`__sync__.settings` (software collection settings). The server sends them itself, but an
operator's edit of a Guardian rule, a tag or a collection setting is not gated by this preview,
and the next push carries it to the device. Closing those three gaps belongs to later releases;
until then four-eyes does not stop an operator who can edit them. It also does not cover a
gateway management-port command, an agent update, or anyone with access to the host or the
database.

### MCP approved requests

In MCP, recalling a tool with an approved one-time ticket spends the ticket first and then the
action is refused while four-eyes is enforcing, so the ticket is lost. While four-eyes is
enforcing that ticket could never have succeeded, but once four-eyes is turned off the operator
needs a new approval. A later release changes the order.

## The durable state

Four-eyes is recorded in one database row, `approval_manager.four_eyes_state` (created by the
approval store's migration v5), so turning it off is a deliberate step the server audits:

* A start **with** the flag turns the row on if it is off. If that write fails the server still
  enforces (its own flag is on) and tries again at the next refresh.
* A start **without** the flag, against a row that is on, **refuses to start** and exits non-zero.
  The error names `--four-eyes-acknowledge-disable`. Start with the flag to keep four-eyes on, or
  with `--four-eyes-acknowledge-disable` to turn it off.
* With `--four-eyes-acknowledge-disable` the server turns the row off, writes the critical audit
  row, and only then serves. If either write fails the server exits non-zero. A failure before the
  commit leaves the row on; a failure at the commit itself cannot tell whether it went through,
  so read the row (see Recovery) before you rely on either answer.
* If the row cannot be read at start, the server refuses to start. The log line includes the
  database error.

Every change the server makes to the row is one database transaction with its critical audit row:
both commit or neither does. Two servers starting at once leave one value and one audit row.

A running server enforces when its own flag is on, or when the row it last read is on, or when it
has not read the row for more than 180 seconds. It re-reads the row every 60 seconds, and every 10
seconds while the last read failed. A server started without the flag begins enforcing within
about a minute of another server turning the row on. A server that still has the flag on writes
the row back on within a minute if another server turned it off, so stop every such server before
you turn four-eyes off.

### A database guard

Migration v6 puts a trigger on `approval_manager.four_eyes_state`. It refuses a direct SQL
`UPDATE` or `DELETE` that turns four-eyes off, unless the transaction has set
`yuzu.four_eyes_transition` to `four_eyes_state`, which is what the server's own change does. It
refuses any `TRUNCATE` always: the setting does not permit it.
A casual or accidental edit therefore fails loudly instead of switching four-eyes off with no audit
row. **It is not tamper-proof.** A database role can set the same setting, drop the trigger,
restore an older backup, or run an older server build, and each of those turns four-eyes off with
no `four_eyes.disabled` row and no alert. Detecting that is later work.

### What this build does not protect

* **The 180 second window (a residual).** For up to 180 seconds of failed reads a server keeps
  acting on the last value it read. A server whose flag is off and whose last read said off keeps
  sending device changes for that time. After it, it refuses with `four_eyes_state_unknown`. This
  also applies to a server that never had four-eyes turned on: if the database state cannot be
  read for more than 180 seconds it refuses device changes until a read succeeds.
* **One server.** One server is the supported shape for this preview. A second server started
  without the flag enforces within a minute of its next successful read. A connection string that
  names several hosts, where a lagging standby can answer the read, is not supported.
* **Rolling back.** An older build ignores the row and does not enforce four-eyes. Rolling back to
  a build without this change is not supported while four-eyes is on.

## Evidence: was four-eyes enforcing at time T?

* The `four_eyes.enabled` and `four_eyes.disabled` critical audit rows (see
  [audit-log.md](audit-log.md)) give the time, the build and `changed_by` of every change the
  server made. An audited turn-off records no person: its principal is `system:four-eyes` and its
  `changed_by` is `boot:acknowledge-disable`. Keep your own change record that names who restarted
  the server with that option. The row itself shows the current state:
  `SELECT enforcing, since_ms, build, changed_by FROM approval_manager.four_eyes_state`.
* `yuzu_four_eyes_mandatory` is the per-server answer (1 while that server enforces).
* `yuzu_server_dispatch_denied_total{reason="second_person_required"}` and the `denied` audit
  rows show refusals that actually happened.

Limits: a server whose flag is on and whose row write failed enforces with no critical row (the
`YuzuFourEyesStateMismatch` alert is the only trace). A turn-off made in SQL leaves no audit row.
The guard allows an on-to-on rewrite of the row, so `changed_by`, `since_ms` and `build` on an
enforcing row are not trustworthy evidence on their own: the audit rows are.
The gauges come from each server's refresh thread, so they can lag the real state by more than a
minute. Audit rows are removed when they age out under the audit retention setting (365 days by
default), so export the `four_eyes.*` rows if they must be kept longer.

## Metrics and alerts

| Metric | Meaning |
|---|---|
| `yuzu_four_eyes_mandatory` | 1 while this server enforces four-eyes (its flag, the row, or an unknown state), else 0. |
| `yuzu_four_eyes_state_mismatch` | 1 while this server's flag differs from the row it last read (the row reads as off before the first read). |
| `yuzu_four_eyes_state_stale` | Seconds since the last successful read of the row, `-1` before the first one. |
| `yuzu_four_eyes_critical_events_total{event}` | Committed critical audit rows, `event` `four_eyes.enabled` or `four_eyes.disabled`. Pre-seeded at 0. |

| Alert | Fires when |
|---|---|
| `YuzuFourEyesDisabled` (critical) | A server turned four-eyes off with `--four-eyes-acknowledge-disable`. It stays on until that server restarts. |
| `YuzuFourEyesStateMismatch` (warning) | A server's flag and the row have disagreed for 5 minutes. |
| `YuzuFourEyesStateUnknown` (critical) | A server has not read the row for more than 180 seconds. A server with its flag off is refusing every device change with `four_eyes_state_unknown`; a server with its flag on is already refusing with `second_person_required`. |

A refused start serves nothing, so the server's own metrics do not show it: Prometheus shows the
target as down, and the reason is the `four-eyes:` error line in the server log.

## Recovery

All three alerts link here.

**Four-eyes is on in the database and you want it off (or need to release a quarantined device).**
Stop every server that still runs with `--four-eyes-mandatory`, then start one server with
`--four-eyes-acknowledge-disable` and without `--four-eyes-mandatory`. It writes the
`four_eyes.disabled` row and `YuzuFourEyesDisabled` fires until that server restarts. Then remove
`--four-eyes-acknowledge-disable` (and `YUZU_FOUR_EYES_ACKNOWLEDGE_DISABLE`) from the start
configuration. If `YUZU_FOUR_EYES_MANDATORY` is set in the environment the flag is on and the
acknowledge option is ignored: unset it.

**The server refuses to start: "the database records four-eyes as ON".** This is the intended
refusal. Pick the flag (keep it on) or the acknowledge option (turn it off), as above.

**The server refuses to start: the four-eyes state could not be read.** Read the database error in
the log line. Typical causes are a missing permission on the `approval_manager` schema or a
database that answers too slowly. Fix the cause and start again. Neither flag changes this
refusal. A missing `four_eyes_state` table is a different failure: the approval store's
migration did not run, and the server stops earlier with `[PG] Refusing to start: approval
manager migration/open failed`.

**The acknowledge option failed** (the log says turning the state off, with its audit row,
failed). The change may or may not have committed: a failure at the commit itself cannot tell.
Read the row to confirm (`SELECT enforcing FROM approval_manager.four_eyes_state`). The audit
store is the usual cause: check the database and the audit store. To keep serving while you fix
it, start with `--four-eyes-mandatory`; that is safe either way, because it keeps four-eyes on
and turns the row on if it is off.

**A start keeps failing in a loop.** A service manager restarts the server on failure. Under
systemd, `StartLimitBurst` eventually stops it; under compose, a `restart:` policy keeps going.
Read the `four-eyes:` log line instead of waiting for the limit.

**Last resort, with all servers stopped.** If the audited path cannot work, edit the row by hand.
This writes no audit row and raises no alert, and because of the guard it needs the transaction
setting:

```sql
BEGIN;
SELECT set_config('yuzu.four_eyes_transition', 'four_eyes_state', true);
UPDATE approval_manager.four_eyes_state
   SET enforcing = false, since_ms = (extract(epoch from now()) * 1000)::bigint,
       changed_by = 'manual:<your name>'
 WHERE id = 1;
COMMIT;
```

Record who did it and why in your own change record, because the server has none.

Details: `server/core/src/four_eyes_state.hpp` and ADR-1009, "Update (2026-12-16)".
