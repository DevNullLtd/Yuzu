# Four-eyes (two-person integrity): preview flag

> **Preview. Do not enable in production.** This build can turn four-eyes on but has no way to
> approve a change. With it on, every action that changes a device is refused. The approval
> path arrives in later releases (ADR-1009, epic #6060).

Four-eyes means that an action which changes a device needs a second person. This release ships
the switch, its durable state and the one place it is enforced. It does not yet ship a way to ask
for, or give, the second person's approval.

## Turning it on

| Flag | Environment | Default | Effect |
|---|---|---|---|
| `--four-eyes-mandatory` | `YUZU_FOUR_EYES_MANDATORY` | off | Enforce four-eyes. The first start with it records four-eyes as on in the database (a `four_eyes.enabled` critical audit row). |
| `--four-eyes-acknowledge-disable` | `YUZU_FOUR_EYES_ACKNOWLEDGE_DISABLE` | off | Turn four-eyes off in the database when an earlier start turned it on (a `four_eyes.disabled` critical audit row, and the `YuzuFourEyesDisabled` alert). Does nothing when four-eyes is already off, or when `--four-eyes-mandatory` is also given. |

Both are booleans: `1` or `true` turns them on, `0` or `false` leaves them off.

## What is refused

Every action whose catalogue row changes a device (dispatch class Mutating or Destructive) is
refused while four-eyes is enforcing, except three internal, server-only actions
(`__guard__.push_rules`, `asset_tags.sync`, `__sync__.settings`). That is 49 actions an operator
can reach today. Read-only actions are not affected.

The refusal applies to every caller: an administrator, an elevated operator, an API token of any
kind, every MCP tier, an approved request, and the server's own background work (policy
remediation, schedules, workflows). It is made at the one dispatch check every surface shares, so
no surface can send such an action while four-eyes is enforcing.

One thing still runs: a device quarantine the server has already stored keeps being re-applied,
and a release it owes is still sent, by the quarantine reconciler, with the stored whitelist. A
new quarantine or release request is refused like any other change.

The refusal has its own reason:

| `reason` | HTTP | Meaning |
|---|---|---|
| `second_person_required` | `403` | Four-eyes is enforcing and the action changes a device. No grant lifts it, and this build has no way to approve one. |
| `four_eyes_state_unknown` | `500`, retryable | The server could not read its four-eyes state for more than 180 seconds, so it enforces. It clears on the next successful read. |

Both are counted in `yuzu_server_dispatch_denied_total{reason}` and named in the
`command.dispatch` (or the surface's own) `denied` audit row.

## The durable state

Four-eyes is recorded in one database row, `approval_manager.four_eyes_state`, so turning it off
needs a deliberate, audited act:

* A start **with** the flag turns the row on if it is off. If that write fails the server still
  enforces (its own flag is on) and tries again every 60 seconds.
* A start **without** the flag, against a row that is on, **refuses to start** and exits non-zero.
  The error names `--four-eyes-acknowledge-disable`. Start with the flag to keep four-eyes on, or
  with `--four-eyes-acknowledge-disable` to turn it off.
* With `--four-eyes-acknowledge-disable` the server turns the row off, writes the critical audit
  row, and only then serves. If either write fails, nothing changes, the row stays on and the
  server exits non-zero.
* If the row cannot be read at start, the server refuses to start.

Every change of the row is one database transaction with its critical audit row: both commit or
neither does. Two servers starting at once leave one value and one audit row.

A running server enforces when its own flag is on, or when the row it last read is on, or when it
has not read the row for more than 180 seconds. It re-reads the row every 60 seconds, so a server
started without the flag begins enforcing within about a minute of another server turning the row
on. Until a read fails for 180 seconds, a server keeps acting on the last value it read. One
server is the supported shape for this preview.

## Metrics and alerts

| Metric | Meaning |
|---|---|
| `yuzu_four_eyes_mandatory` | 1 while this server enforces four-eyes (its flag, the row, or an unknown state), else 0. |
| `yuzu_four_eyes_state_mismatch` | 1 while this server's flag differs from the row it last read. |
| `yuzu_four_eyes_state_stale` | Seconds since the last successful read of the row. |
| `yuzu_four_eyes_critical_events_total{event}` | Committed critical audit rows, `event` `four_eyes.enabled` or `four_eyes.disabled`. Pre-seeded at 0. |

| Alert | Fires when |
|---|---|
| `YuzuFourEyesDisabled` (critical) | A server turned four-eyes off with `--four-eyes-acknowledge-disable`. It stays on until that server restarts. |
| `YuzuFourEyesStateMismatch` (warning) | A server's flag and the row have disagreed for 5 minutes. |
| `YuzuFourEyesStateUnknown` (critical) | A server has not read the row for more than 180 seconds and is refusing every change. |

Details: `server/core/src/four_eyes_state.hpp` and ADR-1009, "Update (2026-12-16)".
