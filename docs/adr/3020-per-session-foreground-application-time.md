---
status: proposed
date: 2026-12-23
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision). Ratified by PR approval from the engineering
  colleagues under the dev-branch protection rule (at least one non-author approval).
effective: >-
  Binding once accepted, for per-session foreground application time: what `app_usage` measures, how it is
  acquired on each OS, which OSes collect it, how it is attributed, kept and read. Echo's machine-scope
  usage fold and the `app_usage` daily-sync source are outside this ADR and are not changed by it.
scope: >-
  agent, server: the measurand, the per-OS mechanism, the platform scope, the attribution, the switch, the
  retention and the read of foreground time per signed-in user, per application, per UTC day.
builds-on: >-
  ADR-3003 (the user-session bridge and its helper), ADR-3008 (bounded OS calls in agent core),
  ADR-3018 Decision 15 (machine-scope usage collection), ADR-0016-agent-daily-sync-framework,
  ADR-0033 (access-control spine)
related: ["3003-user-session-helper", "3018-software-licensing-entitlements", "0016-agent-daily-sync-framework"]
context-refs: ["#2744", "#8935", "#6570", "agents/plugins/app_usage/README.md", "docs/user-session-bridge.md"]
---

# ADR-3020: Per-session foreground application time

## Context

Issue #2744 asks four questions that ADR-3003 deliberately leaves open: what `app_usage` measures for a
signed-in user, how that is acquired on each OS, which OSes it covers, and whether the figures belong to
the user or to the device. ADR-3003 owns the session boundary: a helper that runs as the signed-in user,
reached by the agent through the user-session bridge. It names `app_usage` only as an illustration and
binds nothing about its measurand (its `effective:` item (e)).

`app_usage` reads Echo's machine-scope usage fold: which executables ran, for how long, on the machine,
with the user reduced to a count. That answers "what runs on this device". It cannot answer "which
application did each signed-in user have in front, and for how long", because a process that runs is not
a window that has the focus. The second question is per-user by construction, and ADR-3018 Decision 15
fixes the usage collection that feeds licence reclamation as a machine-scope daily-sync source with the user
dimension dropped on the device. The two are reconciled below, not merged.

## Decision

### D1. The measurand

The measurand is **foreground seconds**: for one signed-in user, the whole seconds an application's window
held the foreground, summed per application, per user, per **UTC day**. An application is its **executable
file name** (lower case, no directory), nothing else.

Time with no application to attribute is a second, closed measurand of the same record, `unobserved`, with
one of six reasons: `no_foreground_window`, `secure_desktop`, `access_denied`, `process_gone`,
`immersive_host_unresolved` or `subject_cap`. Idle time is not separated from foreground time: a window
that holds the focus while the user is away is counted, and a separate idle measurand is #6570.

Launch counts, per-application resource consumption and licence-seat utilisation are not measured here.

### D2. The mechanism on Windows

The collector runs as the signed-in user in the session helper (ADR-3003), one slice at a time. It listens
for the system's **focus-change notifications** (`EVENT_SYSTEM_FOREGROUND`, and `EVENT_SYSTEM_DESKTOPSWITCH`
so a change of input desktop is seen), installed out of context and skipping the helper's own process, and
waits with a message-pumping wait. A notification fires only when the focus changes, so the collector
sleeps between changes. It identifies the process that owns the foreground window with a limited-rights
open (`PROCESS_QUERY_LIMITED_INFORMATION`) and a path query, and reduces the path to the executable name.
The input desktop is read with `OpenInputDesktop`; when it is not the helper's own desktop the time is
`secure_desktop` (a locked screen and an elevation prompt share that one reason). A window of the
application host process that hosts packaged applications is resolved to the process of its child window,
and is `immersive_host_unresolved` when no child answers.

The collector **never reads window text**. It calls no `GetWindowText`, `InternalGetWindowText`,
`WM_GETTEXT`, `SendMessage` or `GetClassName`, no title, document name, URL or class name reaches a row,
and `tests/test_app_usage_no_window_text_lexical.py` fails the build on a call that could. It makes no
profiling-grade system-wide trace and starts no thread of its own. A process it cannot name reaches no row
under a made-up name.

### D3. Platform scope

Windows collects foreground time in this build. The macOS position is a stated scope decision, not a silent
gap: an `NSWorkspace` activation notification identifies the application by bundle identifier and needs no
Screen Recording grant, and this ADR commits any macOS leg to never reading a window title, as ADR-3003
does. That leg is not built, so macOS answers `constrained|foreground_not_captured|...` with rc 0. Linux has
no leg: the endpoints it covers are predominantly headless servers where foreground time has no meaning, and
it answers the same constrained row. Neither OS is declared supported.

### D4. Attribution

Foreground time is attributed to the **signed-in user**. Each stored row and each row an operator reads
carries a **user key**, the user's account security identifier (SID) as the bridge's backend proved it,
and **never the account name**. The key is not read from the helper. Foreground time is **stored on the
device**, in the agent's own store, and **leaves the device only through the operator's read** of the
`foreground` action. The `app_usage` daily-sync source stays the machine-scope `last_used` read of Echo's
fold: it carries no foreground row, and the user dimension of ADR-3018 Decision 15 is not changed.

Every row of `app_usage`, the foreground rows included, is on the **Forensics read tier**: the stored
response is served only to a caller holding global `Forensics:Read` (ADR-0033, `docs/authz-model.md`).

### D5. Off until switched on, per device

Collection **is off until an operator sends `foreground_switch` with `state=on` to one device**. The switch
is a `Mutating`, `Reversible` action on the `Forensics` securable at `Write`, behind the
`AdminOrApproval` gate, and **it names exactly one explicit device**: the dispatch refuses any target that
is not one explicit device. It turns collection off with `state=off`. The state is stored on the device and
survives an agent restart. A policy cannot dispatch it. The plugin kill switch does not stop a device that
is already switched on, until the server half of #8935 is built; this is a stated residual.

### D6. Retention and bounds

A day record is kept **30 days after the end of its UTC day**, deleted by the agent's clock-guarded purge
(`docs/clock-guarded-retention.md`). The store holds at most 32 users per UTC day, 256 subjects per
user-day (the applications and the unobserved reasons share the count) and 16 MiB of day records in all. A cap **refuses and never evicts**: nothing stored is deleted to
make room, and the refused time is shown as a gap or a session status. A slice that does not meet the
slice contract (`docs/user-session-bridge.md`, section 6.1) is refused whole and never truncated.

### D7. What is not counted is always shown

The agent **shows every second it did not count**: up to 300 seconds at each stop of the collector, of a
session or of the agent are not counted and appear as a `gap` row with reason `slice_lost`. The other gap
reasons are `slice_refused`, `subject_cap` and `not_collected`, and an unreadable day record is
`unreadable`. An answer with a gap, or with a session the agent could not collect from, is `CONSTRAINED`
and `PARTIAL`, **never an empty success**.

## Consequences

- An operator can ask, per signed-in user, which applications had the focus and for how long, on a device
  that was switched on for it. The answer is as trustworthy as that user's own session: a process running as
  the same user can answer in the helper's place (the accepted same-user residual of ADR-3003).
- The figures never leave the device except through one audited, single-target, approval-gated read, so a
  work-pattern figure per named account is not a fleet-wide data set.
- Day records add to the bridge's `kv_store.db` namespace: no new store, and the file does not shrink after a
  purge (`docs/user-session-bridge.md`, section 9).
- Time while the agent is not running is neither collected nor reported beyond the slice in flight.

## Alternatives considered

- **Aggregate to the device inside the agent and drop the user.** Removes the per-user figure the question
  asks for, and the per-device total is recoverable from the per-user rows at read time.
- **A resident helper that keeps running.** Gives continuous coverage at the cost of a per-user process
  that outlives its work and a second route to the session; the standing collector reuses the on-demand
  helper and its one execute site.
- **A system-wide ETW trace of window events.** Profiling-grade and far too costly for an always-on agent.
- **Window titles or document names.** Needs a per-user grant on macOS, exposes content on every OS and is
  ruled out by ADR-3003.
- **Idle time inside this measurand.** A separate measurand with its own mechanism (#6570).
- **A new store for the day records.** The bridge's existing namespace already carries the survey records and
  the purge; a second store would repeat both.

## Not decided here

The macOS leg, an idle measurand (#6570), the server half of the plugin kill switch (#8935), a local-day
option, and any per-device roll-up or fleet-wide read of foreground time.
