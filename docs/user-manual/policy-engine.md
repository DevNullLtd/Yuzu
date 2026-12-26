# Yuzu Policy Engine

## Table of Contents

- [Overview](#overview)
- [Policy Fragments](#policy-fragments)
- [Policies](#policies)
- [Compliance Tracking](#compliance-tracking)
- [Fleet Compliance Summary](#fleet-compliance-summary)
- [Cache Invalidation](#cache-invalidation)
- [CEL Expressions](#cel-expressions)
- [REST API Endpoints](#rest-api-endpoints)
- [YAML Schema Reference](#yaml-schema-reference)

---

## Overview

The policy engine provides **Guaranteed State** -- a desired-state enforcement
system where the server declares what state endpoints should be in, and agents
continuously evaluate and remediate drift.

The system is built on two primitives:

1. **PolicyFragment** -- a single check/fix/postCheck pattern that tests one
   condition and optionally remediates it.
2. **Policy** -- a named binding of a fragment to a set of devices via scope
   expressions, triggers, management group bindings, and input parameters.

Policies are defined in YAML using the `yuzu.io/v1alpha1` DSL (the same schema
used for instruction definitions) and are managed through the REST API and the
compliance dashboard.

The implementation is backed by `PolicyStore` (PostgreSQL, schema
`policy_store`, ADR-0056), which stores fragments, policies, triggers, group
bindings, input parameters, and per-agent compliance status. Dispatch is
coordinated fleet-wide across server replicas via a durable claim, so exactly
one replica dispatches a given policy's check per interval regardless of how
many replicas are running.

---

## Policy Fragments

A PolicyFragment is the atomic unit of compliance. It contains:

- **Check instruction** -- an instruction definition that evaluates the current
  state. The check compliance expression (CEL) determines pass/fail.
- **Fix instruction** (optional) -- an instruction definition that remediates
  drift when the check fails.
- **Post-check instruction** (optional) -- a follow-up check to verify the fix
  was successful.

### Fragment Structure

Each fragment stores:

| Field | Description |
|---|---|
| `id` | Auto-generated unique identifier, or an explicit `id` of letters, digits, `.`, `_` and `-` (1 to 128 characters, not only dots); existing records are unaffected |
| `name` | Human-readable fragment name |
| `description` | What this fragment checks and fixes |
| `yaml_source` | Verbatim YAML source (source of truth) |
| `check_instruction` | Instruction definition ID for the check step |
| `check_compliance` | CEL expression evaluated against check results |
| `check_parameters` | JSON parameter bindings for the check instruction |
| `fix_instruction` | Instruction definition ID for the fix step |
| `fix_parameters` | JSON parameter bindings for the fix instruction |
| `post_check_instruction` | Instruction definition ID for the post-check step |
| `post_check_compliance` | CEL expression for post-check evaluation |
| `post_check_parameters` | JSON parameter bindings for post-check |

### Example Fragment YAML

```yaml
apiVersion: yuzu.io/v1alpha1
kind: PolicyFragment
metadata:
  name: ensure-defender-enabled
  description: Verify Windows Defender real-time protection is active
spec:
  check:
    plugin: security
    action: defender-status
    compliance: "result.realtime_protection == true"
  fix:
    plugin: security
    action: enable-defender
  postCheck:
    plugin: security
    action: defender-status
    compliance: "result.realtime_protection == true"
```

---

### Parameters that need an extra grant

A policy check or remediation is dispatched by the server itself, with no operator behind the dispatch. A parameter that makes an action need a different permission (today only `windows_updates.patch_connectivity` with a non-empty `targets`, which needs `Infrastructure:Read`) is therefore refused for a policy fragment: the dispatch is denied, no agent runs the check, and after the grace window every target reads `unknown` on each interval (the denial is visible as `yuzu_server_dispatch_denied_total{reason="forbidden"}` and a server warning, not as a per-target error). Use the action's default targets in a policy fragment, or run the probe as an operator-initiated command.

## Policies

A Policy binds a fragment to devices, defining when and where compliance
checks run.

### Policy Structure

| Field | Description |
|---|---|
| `id` | Auto-generated unique identifier, or an explicit `id` of letters, digits, `.`, `_` and `-` (1 to 128 characters, not only dots); existing records are unaffected |
| `name` | Human-readable policy name |
| `description` | What this policy enforces |
| `yaml_source` | Verbatim YAML source (source of truth) |
| `fragment_id` | Reference to the PolicyFragment |
| `scope_expression` | Scope engine expression for device targeting |
| `enabled` | Whether the policy is active (can be toggled) |
| `inputs` | Key-value parameters passed to the fragment's instructions |
| `triggers` | When to evaluate. **Only `interval` triggers are honoured as declared — every other type is silently ignored and the policy falls back to hourly evaluation of its full scope regardless.** You can always confirm what's actually stored: `GET /api/v1/policies/{id}` (and the policy list, `GET /api/v1/policies`) return each trigger's `type` and parsed `config` verbatim, so fetching the policy and comparing that against the cadence you intended is a working diagnostic — see "Trigger Configuration" below (#4244). |
| `management_groups` | Group IDs this policy is scoped to |

### Trigger Configuration

Triggers are stored per-policy with type-specific JSON configuration. **Corrected 2026-09-11 (Gate-of-record pass 5, sec-P5-1/CHAOS-P5-1/CHAOS-P5-2 — the pass 4 wording below contained a false claim of its own, and undersold the parser's fragility):** non-interval trigger types are accepted and stored, but IGNORED — they do NOT suppress evaluation. `trigger_type` is a free-text column and every kind below is accepted and persisted without validation. The due-policy scheduling query is a **`LEFT JOIN`** from `policies` to `policy_triggers` filtered to `trigger_type='interval'` **in the join condition, not the `WHERE` clause** (`server/core/src/policy_store.cpp:1242-1252`) — so every enabled policy produces exactly one row whether or not it has an interval trigger. A policy with only a `file_change`/`service_status`/`event_log`/`registry`/`startup` trigger (or no trigger at all) still gets that row, with `config_json` = `NULL`, and `NULL` falls back to the **3600-second platform default** (`interval_from_config_json(..., default_interval_seconds)`). The practical effect: a policy configured with a non-interval trigger still evaluates — every hour, against its full declared scope — as if it had an `interval` trigger set to the default.

**What you CAN see, and how to use it (corrects an earlier, false "nothing surfaces this" claim):** the policy-detail and policy-list REST reads genuinely return each trigger's `id`, `type`, and parsed `config` — `GET /api/v1/policies/{id}` and `GET /api/v1/policies` (and their legacy `/api/policies` twins, in `server/core/src/compliance_routes.cpp`). The compliance routes (`/api/compliance`, `/api/compliance/{policy_id}`) return status counts and per-agent results, not triggers. Only these config keys are kept when a trigger is stored: `interval_seconds`, `path`, `event_source`, `event_id`, `expression`; any other key (for example `service`, `log`, `hive`, `key`) is dropped, so those triggers show a `null` or partial `config`. Fetch the policy and look at its `triggers` array: if there's no entry with `"type": "interval"` and a numeric `config.interval_seconds`, the policy is on the 3600s fallback regardless of what other trigger types are listed. **What is NOT surfaced:** no validation or warning at policy-create time that a declared trigger type has no effect on cadence, and no dedicated metric reporting the *effective* evaluation interval after the parser's fallbacks — so you have to go looking, nothing tells you proactively. Tracked as issue #4244.

**The `triggers:` parser is a hand-rolled line scan, not a real YAML parser, and it is fragile in ways that compound the above:**

1. **Indentation:** `extract_yaml_section` keeps only lines *more indented* than the `triggers:` key itself — a `- type:` line indented at the *same* level as `triggers:` (a perfectly common, idiomatic YAML list style) yields **zero triggers parsed**, silently. See the indentation requirement spelled out under "Policy" below.
2. **Duration parsing:** `interval_seconds` is read with `std::stoi`, which parses a numeric *prefix* and stops — `interval_seconds: 5m` (a human writing "5 minutes" the way they'd say it) parses as `5`, i.e. **5 seconds, not 300** — a 60× tighter cadence than intended, silently.
3. **Range handling:** a value `std::stoi` can't parse as an `int` (e.g. a value larger than ~2.1 billion but still within `int64_t` range) is caught and stored as a **raw string** instead of a number; at dispatch time that string is re-parsed with `std::stoll`, which succeeds — so an accidental huge value doesn't error, it silently produces a multi-year effective interval. The policy dispatches roughly once and then not again for a very long time, while `enabled` keeps reporting `true` the whole time — there is no sign anything is wrong short of noticing the policy stopped producing results.

| Trigger Type | Config Example | What actually happens |
|---|---|---|
| `interval` | `{"interval_seconds": 300}` | Evaluates on your declared cadence (floored at 60s) — **if** the trigger actually parsed; see the fragility list above. |
| `file_change` | `{"path": "/etc/hosts"}` | **Ignored for cadence purposes** — the file-change condition has no effect on *when* evaluation happens. The policy still evaluates every **3600s** (default) against its full scope. Visible via `GET /api/v1/policies/{id}` (the stored `config` has no `interval_seconds`). See #4244. |
| `service_status` | `{"service": "sshd"}` | Same as `file_change` above. See #4244. |
| `event_log` | `{"log": "Security", "event_id": 4625}` | Same as `file_change` above. See #4244. |
| `registry` | `{"hive": "HKLM", "key": "SOFTWARE\\..."}` | Same as `file_change` above. See #4244. |
| `startup` | `{}` | Same as `file_change` above. See #4244. |

If you need a policy to re-evaluate on a specific cadence, declare an explicit `interval` trigger with the `interval_seconds` you want (as a plain integer, not a duration string) at the correct indentation (see "Policy" below) — do not assume a `file_change`/`service_status`/`event_log`/`registry`/`startup` trigger changes *when* evaluation happens; it doesn't, and the policy will silently run hourly against its full scope regardless. (Real-time, kernel-backed enforcement for a narrower set of settings exists on the agent-side Guardian path — see `docs/yuzu-guardian-design-v1.1.md` — which is a different mechanism from this server-side policy trigger configuration.)

> **Common mistake 1 — no interval trigger:** pasting one of the non-`interval` examples above (or any policy with no `triggers:` block at all) does not mean "this policy never runs" — it means "this policy runs every hour against its full scope." Nothing in policy creation or the dashboard proactively surfaces that fallback as distinct from a deliberately-configured hourly interval — but `GET /api/v1/policies/{id}` does show you the stored trigger `config`, so you can check (#4244). If a policy's checks are expensive or its scope is large, declare an explicit `interval` trigger with a cadence you've chosen on purpose, rather than relying on (or being unaware of) the default.
>
> **Common mistake 2 — wrong indentation silently drops all triggers:** writing `- type: interval` at the *same* indentation as the `triggers:` key above it (rather than indented one level deeper) parses as **zero triggers**, not an error — the policy falls back to the 3600s default exactly as if you'd written no triggers at all. A policy you believe is checking every 24 hours (`interval_seconds: 86400`) can end up running **24× more often** than intended this way, with every layer reporting healthy. See "Policy" below for the indentation the parser actually requires.
>
> **Common mistake 3 — duration strings and oversized values:** `interval_seconds: 5m` parses to `5` (seconds), not 300 — a **60× tighter cadence** than a human reading "5m" as "5 minutes" would expect. And an `interval_seconds` value large enough to overflow a 32-bit int (but still fitting in 64 bits) doesn't error either — it silently produces a multi-year effective interval, so the policy dispatches once and then appears to just stop, while still reporting `enabled: true`. Always write `interval_seconds` as a plain integer number of seconds, and sanity-check the value you get back from `GET /api/v1/policies/{id}` against what you intended.

> **Trigger limit:** The agent's trigger engine enforces a configurable maximum trigger count (default: 2000). Triggers beyond this limit are rejected with a warning log message. This prevents runaway policy deployments from exhausting agent resources. The limit can be configured via the agent API. (Note: this is the *agent's own* `TriggerType` engine used elsewhere in the product, e.g. §17 of the capability map — distinct from the server-side `PolicyStore` trigger-type column described above, which does not dispatch through that engine at all.)

### Management Group Bindings

Policies can be scoped to specific management groups. When a policy is bound
to a group, only agents that are members of that group (or its descendant
groups) are subject to the policy's compliance checks.

`managementGroups` takes management group **ids** (the 12-character id the
server assigns, e.g. `abc123def456`), not display names: a name matches no
group, so the policy would target nothing. An entry that cannot be a group id
(it holds a space or other punctuation outside letters, digits and `_ . : * -`)
is refused with `400` (#2123; malformed lists are covered below). A non-empty `managementGroups` list replaces the
policy's `scope` for targeting.

### YAML line endings, comments and lists

Policy and fragment YAML is read by the server's own line scanner (#2123):

- **Line endings:** LF, CRLF (Windows) and a lone CR are all line breaks, so a
  file authored on Windows reads exactly like its LF copy.
- **Comments and blank lines** may appear anywhere inside a block, at any
  indent; they never end the block.
- **Inline lists** (`tags: [prod, pci]`) must open and close on the **same
  line**. For several lines use a block list of `- item` lines.
- **Block lists:** keep every `- item` line at the same indent. A `- item` line
  out of line with the others, or an item continued on the next line, makes
  the list unreadable as written, and the policy is refused with `400` rather
  than stored with a different scope. The same applies when a list is followed
  directly by another list's next item: end the list with another key first.
  A line missing its `- `,
  an empty-string item (`- ""`), and a `- item` line indented to
  `selector:`'s own column, are refused the same way.
- A single value where a list is expected (`tags: prod`,
  `managementGroups: abc123def456`) is refused: write `tags: [prod]` or a
  `- prod` line. `tags: null` (or `~`) on its own means no tags; followed by
  `- item` lines, as with a value or an inline list followed by them, it is
  refused.
- A key is read only as the **first word on its line**: `scope:` inside a
  one-line value (`description: "see scope: x"`) or a comment is not the
  policy's scope. A line inside a multi-line `description: |` block can
  still be read as a key (see below).
- **Not yet refused** (tracked on #2123), so avoid them: a list line indented
  at or shallower than `scope:` itself, a `- item` written after another key
  (such as `platform:` under `selector:`, or any key after
  `managementGroups:`), tab characters in indentation, a `scope:` or
  `managementGroups:` line inside a multi-line `description: |` block, a
  null list item (a bare `- `, `tags: [,]`, or the empty entry in `[a,,b]`),
  a quoted key (`"tags":`) or a space before the colon (`tags :`), neither
  of which is read as the key, a block-scalar value (`platform: >`), a
  duplicate key (the server reads the first, a YAML parser the last), a
  flow-mapped selector (`selector: {tags: [prod]}`), and a compact
  `triggers:` list. Each can still drop or replace an entry without an
  error, leaving the policy targeting a broader, narrower or different
  device set than its YAML says. A lone CR is also a line break to the
  server, but terminals and diffs render it as nothing, so a key after one
  is read without showing on its own line. Keep a list's `- item` lines
  together, directly under their key, write keys unquoted with the colon
  straight after the name, each key once, in block style, indent with spaces
  only, and keep those key names out of multi-line descriptions.

### Example Policy YAML

```yaml
apiVersion: yuzu.io/v1alpha1
kind: Policy
metadata:
  name: baseline-security
  description: Enforce security baseline on production servers
spec:
  fragment: ensure-defender-enabled
  scope: "tag:environment == 'production'"
  triggers:
    - type: interval
      interval_seconds: 300
  managementGroups:
    # the eu-production-servers group's id (ids, not names)
    - 3f9c2a7b1e04
  inputs:
    severity_threshold: "high"
```

**The interval trigger's config key is `interval_seconds`, not `interval`.** The
loader reads it via `extract_yaml_value(item_block, "interval_seconds")`
(`server/core/src/policy_store.cpp:655`) — a trigger block with any other key
name (including the easy-to-guess `interval:`) parses with no `config_json`
and silently falls back to the **3600-second** platform default
(`policy_evaluator.hpp:107`), not the value you wrote. This corrects an
earlier revision of this manual that itself used the wrong key. *(Corrected
2026-09-10, Gate-of-record pass 4 item 1.)*

**Indentation matters, and it is stricter than valid YAML in general
(added 2026-09-11, Gate-of-record pass 5, CHAOS-P5-1).** The `- type:` line
above **must** be indented *more* than the `triggers:` key it belongs to —
in this example, `triggers:` is at 2 spaces and `- type: interval` is at 4.
`extract_yaml_section` (`server/core/src/yaml_scan.cpp:279`) discards every
line that is not strictly more indented than the section's own key, so the
equally-valid, equally-common YAML style where a list's dashes align with
their parent key —
```yaml
  triggers:
  - type: interval
    interval_seconds: 300
```
— parses as **zero triggers**, silently, with no error. Always indent
`- type:` at least one level deeper than `triggers:`, exactly as shown in
the example above.

---

## Compliance Tracking

The policy engine tracks compliance status per agent per policy. Each
`PolicyAgentStatus` record contains:

| Field | Description |
|---|---|
| `policy_id` | The policy being tracked |
| `agent_id` | The agent being evaluated |
| `status` | Current compliance state |
| `last_check_at` | Unix timestamp of last check evaluation |
| `last_fix_at` | Unix timestamp of last fix execution |
| `check_result` | JSON output from the last check instruction; for a check on a Forensics-tier action, the fixed token `{"reason":"restricted_answer"}` and no check output |

### Status Values

| Status | Meaning |
|---|---|
| `compliant` | Check passed -- the endpoint is in the desired state |
| `non_compliant` | Check failed -- the endpoint is not in the desired state |
| `unknown` | Not yet evaluated, status invalidated, or the agent did not respond to a check within the grace window |
| `fixing` | Fix instruction is currently running |
| `error` | Check or fix instruction failed to execute, **or the policy is misconfigured** (e.g. an empty compliance expression — a policy that checks nothing is reported as `error`, never `compliant`), **or the agent's response could not be evaluated** (output nested past the depth guard, an evaluation that threw, or a compliance expression that fails to evaluate, such as a division by zero; all three are counted in `yuzu_server_policy_unevaluable_responses_total{reason}`; a numeric JSON value is compared as text and is not an error; `reason="expression"` covers an expression that evaluates to no value: a division by zero, a type error, a timeout, or an expression that does not parse or is over-long. A `result.<field>` the response lacks reads as an empty string, which is false: the verdict is `non_compliant`, not `error`, and nothing is counted; only that device is affected) |
| `blocked` | Policy evaluation did not dispatch the check or fix, because its instruction names an action that policy evaluation does not run, or has an approval mode other than `auto` (see [Action approval and the `blocked` status](#action-approval-and-the-blocked-status)). Nothing was sent to the device. A check that runs an action of a Forensics-tier plugin that carries an execute gate shows `blocked` for this reason (`gated`); a check on a `certificates` read action (`list`, `details`, `discover` or `protocols`), on `imprint.status` or on `interaction.survey_result`, which have no gate, is scored instead, while a check on `certificates.scan`, `certificates.walk`, `imprint.configure` or `imprint.find`, which have one, shows `blocked` (see [Forensics-tier plugins](#forensics-tier-plugins-as-policy-checks)). It counts as failing and clears when a later dispatch records a real result. |

### Action approval and the `blocked` status

Policy evaluation applies the action approval requirement before it dispatches. A
policy's check, fix and post-fix check each name an instruction, and an instruction
names a plugin and an action. Before the pair is sent to a device, the server classifies
it against the same capability catalogue the interactive dispatch path uses, and
dispatches it only when all of these hold:

- the pair is classified, with exactly one catalogue row;
- the row is not reserved for the server's own use;
- the row has no execute gate (no approval requirement);
- the row is not Destructive, and is not a mutation that cannot be undone (`interaction.survey_cancel`
  is the one such action with no execute gate: a policy never withdraws a survey);
- the instruction's own approval mode is `auto`. Policy evaluation has no approval step, so an
  instruction whose approval mode is `role-gated` or `always` is refused, and so is an empty or
  unrecognised mode (the interactive path reads such a value as needing approval too).

Otherwise nothing is sent, and the policy shows `blocked` for its devices. The device's
`check_result` records the `phase` (`check`, `fix` or `verify`), the `reason`, and the
`plugin` and `action` as two fields:

| Reason | Meaning |
|---|---|
| `gated` | The action has an execute gate: running it interactively needs an administrator or an approval. |
| `destructive` | The action is Destructive, or it changes an endpoint in a way that cannot be undone and has no execute gate (`interaction.survey_cancel`). |
| `reserved` | The action is reserved for the server's own dispatch. |
| `unclassified` | No catalogue row names the pair, or its row has no execute gate recorded. |
| `ambiguous` | More than one catalogue row names the pair. |
| `unwired` | The server holds no capability catalogue for policy evaluation, so every dispatch is refused. |
| `approval_required` | The instruction's approval mode is not `auto` (`role-gated`, `always`, or a value that is not one of the modes). The action itself is one policy evaluation would dispatch; only the instruction's own approval requirement refuses it. It is reported after every other reason, so an action that is also gated, destructive or reserved shows that reason. |
| `dispatch_identifier_invalid` | The plugin or action is over 128 bytes or uses a character other than letters, digits, `_`, `.` and `-`. The row stores no plugin or action text. |
| `instruction_pair_mismatch` | The instruction resolves to a different `plugin` and `action` than the pair recorded for it when the fragment was approved (the definition was edited after approval). The row shows the current pair; the approved pair, and the fragment to re-approve (`fragment=`), are in the `policy.dispatch` audit row. Every other reason above takes precedence in the row, but the mismatch is still counted. It takes precedence over `fix_blocked_four_eyes` below: while four-eyes is enforcing, a repointed fix is refused under this reason (`409`), counted, with the approved pair in the audit row. |
| `snapshot_missing` | The fragment holds no record of the actions its instructions were approved for. Re-approve the fragment (see "Re-approving a fragment" below); the `policy.dispatch` audit row names it (`fragment=`). Like `instruction_pair_mismatch`, it takes precedence over `fix_blocked_four_eyes`. |
| `fix_blocked_four_eyes` | Four-eyes is enforcing and the fix changes a device, so a manual remediation was refused before the fix was claimed (`403`; see [four-eyes.md](four-eyes.md#automations-that-stop-while-four-eyes-is-enforcing)). Phase `fix` only. It is written only on a device that is `non_compliant` or already `blocked`: a compliant, unknown, error or never-checked device named in the request keeps its status, since nothing was sent. It is not written on a device another remediation owns (status `fixing`, or a claim taken and not yet stale) or on one at the retry cap, and a fix that any reason above refuses shows that reason instead. The next check that reads the device replaces it with the device's own result. A check that only reads still runs while four-eyes is enforcing; a check or post-fix check whose action changes a device is refused under `check_blocked_four_eyes` below. |
| `check_blocked_four_eyes` | Four-eyes is enforcing and the check or post-fix check names an action that changes a device (policy evaluation runs four such actions: `tags.set`, `tags.delete`, `agent_actions.set_log_level` and `chargen.chargen_stop`), so it was refused before anything was sent (`POST /api/policies/{id}/evaluate` answers `403`; see [four-eyes.md](four-eyes.md#automations-that-stop-while-four-eyes-is-enforcing)). Phase `check` or `verify`. A check that only reads is never refused under it, and every reason above takes precedence over it. A post-fix check refused this way does not undo the fix that already ran. When the four-eyes state cannot be read the check is held instead: nothing is sent and no status is written. For a scheduled or forced check the earlier verdict stays as it was, and since the check's interval is used up all the same, the policy's next due check asks again (one interval later, not at the next tick); `/evaluate` answers a retryable `503` `four_eyes_state_unknown` and can be retried at once. A held post-fix check leaves its devices `fixing` until the stranded-fixing sweep returns them to `unknown`. |

What this means in use:

- A **refused fix** (`POST /api/policies/{id}/remediate`) answers `409` and the devices
  become `blocked` with phase `fix`; the claim on them is released. A **refused post-fix
  check** leaves the fix in place and moves the devices from `fixing` to `blocked` with
  phase `verify`; it is not counted as a failed evaluation (`error`).
  A `blocked` status from a refused fix is not kept: the next check of an allowed
  instruction records the device's own result in its place. The lasting record of a
  refused fix is the `policy.remediate` `denied` row the route writes and the `policy.dispatch`
  audit row (each attempted every time, and each lost if the audit store fails to persist it;
  see the [audit log](audit-log.md)), and the `yuzu_server_policy_dispatch_denied_total`
  counter. A
  retry that names `agent_ids` answers the refusal `409` again; a retry with no `agent_ids`
  selects `non_compliant` devices only, so it answers "no non_compliant agents" until the
  next check scores the devices.
- **Re-approving a fragment.** A fragment is stored once and cannot be edited, so a `blocked`
  `snapshot_missing` or `instruction_pair_mismatch` policy is cleared by re-approving its fragment:
  `POST /api/policy-fragments/{id}/reapprove`. The caller needs `Policy:Write` and must be
  authorised, as an interactive dispatch would require, for every instruction the fragment names;
  the pairs they are told are stored as the fragment's new record, with the caller as
  `approved_by` and the time as `approved_at`, replacing the old one. Nothing re-approves a
  fragment on its own. A call with the same pairs as the stored record changes nothing (`200`,
  unchanged), including `approved_by` and `approved_at`. The
  write is compare-and-set: if someone else re-approved, or the fragment was deleted, between the
  caller's read and the write, the caller gets `409` and the other outcome stands. Before the
  write the route stores a `policy_fragment.reapprove` `attempted` row carrying the old and the
  new pairs; if that row cannot be stored the route answers `503` (`audit_unavailable`, retry
  after 5 seconds) and changes nothing. If the success row then cannot be stored, the approval
  stands and the response carries `"audit_persisted": false`. Re-approving authorises the
  actions, not the devices: the policies that use the fragment choose their scope, and any
  `Policy:Write` holder can change it. Policies that were `blocked` change at their next check or
  the next manual evaluate; re-approving does not start one.
- **Who may run the fix.** A manual remediation runs the fix as the server, so it also checks
  the person who asked: they must be authorised for the fix instruction's `plugin.action` as an
  interactive dispatch would require, and, when that action belongs to a Forensics-tier plugin,
  they also need global `Forensics:Read` (without it the answer is `403`; if the grant cannot be
  read, a retryable `503`). The fix reaches only the devices they may execute on.
  Devices the person cannot see are dropped from the request; if none is left the route answers
  `409`. If the person's visible devices cannot be read the route answers `503` (A4 `reason`
  `visibility_unavailable`, retry after 5 seconds), audited as `error`, and nothing is claimed.
  While four-eyes is enforcing, a fix that changes a device, that the action check admits, that the
  person may run and whose stored pair matches is refused with `403` `fix_blocked_four_eyes` (a
  retryable `503` `four_eyes_state_unknown` when the four-eyes state cannot be read, which writes
  no status and comes before the person and stored-pair checks), before anything is claimed. If
  four-eyes starts enforcing after that check, the
  person check or the send refuses with the same `403` after the claim: every claimed device
  shows `blocked` and the claims are released. If the state cannot be read at the person check,
  the answer is the person's retryable `503` `fix_instruction_authorization_unavailable`; at the
  send it is `four_eyes_state_unknown`; either way nothing is written. A person who may not run the fix gets their own answer
  instead, with no status written, and a fix whose stored pair does not match (or is missing) is
  refused under that reason (`409`, `blocked`, counted), also before anything is claimed. The order of refusals is otherwise: the action itself (`409`, `blocked`, as above), then the person
  (`403`, or `503` when their authority cannot be checked; no device status written, claims
  released), then the stored pair (`instruction_pair_mismatch` or `snapshot_missing`, `409`,
  `blocked`). The `policy.remediate` audit row names the cause: `denied` with
  `fix_instruction_not_authorized`, `fix_instruction_unauthenticated` (`401`),
  `fix_instruction_unknown` or `fix_instruction_changed`
  (the fix instruction changed while the request ran; `409`, retry), or `error` with
  `fix_instruction_authorization_unavailable`.
- **An instruction that no longer exists is an error, not a refusal.** If the check, fix or
  post-fix check names an instruction that was deleted, the devices get an `error` verdict
  (`result` `instruction_missing`, `phase` `check`, `fix` or `verify`) instead of keeping their
  last verdict, and `yuzu_server_policy_instruction_missing_total` moves. A manual
  `evaluate` or `remediate` answers `409` with `error.reason` `instruction_missing`. For a
  missing check instruction the `error` verdicts are written once per policy and not again for
  60 seconds after a write that reached every device; a request in that window still answers
  `409` but writes nothing.
- **A verdict that could not be written.** `error` and `blocked` verdicts are written in
  batches. If a batch cannot be written after its retries, those devices keep their previous
  verdict, which can read compliant, until the policy next writes one.
  `yuzu_server_policy_error_verdict_unwritten_agents` counts them, device by device, on the
  server that failed; a device leaves the count when a verdict for it is written, when its policy
  is disabled or deleted, or after 24 hours, and the count starts at zero after a restart.
  `YuzuPolicyErrorVerdictWriteFailed` alerts on it. A check-phase `error` verdict is never
  written over a newer verdict another server wrote while this one was retrying; such a device
  is counted as superseded in the server log, not as unwritten.
- `blocked` counts as **failing** in the "N failing" pill, the Failing checks readout and
  the home page tile. A later dispatch that records a real result replaces it. A
  refusal that repeats on every interval changes no status and writes no audit row, but it
  refreshes the time of the device's last check, so a refusal that still applies stays in
  the failing figure. The fleet figure applies its 24 hour freshness rule to `blocked` like
  every other status: a `blocked` row that nothing refreshes (the policy is disabled, the
  device left its scope or was removed) counts as `unknown` after 24 hours.
  The first refusal after a row went stale refreshes it at once, but the fleet figure is
  cached for 60 seconds, so that device can still show as `unknown` for up to 60 seconds,
  once.
- **To clear a policy's `blocked` rows at once, delete the policy**: its results are removed
  with it. Disabling it does not clear them: a disabled policy's `blocked` rows stay in the
  failing figure until the 24 hour rule above ages them out.
- **Storing a fragment authorises the person storing it.** `POST /api/policy-fragments` needs
  `Policy:Write`, and the caller must be authorised, as an interactive dispatch would require,
  for the `plugin.action` of every instruction the fragment names. The answers are stored with
  the fragment as its record of approved pairs, with the caller as `approved_by` and the time as
  `approved_at`; the dispatch check compares against this record every time the policy runs. An
  instruction that does not exist, or names no plugin or action, is a `400`; a caller who may not
  run one is a `403`; when the check cannot be answered (the instruction store, or the RBAC or
  plugin-configuration store behind a refusal, cannot be read) the answer is `503` with
  `retry_after_ms` 5000. The `policy_fragment.create` audit row records a refusal as `denied`
  (`instruction_unknown`, `unauthenticated` or `instruction_not_authorized`, with the dispatch
  check's own reason as `dispatch_reason`) and an unanswerable check as `error`
  (`authorization_unavailable`), never as `denied`. One limit applies to every check that uses
  the dispatch check (fragment create, re-approve, pack install and the fix check of a manual
  remediation): the outage is decided by reading the RBAC grant, or the plugin's kill switch,
  again after the dispatch check refused. A read that failed during the dispatch check and
  succeeds on that second read is reported as the refusal (`403`, audited `denied`) rather than
  as `503`. Nothing is stored or sent either way, and the same request answered after the store
  recovers gets the correct answer. A product pack's fragments are stored the
  same way, by the person installing the pack (see the [REST API](rest-api.md) product-packs
  section). A pack's instruction definitions are stored under new generated ids, so a pack's
  fragment cannot name a definition the same pack carries: it names one that is already stored.
- Creating a fragment or a policy, and enabling a policy, also runs the dispatch check above on
  each instruction and answers `400` for a pair it refuses (and `503` when the lookup cannot be
  answered, with `retry_after_ms` 5000 if the instruction store failed and `null` if the
  evaluator is unwired). Both bodies are the A4 error envelope. For a policy this check is
  advisory: the dispatch check is the control, and a write whose policy or fragment cannot be
  read at that moment skips it. A pack installs a policy whose instruction the dispatch check
  refuses; it shows `blocked` at its first dispatch, and enabling it through the route answers
  `400`.
- On fragment create this check runs before the fragment is parsed and stored, so before every
  other check on the fragment (its kind, size, compliance expressions, parameter keys and name).
  A fragment that names a refused instruction and also holds a parameter key with a control byte
  gets this `400` and one `policy_fragment.create` row with detail `reason=<reason> instruction=<id>`,
  not the `param_key_invalid` refusal.
- **No policy can run an action that has an execute gate, and nothing approves one.** There
  is no approval step for a policy and no setting that allows one, so a remediation attempt on a
  policy whose fix runs such an action is refused (`409`) and its devices show `blocked` until the
  policy's next check. This covers almost every
  action that changes an endpoint: file writes, registry changes, firewall and quarantine
  actions, content distribution, scripts, service start mode, certificate deletion, the power
  plan and others. The mutating actions that remain usable as a policy fix are exactly four:
  `tags.set`, `tags.delete`, `agent_actions.set_log_level` and `chargen.chargen_stop`. Every
  read-only action that has no execute gate and is not reserved for the server is usable as a
  check; a read-only action that carries a gate or is reserved (including every action of six of
  the nine Forensics-tier plugins, `certificates.scan`, `certificates.walk`, `imprint.find` and `interaction.survey_cancel`, which cannot be undone) is refused. The read actions `list`, `details`, `discover` and `protocols` of `certificates`, the `imprint` action `status` and the `interaction` action `survey_result` carry
  no gate, so a check on one is dispatched and scored (see [Forensics-tier plugins](#forensics-tier-plugins-as-policy-checks)). A remediation policy that
  needs any other action has to be run another way, for example by an operator running the
  action interactively, where the approval requirement applies. The Remediate button is still
  shown for a fix that will be refused: it is shown whenever the fragment has a fix.
- **An instruction that needs approval is not run by a policy either.** A check, fix or post-fix
  check whose instruction has approval mode `role-gated` or `always` is refused as
  `approval_required` and the devices show `blocked`, whatever its action (unless another
  reason applies first, see the table above). To use such an
  instruction in a policy, set its approval mode to `auto` (an instruction's approval mode is
  edited through `PUT /api/instructions/{id}` or `PUT /api/v1/instructions/{id}`); to keep it
  approval-gated, run it interactively or on a schedule, where the approval requirement
  applies. Of the shipped definitions, the 79 that set `role-gated` or `always` already name an action
  that has an execute gate or one policy evaluation cannot classify, so a policy dispatches
  none of them for that reason alone; this rule is the one that applies to a definition that
  is authored or edited.
- A refusal is counted in `yuzu_server_policy_dispatch_denied_total{reason}` and a
  `policy.dispatch` audit row is attempted (see the [audit log](audit-log.md) for when one is
  written and when one can be lost).
- `POST /api/policies/{id}/invalidate` resets `blocked` devices to `unknown`; the next
  dispatch records the refusal again if it still applies.

---

## Automatic Evaluation

Enabled policies are evaluated automatically by a background thread that runs
every **10 seconds** (the evaluation cadence). On each tick the server:

1. Selects every enabled policy whose evaluation interval has elapsed.
2. Resolves the policy's management group(s) or scope expression to a target
   agent list.
3. Dispatches the bound fragment's `check` instruction to those agents (over
   the same command path operator-initiated commands use).
4. After a **15-second grace window**, reads each agent's response, evaluates
   the CEL `check_compliance` expression, and writes the per-agent verdict.

The evaluation interval is taken from the policy's first `interval` trigger
(`interval_seconds`, clamped to a 60-second floor). A policy with no interval
trigger defaults to **3600 seconds** (1 hour). Dispatch timing is durable
(stored in Postgres), so an ordinary server restart preserves each policy's
last-dispatched time and does not reset its interval clock. Only the first
boot after a Postgres cutover — when that table is still empty — makes every
enabled policy due immediately (a freshly authored policy evaluates within
~25 seconds of creation, the same as any other newly-due policy).

Verdict semantics: a plugin failure / timeout / rejection / unevaluable response (nested past the depth guard, a thrown evaluation or a failing compliance expression) → `error` (an unevaluable response never affects another device's verdict; to act on one, check the `yuzu_server_policy_unevaluable_responses_total` reason; for `reason="exception"` the server log has a `could not be evaluated` warning, and for `reason="depth"` a `nested past the depth guard` error; both name the device. `reason="expression"` logs nothing per device; then fix the check expression or the check plugin on that device); a
non-responder after the grace window → `unknown`; a successful response that
fails the CEL → `non_compliant`; one that satisfies it → `compliant`. A check on a Forensics-tier action follows the same rules and stores the fixed token instead of its output (see below).

<a id="forensics-tier-plugins-as-policy-checks"></a>
**A policy check on a Forensics-tier action yields a verdict and nothing else.** The Forensics-tier plugins
(`app_usage`, `browser_inventory`, `certificates`, `execution_artifacts`, `imprint`, `interaction`,
`privacy_permissions`, `process_introspect`, `remote_access_audit`; the set is derived from the capability catalogue)
fall into two groups for policy evaluation.

- **A gated action is refused.** An action that carries an execute gate (every action of six of these plugins,
  `certificates` `scan`, `walk` and `delete`, `imprint` `configure` and `find`) is refused before anything is sent (see [Action approval and the
  `blocked` status](#action-approval-and-the-blocked-status)). The policy shows `blocked` for every agent, with
  reason `gated` and no check output. `interaction.survey_cancel` carries no execute gate, but it cannot be undone,
  so the policy refuses it with reason `destructive` and shows `blocked`.
- **An ungated action is scored.** The `certificates` actions `list`, `details`, `discover` and `protocols`, the `imprint` action `status` and the
  `interaction` action `survey_result` carry no execute gate, so the check is sent to the targets. The evaluator reads
  each device's response, applies the policy's compliance expression and stores the verdict: `compliant`,
  `non_compliant`, or `error` when the response cannot be evaluated or the plugin fails, and `unknown` for a device
  that did not answer within the grace window. The stored `check_result` is the fixed token
  `{"reason":"restricted_answer"}`; no row, value or excerpt of the response is kept in `policy_status`, shown on a
  compliance page, written to the audit log or logged. The response row itself stays in the response store under the
  `polchk-` execution at the Forensics read tier, served only to a caller who holds global `Forensics:Read`.

The verdict is one bit per device per evaluation, chosen by the compliance expression the policy's author wrote, so
an expression that tests one field of the answer tells every reader of the compliance pages whether that field
matched. That is the whole disclosure: the compliance pages (REST, MCP and the dashboard) serve the status and the
fixed token only. A `non_compliant` verdict makes the device eligible for an operator-run fix, as for any other
check.

Two writes need global `Forensics:Read`, because a policy that scores such an action releases the verdict to readers
who do not hold it:

- Storing a policy fragment whose check, fix or post-fix check runs an action of a Forensics-tier plugin
  (`POST /api/policy-fragments`, and approving it again).
- Creating a policy that uses such a fragment, by `POST /api/policies` or a product pack install.

While RBAC is off, only an administrator holds it. A service-scoped token is refused. A caller without it receives
`403` (audit reason `forensics_read_required`); if the grant cannot be read the answer is a retryable `503`. A policy that
already uses a fragment is not asked again when that fragment is approved again; the approver reviews the policies
that use it first.

A manual remediation (`POST /api/policies/{id}/remediate`, `Policy:Execute`) whose fix runs an action of a
Forensics-tier plugin needs global `Forensics:Read` as well, because the fix is authorised through the same check:
without it the route answers `403` (`error.reason` `fix_instruction_not_authorized`, the message names the
permission), and if the grant cannot be read, a retryable `503` (`fix_instruction_authorization_unavailable`).

Retained `policy_status` rows hold only the verdict and the token for such a check, so there is nothing to clean up
for it; deleting a policy (`DELETE /api/policies/{id}`, `Policy:Delete`) removes its status rows. The deployment
assumption behind this is the hard-cutover contract in the [upgrade guide](upgrading.md): a fresh database.

Implementation/lifecycle: the thread is `PolicyEvaluator`
(`policy_evaluator.{hpp,cpp}`), wired in `server.cpp` against a hoisted shared
`command_dispatch_fn`; per-agent verdicts are written via
`PolicyStore::update_agent_status`. The `policy_eval_thread_` is **joined
before the stores are destroyed** in `~ServerImpl`/`stop()` — the eval thread
dispatches through those stores, so the join-before-stores order is a
use-after-free guard any shutdown refactor must preserve.

> **Remediation is never automatic.** Detection runs on the schedule above;
> applying a fix is always an explicit, operator-gated action (see
> `POST /api/policies/{id}/remediate` below). A server restart does **not**
> reset an in-flight `fixing` row — the durable claim behind it survives the
> process. If the replica dispatching a fix dies mid-flight, the stranded
> `fixing` row is instead aged back to `unknown` (and becomes eligible for
> re-evaluation) by a continuous, age-gated sweep once `last_fix_at` is older
> than `fixing_stale_seconds` (default 1800s) — not immediately, and not tied
> to any restart.
>
> A manual remediation that fails inside the server after its fix may have been sent answers `500`
> (audited `policy.remediate` `error`, `reason=remediate_failed`). Its devices read `fixing`, the
> attempt counts against the fix-retry cap, the failure is counted under
> `yuzu_server_policy_eval_errors_total{phase="remediate_after_send"}`, and the targets stay claimed
> until the same `fixing_stale_seconds` sweep ages them out, so a second fix is not sent while the
> first may be running.
>
> **High Availability (HA): manual remediation is safe on multi-replica servers once the safe-to-scale gate lifts (ADR-2002 §7c); exactly one server replica is supported today.** Each target
> is claimed durably before the fix is dispatched, so two replicas cannot independently remediate
> the same agent. If a target has already exhausted its fix-retry cap for the policy, the
> remediation request is refused with HTTP 409 and the message "remediation already in flight or
> retry cap reached for this policy". The remediate response's `agents` count reflects **delivered**
> targets (the fix was actually dispatched to them), not attempted targets.
>
> **Scope of the guarantee.** The claim prevents two replicas from independently *claiming* the
> same `(policy, agent)` target only when both are running the **same schema version**. During a
> rolling upgrade across the migration boundary, an old binary that predates the durable claim can
> transiently run alongside a new one; that mixed-version window is covered today only by the safe-to-scale gate
> (`docs/ha-delivery-matrix.md`, which is procedural and not lifted), pending a durable
> cluster-capability admission gate (#6528). The exposure is one-directional — a row written by an old binary carries claim-generation
> `0`, a value a new binary never mints for its own claims. Separately, the guarantee is
> effectively-once, not exactly-once (consistent with ADR-2002): a replica that pauses for longer
> than `fixing_stale_seconds` between winning the claim and actually sending a command over gRPC —
> the fix, or the subsequent post-fix verify — can still deliver that one send after a sibling has
> reclaimed the target, because the wire send itself
> is not transactionally fenced. The durable claim prevents concurrent or duplicate *claims*; it
> bounds, but does not make impossible, a single late duplicate *dispatch* from a long-paused
> claim-holder.

### Forcing an immediate evaluation

`POST /api/policies/{id}/evaluate` dispatches a check immediately, ignoring the
interval. It returns `202` with an `execution_id`; verdicts land within roughly
15–30 seconds (next collection cycle). If the check names an action that policy
evaluation does not run, nothing is dispatched and the route answers `409` with a
remediation text that starts `policy_dispatch_refused` and names the reason; the
devices become `blocked` (see above). For every reason except `unwired` the text says to
change the instruction the policy uses. For `unwired` (the server's capability registry is
not available) the instruction is not at fault, and the text says to try again later.
While four-eyes is enforcing, a check that changes a device is refused with `403`
`check_blocked_four_eyes` (not the `409` above), or answered with a retryable `503` `four_eyes_state_unknown`
when the four-eyes state cannot be read.

---

## Fleet Compliance Summary

The `FleetCompliance` aggregate provides a fleet-wide view:

- **compliance_pct** -- percentage of (policy, agent) pairs that are compliant
- **total_checks** -- total number of tracked (policy, agent) pairs
- Breakdown by status: compliant, non_compliant, unknown, fixing, error, blocked

Per-policy summaries (`ComplianceSummary`) provide the same breakdown scoped
to a single policy.

The compliance dashboard (accessible at the Policies page in the web UI)
displays:

- Fleet compliance percentage with a color-coded bar
- Count of active policies
- Per-policy compliance percentage with drill-down to agent-level detail
- Per-agent status with last check time and check result

### Managing policies from the Compliance page

The page carries the same actions as the REST API; each control appears only
when the signed-in role holds the permission (the server re-checks every call).

| Control | Permission | What it does |
|---|---|---|
| **On** switch | `Policy:Write` | Enables or disables the policy. Both directions ask for confirmation: a disabled policy stops being re-checked and its last results go stale. |
| **Evaluate** | `Policy:Execute` | Dispatches a read-only check now. The toast shows the execution id, not a device count. |
| **Invalidate all** | `Policy:Execute` | Resets every result to unknown; fleet compliance reads 0% until devices check in. Confirmation required. |
| **New policy** / **New fragment** | `Policy:Write` | Paste YAML (up to 1 MiB); a refused document shows the server's message. Not available in this build: the controls appear only once the shared dialog script (`/static/yuzu-dialog.js`) is shipped, so create policies and fragments with `POST /api/policies` and `POST /api/policy-fragments` until then. |
| **Remediate** | `Policy:Execute` | Shown only when the policy's fragment has a fix. Runs the fix on whichever devices are non-compliant when you confirm. A fix whose action has an execute gate, is destructive (or cannot be undone) or is reserved for the server, or whose instruction needs approval, is refused, not dispatched, and the devices show `blocked`; the toast names the reason. |
| **Invalidate cache** | `Policy:Execute` | Resets one policy's results and its fix attempt counts. Confirmation required. |
| **Delete** (policy, fragment) | `Policy:Delete` | Confirmation required. A fragment still used by a policy cannot be deleted. |

---

## Cache Invalidation

When a policy's check instruction or compliance expression changes, agents
need to re-evaluate. The policy engine supports:

- **Per-policy invalidation** -- Reset all agent statuses to `pending` for a
  specific policy, forcing re-evaluation on the next trigger.
- **Fleet-wide invalidation** -- Reset all agent statuses across all policies.
  Use sparingly, primarily after bulk configuration changes or server upgrades.

Both operations are available via the REST API.

---

## CEL Expressions

Compliance expressions use [Common Expression Language (CEL)](https://github.com/google/cel-spec),
a non-Turing-complete expression language designed for security policies. CEL
provides strong typing, compile-time checks, and no side effects.

Compliance expressions are stored in `check_compliance` and
`post_check_compliance` fields. They are evaluated against the check
instruction's result data to determine pass/fail.

Example expressions:

```
result.realtime_protection == true
result.value == "expected" && result.type == "REG_SZ"
result.signature_age < duration('24h')
```

---

## REST API Endpoints

All policy engine endpoints are under `/api/` (legacy prefix). They require a
**route-specific** `Policy:*` RBAC permission — `Read`, `Write`, `Delete` and
`Execute` are granted independently, so the per-row `Permission:` annotations
below are the authority, not a blanket Read/Write pair. The REST reference
(`rest-api.md`) carries the same values.

### Policy Fragments

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/policy-fragments` | List all fragments. Query params: `name`, `limit`. Permission: `Policy:Read`. |
| `POST` | `/api/policy-fragments` | Create a fragment from YAML. Permission: `Policy:Write`. Body must be a complete YAML document or a JSON envelope `{"yaml_source": "<full YAML>"}` — see worked example below. `400` when an instruction it names is one policy evaluation does not run; `503` when that cannot be checked. |
| `DELETE` | `/api/policy-fragments/{id}` | Delete a fragment by ID. Permission: `Policy:Delete`. |

#### Worked example — `POST /api/policy-fragments`

The `kind` is a **YAML field** inside the body, not an HTTP query
parameter or top-level JSON key. The server checks `kind: PolicyFragment`
on the parsed YAML; sending `?kind=PolicyFragment` in the URL or
`{"kind":"PolicyFragment"}` outside `yaml_source` is silently ignored. If
the YAML is missing the `kind:` line you'll get an HTTP 400 with the full
expected schema in the error body.

**JSON envelope (recommended for programmatic callers):**

```bash
curl -X POST http://localhost:8080/api/policy-fragments \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/json" \
  -b cookie -d '{
    "yaml_source": "apiVersion: yuzu.io/v1alpha1\nkind: PolicyFragment\nmetadata:\n  name: ssh-disabled\nspec:\n  check:\n    plugin: services\n    action: status\n    parameters: { name: sshd }\n    compliance: \"result.state != \\\"running\\\"\"\n"
  }'
```

**Raw YAML body (alternative — content-type other than `application/json`):**

```bash
curl -X POST http://localhost:8080/api/policy-fragments \
  -H "Origin: http://localhost:8080" \
  -H "Content-Type: application/yaml" \
  -b cookie --data-binary @- <<'EOF'
apiVersion: yuzu.io/v1alpha1
kind: PolicyFragment
metadata:
  name: ssh-disabled
spec:
  check:
    plugin: services
    action: status
    parameters: { name: sshd }
    compliance: 'result.state != "running"'
EOF
```

Both forms produce a 201 with `{"id": "<fragment-id>", "status": "created"}`.

### Policies

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/policies` | List all policies. Query params: `name`, `fragment_id`, `enabled_only`, `limit`. Permission: `Policy:Read`. |
| `POST` | `/api/policies` | Create a policy from YAML. Permission: `Policy:Write`. Body: same shape as `POST /api/policy-fragments` — full YAML in `yaml_source`, with `kind: Policy`. `400` or `503` in the same cases, through the policy's fragment. |
| `GET` | `/api/policies/{id}` | Get policy detail including compliance summary and `remediation_available` (true when the bound fragment defines a `fix` instruction). Permission: `Policy:Read`. |
| `DELETE` | `/api/policies/{id}` | Delete a policy and its compliance data. Permission: `Policy:Delete`. |
| `POST` | `/api/policies/{id}/enable` | Enable a disabled policy. Permission: `Policy:Write`. `400` or `503` in the same cases, through the policy's fragment. |
| `POST` | `/api/policies/{id}/disable` | Disable an active policy. Permission: `Policy:Write`. |
| `POST` | `/api/policies/{id}/evaluate` | Force an immediate compliance check, ignoring the interval. Permission: `Policy:Execute`. Returns `202` with `execution_id`; `409` if the policy has no check instruction or matches no agents; `503` on a genuine store/InstructionStore degrade or (#4981 PR-1) if the policy's scope expression itself could not be evaluated — never reported as the `409` "matches no agents" case. `409` with a remediation text starting `policy_dispatch_refused` when the check names an action policy evaluation does not run (distinct from the `409` for nothing to dispatch). |
| `POST` | `/api/policies/{id}/remediate` | Manually remediate non-compliant agents. Permission: `Policy:Execute`. Only valid when `remediation_available` is true (else `409`). Optional body `{"agent_ids":[...]}` scopes the fix to a subset (intersected with the policy's own scope); absent ⇒ all currently `non_compliant` agents. Never automatic. `503` on a genuine store degrade or, when `agent_ids` is supplied, a scope-evaluation abort (#4981 PR-1) — never reported as the `409` "no in-scope agents" case. `409` with a remediation text starting `policy_dispatch_refused` when the fix names an action policy evaluation does not run; it is decided at dispatch, after the policy, fix-instruction, target and claim checks, which answer first. |
| `POST` | `/api/policies/{id}/invalidate` | Invalidate agent-side cache for this policy. Permission: `Policy:Execute`. |
| `POST` | `/api/policies/invalidate-all` | Invalidate cache for all policies (fleet-wide). Permission: `Policy:Execute`. |

### Compliance

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/compliance` | Fleet compliance summary (total, compliant, non_compliant, etc.). Permission: `Policy:Read`. |
| `GET` | `/api/compliance/{policy_id}` | Per-policy compliance detail with per-agent statuses, limited to the devices in the caller's scope. Permission: `Policy:Read` (fleet-read gate); audited, and refused with 503 if the audit row cannot be stored. A policy id with a control byte or over 256 bytes is refused with 400. |

### HTMX Fragments

> These fragments carry the same gate as their REST v1 twins. After a
> service-scoped-token deny, the summary requires `Policy:Read` (a global grant: a holder
> whose grant arrives only through a management group is refused with 403). The
> per-policy detail uses the fleet-read gate as its only gate, lists only the devices in
> the caller's scope, and writes a `compliance.agent_statuses.view` audit row per open. If
> that row cannot be persisted the page still renders and the response carries
> `Sec-Audit-Failed: true` (the REST twin refuses with 503 instead). A caller whose grant
> arrives only through a management group sees the device rows and no policy definition
> (name, scope, check), the same as `GET /api/v1/compliance/{id}`.

| Route | Gate | Description |
|---|---|---|
| `/fragments/compliance/summary` | `Policy:Read` | Compliance dashboard summary fragment |
| `/fragments/compliance/{policy_id}` | fleet-read `Policy:Read`, confined, audited | Per-policy compliance detail fragment |
| `/fragments/policy-fragments` | `Policy:Read` | Policy fragments list with used-by counts |

---

## YAML Schema Reference

Both policy kinds use `apiVersion: yuzu.io/v1alpha1`. The full DSL
specification is in `docs/yaml-dsl-spec.md`.

### PolicyFragment

```yaml
apiVersion: yuzu.io/v1alpha1
kind: PolicyFragment
metadata:
  name: <unique-name>
  description: <human-readable description>
  labels:
    category: <security|compliance|performance|custom>
spec:
  check:
    plugin: <plugin-name>
    action: <action-name>
    compliance: <CEL expression>
    parameters:             # optional
      <key>: <value>
  fix:                      # optional -- omit for check-only rules
    plugin: <plugin-name>
    action: <action-name>
    parameters:             # optional
      <key>: <value>
  postCheck:                # optional -- verify fix was successful
    plugin: <plugin-name>
    action: <action-name>
    compliance: <CEL expression>
    parameters:             # optional
      <key>: <value>
```

### Policy

**Do not put `#` comments inside the `triggers:` sequence — not on their own
line, not trailing a `- type:` entry, anywhere between `triggers:` and the
next sibling key.** The parser that reads `spec.triggers` (`policy_store.cpp:622-660`)
locates each trigger entry with a raw `std::string::find('-')` scan of the
whole `triggers:` block, before any comment-stripping happens — a stray `-`
character inside a comment (even an innocuous one like "non-interval" or
"re-evaluate", both hyphenated) is indistinguishable from a trigger's own
leading dash. The **first** `-` in the block sets the indent the scanner
uses for every entry, so a comment *before* the first real `- type:` line
silently parses **zero triggers** from an otherwise well-formed policy — no
error, no warning, just an empty trigger list. A comment trailing an entry
does a different kind of damage: values are not stripped of trailing
comments (`yaml_scan.cpp`, `extract_yaml_value`), so `- type: interval  # x`
is stored with type `interval  # x`, which is never treated as an interval
trigger. The example below is deliberately comment-free inside `triggers:` for
exactly this reason; only `type: interval` currently has any effect on
*when* the policy evaluates (see "Trigger Configuration" above and its
"Common mistake" callout) — every other type in the schema line below is
accepted, stored, and functionally ignored. *(Corrected 2026-09-10,
Gate-of-record pass 4 item 2 — an earlier revision of this example put
explanatory comments inside the sequence and broke on this exact bug.)*

**Also indent `- type:` deeper than `triggers:`, never at the same level**
(added 2026-09-11, Gate-of-record pass 5, CHAOS-P5-1) — see the worked
example and explanation under "Example Policy YAML" above; the schema below
uses the one indentation the parser accepts.

```yaml
apiVersion: yuzu.io/v1alpha1
kind: Policy
metadata:
  name: <unique-name>
  description: <human-readable description>
spec:
  fragment: <fragment-name-or-id>
  scope: <scope-expression>
  triggers:
    - type: <interval|file_change|service_status|event_log|registry|startup>
      interval_seconds: <seconds>
  managementGroups:
    - <group-id>
  inputs:
    <key>: <value>
```

## Routed-concern invariants

Moved verbatim from the `Compliance evaluation pipeline` row of `.claude/routed-concerns.md` on 2026-11-12, when that always-loaded row was compressed to its catastrophic clauses plus a pointer here. This text is the authoritative long form of that row.

Compliance evaluation pipeline — `PolicyEvaluator` background thread (10s tick, 15s grace, ≥60s floor, 3600s default) drives check→verdict→status; `policy_eval_thread_` joins before stores in `~ServerImpl`/`stop()`. Mints `polchk-*` ids `notify_exec_tracker` skips (no tracker row, no SSE — NOT in the executions drawer). Remediation is operator-gated only. Dispatch due-ness is a durable, fleet-wide single-sweeper claim on Postgres (`PolicyStore::claim_due_policies`, `policy_dispatch_state`, ADR-0056) — NOT the evaluator's own in-memory state; never fork a second claim path or reintroduce an in-memory throttle.

Dispatch approval (G01) — `PolicyEvaluator::dispatch_instruction` is the ONLY place the evaluator reaches `dispatch_fn`, and it applies `authorize_policy_dispatch` (`policy_dispatch.hpp`) before anything is minted or sent, so one refusal covers the check, the fix and the post-fix check from every entry point (the scheduler tick, `evaluate_now`, `remediate` and the verify in `collect_ready`). The seam is deny-only: it refuses a pair that is unclassified, ambiguous, system-reserved, carries any execute gate or is Destructive, one whose plugin or action is not a well formed identifier, and (decided last, so every other reason keeps its precedence) an instruction whose `approval_mode` is anything but exactly `auto`; it never admits a pair on the strength of a caller. The evaluator dispatches as the system caller, so this seam is the only approval enforcement on this surface. An unset `Deps::capability_registry` REFUSES every dispatch (`unwired`): the evaluator fails closed, never open. A refusal sends nothing, mints no `polchk-*` id, and is recorded by `PolicyStore::mark_blocked`, the only writer of `blocked` (`update_agent_status` rejects it), fenced on the claim generation for a refused fix or post-fix check when one exists (a post-fix check dispatched without a claim generation writes unfenced). `tests/test_policy_dispatch_wiring_lexical.py` and its self-test (docs-lint) pin the single dispatch site and the `server.cpp` wiring lexically; they are best effort and cannot see control-flow relocation. The authoring-time dispatch check (the `400` on create and enable) is advisory and the dispatch seam is the control. The behaviour an operator sees is in "Action approval and the `blocked` status" above.

Authorised-pair snapshot (WP06 F4) — every route that stores a fragment (`POST /api/policy-fragments` and pack install) authorises the caller for each instruction through the ONE `authorize_instruction` closure in `server.cpp` (the shared dispatch dry run, for the request's principal) and passes the answers to `PolicyStore::create_fragment`, which has no default for them and refuses a record that does not cover every named instruction. An outage is never a denial: an unreadable store behind the answer is `503` and an `error` audit row. The record is compared, through the one `compare_snapshot`, at the dispatch seam (after the definition is read and before the gate decides, so a mismatch is counted even when the gate also refuses) and, for a manual remediation while four-eyes is enforcing, in `refuse_fix_for_four_eyes` before any claim; a request reaches only one of the two, so a mismatch is counted once. `PolicyStore::reapprove_fragment` is the only write to a stored fragment and is compare-and-set on the old record; it stores `approved_by`/`approved_at` and its route writes the `attempted` audit row first and refuses when it cannot. A manual remediation checks the operator against the fix pair and the operator's visible devices after the gate and before the snapshot refusal (the compare and its count may come first); a refused operator causes no status write, and the claim on the devices is released on every way out (`RemediationClaimGuard`). `tests/test_policy_snapshot_wiring_lexical.py` pins the call sites and the store writers lexically (best effort). Residual: a person demoted or removed after approving keeps their fragments live. `approved_by` and `approved_at` are stored in `policy_store.policy_fragments` and can be read there by SQL; no REST, MCP or dashboard surface shows them. A re-approve by a current holder that changes the pairs replaces the record; one with the same pairs changes nothing, so `approved_by` keeps the earlier approver.
