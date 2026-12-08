- **Plugin ABI 5.** `YuzuPluginDescriptor` carries a session-action table, a session-collector table
  and a list of storage keys after the ABI 4 fields, and the host exports `yuzu_ctx_time_left_ms`. The
  agent loads plugins built against ABI 1 to 5, refuses a plugin whose session tables are not valid
  (`invalid session declaration`), and reserves the plugin name `__bridge__`.
- **Breaking — `interaction` on Windows needs the helper and its task.** `notify`, `message_box`, `input` and
  `survey` run in the signed-in user's session through the bridge, so they need the installer-registered
  task and `yuzu-session-helper.exe`; with nobody signed in, or the task absent, they answer
  `status|not_reachable`. `message_box`, `input` and `survey` are one native form that runs no PowerShell,
  at rung 1. An `input` answered with OK and no text returns an empty `response|` row. `notify` answers
  `status|ok` only when the notification icon was accepted, and `status|error` otherwise. A form that
  reaches its time answers `status|unavailable|dialog timed out`. A call that finds four calls already
  running on that helper answers `status|busy`, and one whose time ran out after it was sent answers
  `status|timeout` (the form may have been seen).
  Do-not-disturb is read from storage on
  every call, so a change made in the agent is seen by a helper that is already running.
- **`set_dnd` can fail, on every OS.** When the agent cannot store the setting it answers
  `status|error|do-not-disturb setting could not be stored` with a failing exit code and changes
  nothing. The stored setting is the only copy.
- **Breaking — interaction results are served only with `Forensics:Read`.** Every `interaction` action's stored
  result (the text a user typed, the account that gave it, and the status of a notification or a
  do-not-disturb change) is withheld from a caller without a global `Forensics:Read`, through the existing
  Forensics read tier and its `response.forensics.read` audit row; no permission is added.
  Dispatching a dialog or a survey needs `Infrastructure` Write and, for a non-administrator, an
  approval, so a sender without `Forensics:Read` can send a dialog and reads nothing back; the
  command id of the sender's own dispatch selects a survey for `survey_cancel`. The seven
  `interaction` catalogue rows are in their own fragment, and the `interaction` definitions of the
  dialogs and survey carry the `user` and `session` result rows.
