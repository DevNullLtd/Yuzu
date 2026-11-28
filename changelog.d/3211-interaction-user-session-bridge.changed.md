- **Plugin ABI 5.** `YuzuPluginDescriptor` gains a session-action table, a session-collector table
  and a list of storage keys, appended after the existing fields (a plugin built against ABI 1-4
  still loads unchanged), and the host adds `yuzu_ctx_time_left_ms`. The agent refuses a plugin whose
  session tables are not valid (`invalid session declaration`), and `__bridge__` is now a reserved
  plugin name.
- **Breaking — `interaction` on Windows needs the helper and its task.** `notify`, `message_box`, `input` and
  `survey` run in the signed-in user's session through the bridge, so they need the installer-registered
  task and `yuzu-session-helper.exe`; with nobody signed in, or the task absent, they answer
  `status|not_reachable`. `input` and `survey` are native forms and no longer run PowerShell, which moves
  them from rung 3 to rung 1, and `message_box` is the same native form. An `input` answered with OK and
  no text now returns an empty `response|` row instead of `cancelled|true`. `notify` answers
  `status|ok` only when the notification icon was accepted, and `status|error` otherwise. A form that
  reaches its time answers `status|unavailable|dialog timed out`. A call that finds four calls already
  running on that helper answers `status|busy`, and one whose time ran out after it was sent answers
  `status|timeout` (the form may have been seen).
  Do-not-disturb is read from storage on
  every call, so a change made in the agent is seen by a helper that is already running.
- **`set_dnd` can now fail, on every OS.** When the agent cannot store the setting it answers
  `status|error|do-not-disturb setting could not be stored` with a failing exit code and changes
  nothing; before, it answered `status|ok` and kept the flag in memory only. The stored setting is
  now the only copy.
- **Breaking — interaction results are served only with `Forensics:Read`.** Every `interaction` action's stored
  result (the text a user typed, the account that gave it, and the status of a notification or a
  do-not-disturb change) is withheld from a caller without a global `Forensics:Read`, through the existing
  Forensics read tier and the existing `response.forensics.read` audit row; there is no new permission.
  Dispatching a dialog or a survey is unchanged (`Infrastructure` Write, an approval for a
  non-administrator), so a sender without `Forensics:Read` can send a dialog and reads nothing back; the
  command id of the sender's own dispatch still selects a survey for `survey_cancel`. The seven
  `interaction` catalogue rows moved to their own fragment, and the `interaction` definitions of the
  dialogs and survey gained the `user` and `session` result rows.
