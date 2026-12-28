- **Agent user-session bridge (agent core).** An agent plugin can declare actions that must run in a
  signed-in user's session. The agent daemon never runs such an action in its own process: it sends
  the call to every active session, or only to the account named by `session_user`, through a helper
  in that session; treats everything the helper returns as untrusted; names each session in `user|`
  and `session|` rows; and answers `status|not_reachable` where no helper can be reached. Bridge
  events are counted in the agent metric `yuzu_agent_session_bridge_events_total{event}`.
- **Answer-later collection through the bridge (agent core).** An action that names a collector
  takes `answer_window_minutes` (1 to 1440): the agent stores one record per request in its KV store
  (at most 16 open, 500 kept and 32 MiB in all, refused rather than evicted), starts the collector in
  each signed-in user's session, shows it again after a sign-out, a helper crash or an agent restart
  until the window ends, and answers by `stream_id` or by the request's command id. The record keeps
  a delivery trail (requested, requested again, closed and why) that is written before a helper is
  acquired and so records intent, not that a request was sent or a form drawn, and is purged 30 days
  after the window ends behind a clock guard.
- **Windows backend of the user-session bridge (agent).** The agent reaches a signed-in user through a
  helper program, `yuzu-session-helper.exe`, that a scheduled task the installer registers starts in
  that user's session (`yuzu-agent --register-session-task` and `--unregister-session-task` do the
  registering and removing). The agent names the user from the Terminal Services session list and the
  account database, with the registry's logged-on-user record as a fallback, and a signed-in user it
  cannot identify is reported as not reachable, never left out. The two ends talk over a private named
  pipe the agent creates, readable and writable only by the agent and that one user, in the session the
  task was started for; the helper checks that the pipe is the agent's before it serves it.
- **Native forms for message boxes, inputs and surveys (Windows).** The three dialogs are one native
  window shown in the user's session: always on top without taking the keyboard, laid out for the
  monitor's DPI, with Tab, Enter and Esc as in any dialog, a scroll bar when the form is taller than the
  screen, and a close that is reported as a decline. It closes when its time is up, when the agent
  withdraws it, or when the user signs out. A survey holds up to 20 questions with up to 32 choices each,
  and an answer is cut at 500 characters (1,024 for an input; characters are counted in UTF-16 units).
- **`survey_result` and `survey_cancel` (interaction).** Two new actions, `device.interaction.survey_result` and
  `device.interaction.survey_cancel`, read and withdraw an answer-later survey. A survey is selected by
  `stream_id` (the handle its call returned, one per device) or by `survey_command_id` (the command id of
  the survey's dispatch, which reaches every device it was sent to, so one read or one cancel covers a
  fleet). A device that holds no such survey answers `state|not_found` and succeeds. `survey_cancel`
  needs `Infrastructure` Write and no approval; it closes the forms and keeps the answers already
  collected until the 30-day purge. `session_user` (a single account) and `answer_window_minutes` are
  declared parameters of the dialog and survey definitions.
- **User-session helper in the Windows installer.** The installer and the release zip ship
  `yuzu-session-helper.exe` (signed with the agent), register the `YuzuSessionHelper` scheduled task
  after the service (`yuzu-agent --register-session-task`), end any running helper before it replaces
  files, and remove the task on uninstall. A repository check refuses a plugin that enters a user's
  session, takes a user's token or creates a raw Unix-domain socket outside the bridge's own files.
- **A plain-English overview of user sessions (docs).** `docs/user-session-overview.md` tells
  operators, support staff and product owners how the user-session bridge is used: what the person at
  the device sees, what an answer-later survey does when a form is lost, what is stored and for how
  long, who may send and who may read, what is proven and not yet measured on a real device, and what
  to check when an action answers `status|not_reachable`. It sits beside the engineering guide,
  `docs/user-session-bridge.md`, and is updated with every change to the bridge.
