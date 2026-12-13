- **`interaction` reaches the signed-in user on Linux (user-session bridge).** `notify`,
  `message_box`, `input` and ask-now `survey` run in the user's X11 or Wayland session through
  `yuzu-session-helper`: the agent publishes a socket for the start, the user's own systemd manager
  starts the helper from a path unit, and the helper dials the socket. The agent admits the helper
  only when the connection's user id, a live pidfd (`SO_PEERPIDFD`) and the helper's control group
  all match, so the bridge needs kernel 6.5 or newer and answers `status|not_reachable`
  (`linux:peer_pidfd_unavailable`) on a kernel without it. Dialogs are drawn by `zenity` and notices
  by `notify-send`; the packages suggest both, and a host without a tool reports
  `interaction:zenity_not_installed` or `interaction:notify_send_not_installed`. The agent `.deb`
  and `.rpm` install the helper and its user units. Answer-later surveys, `survey_result` and
  `survey_cancel` are not available on Linux.
