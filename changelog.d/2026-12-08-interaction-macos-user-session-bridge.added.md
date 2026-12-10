- **`interaction` reaches the signed-in user on macOS (user-session bridge).** `notify`,
  `message_box`, `input` and `survey` run in the console user's session as native panels drawn by
  `yuzu-session-helper`, which the agent asks launchd to start there and which dials the agent's Mach
  service; the agent admits a helper only when its code meets the code-signing requirement compiled
  into the build (a release's Team ID), so a build with no signing identity answers
  `status|not_reachable`. Answer-later surveys, `survey_result` and `survey_cancel` work on macOS (a
  user who signs in later is reached within five minutes), and `session_user` and
  `answer_window_minutes` apply to macOS. The macOS package installs the helper and its LaunchAgent
  and the uninstaller stops the job in every signed-in session; release builds sign the helper under
  its own identifier. A form's title is limited to 256 and its message and prompts to 4,096 UTF-16
  units on every operating system.
