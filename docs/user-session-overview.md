# User sessions: how Yuzu reaches the person at the keyboard

A plain-English overview for operators, support staff and product owners. It says what the
user-session bridge does, what the person at the device sees, what is stored and who can read it,
what is proven and what is not yet, and what to check when something does not work.

This page is deliberately short on detail. The engineering guide,
[`user-session-bridge.md`](user-session-bridge.md), holds the exact rules, the wire details and the
review checklist for plugin authors. Where this page and the guide differ on a detail, the guide and
the code win.

Status: the Windows, macOS and Linux legs are built. Answer-later surveys are built on Windows and macOS
only (section 9).

## 1. What it is

- The user-session bridge lets Yuzu show something to the person signed in at a device and collect
  what they answer.
- It does this by starting a small helper program inside that person's own session, only when there
  is something to show, and by treating everything the helper sends back as untrusted.
- Its users today include `interaction` (notifications, message boxes, input prompts and surveys), which
  runs on Windows, macOS and Linux, and `software_actions`, which uses it on Windows only, for
  `list_upgradable`: winget is installed per user, so each signed-in person's upgrade list is read in
  that person's own session and the answer names the person. With nobody signed in, the answer is
  `status|not_reachable`. On macOS `certificates.login_keychain` reads the certificates in the signed-in
  person's login keychain in that person's session.

## 2. Why it exists

- The Yuzu agent (the agent daemon: the background program on every managed device) runs as a system
  service. Windows keeps services apart from people's desktops, in a space of their own with no
  screen. A service cannot put a window in front of a person.
- Borrowing the person's identity to get round that would let the agent act as that user. Yuzu does
  not do this: the agent never holds a user's sign-in token and never runs a command as a user.
- So the agent asks Windows to start a helper inside the person's own session, as that person. The
  helper draws the form and hands the answer back.
- macOS does the same in its own way: the agent asks launchd, the macOS service manager, to start the
  helper in the signed-in person's graphical session, and the helper connects back to the agent.
- Linux does the same through the person's own systemd manager: the agent publishes a socket in a
  directory systemd gives it, the person's manager sees the socket appear and starts the helper in the
  person's session, and the helper connects to the socket. The agent runs no `sudo`, `runuser` or
  `systemctl` for this and holds no extra right for it.

## 3. The parts

```
  Operator (browser, REST API, automation, AI colleague)
        |  "send this survey to these devices"
        v
  +---------------------------+
  | Yuzu server               |   checks who may send, sends the command,
  | permissions, approvals    |   stores what comes back
  +---------------------------+
        |  secure gRPC connection
        v
  +--------------------------------------------------------------+
  | One Windows device                                           |
  |                                                              |
  |  +------------------------+     +-------------------------+  |
  |  | Yuzu agent (service)   |     | The person's own        |  |
  |  | no screen, no user     |     | Windows session         |  |
  |  |  - decides who to ask  |pipe |   Yuzu session helper   |  |
  |  |  - keeps survey records|<--->|   draws the form,       |  |
  |  |  - writes who answered |     |   returns the answer    |  |
  |  +------------------------+     +-------------------------+  |
  |        |  asks Task Scheduler           ^                    |
  |        +--------- to start it ----------+                    |
  +--------------------------------------------------------------+
```

| Part | What it is |
|---|---|
| Server | Checks the sender's rights, sends the command to each device, stores the results, serves them to anyone allowed to read them. |
| Agent service | Runs all the time. Decides who to ask, keeps the survey records in its own local store, adds the "who answered" rows. |
| Scheduled task `YuzuSessionHelper` | Registered by the installer. Has no schedule; Windows runs it only when the agent asks, for one session at a time. |
| Helper program `yuzu-session-helper.exe` | Installed next to the agent. Runs as the signed-in person. Draws the form, returns the answer, leaves when idle. |
| Private pipe | A one-off connection between the agent and one helper. Only the agent and that one person's account can use it. |
| On macOS: the helper `yuzu-session-helper` and its LaunchAgent | The package installs both. The LaunchAgent is a launchd job description with no schedule: launchd loads it in each person's session and runs it only when the agent asks. |
| On macOS: the agent's Mach service | A named channel the agent listens on. The helper connects to it, and the agent lets in only a helper signed with Yuzu's own signing identity, from the person it is waiting for. |
| On Linux: the helper `yuzu-session-helper` and two systemd user units | The `.deb` and `.rpm` packages install the helper and `yuzu-session-helper.path` and `.service`. Neither unit has a schedule: each signed-in person's own systemd manager starts the helper only when the agent's socket for that person appears. |
| On Linux: the agent's socket | A socket the agent makes in `/run/yuzu-agent-session` for one request and removes when the request ends, whatever the outcome. The helper connects to it, and the agent lets in only the helper of the person it is waiting for. |

## 4. What happens, step by step

### 4.1 Ask now (a notification, message box, input prompt, or a survey with no answer window)

1. An operator sends the action to a device, a group or the whole fleet. The server checks the
   sender has `Infrastructure` Write and that an administrator sent it or an approval exists, then
   sends the command to each device.
2. On the device the agent sees that this action must run in a person's session, so it does not run
   it itself.
3. The agent asks Windows who is signed in. Every active signed-in person is a target, or only the
   account the operator named (`session_user`, written `DOMAIN\name`). Disconnected sessions are not
   asked.
4. For each target the agent opens a private pipe and asks Task Scheduler to start the helper in that
   person's session. It accepts the helper only if it connects from that same session.
5. The agent sends the request. The helper shows the form on the person's desktop.
6. The person answers, closes the form, or leaves it until it times out. The helper sends back text
   rows.
7. The agent puts `user|` (who) and `session|` (which session) rows in front of the helper's rows
   itself and returns the result to the server.
8. The helper stays for up to 60 seconds in case more work arrives, then leaves.

- One time limit covers all of it: 30 seconds for a notification, 300 for a message box, 150 for an
  input prompt, 630 for a survey. If a step runs out of time before the helper is ready, that person
  is reported `status|not_reachable`.
- Nobody signed in, or no task, gives `status|not_reachable` with a reason (section 10).
- **On Linux** steps 3 and 4 differ. The agent asks logind, the Linux login manager, who is signed in
  to a graphical session (X11 or Wayland): one session per person, the one logind names as their
  display session, and `session_user` is the login name. It then publishes a socket for that person
  and waits up to 10 seconds for the helper, which the person's own systemd manager starts. It accepts
  the helper only after the kernel shows that the connecting program is the helper's own systemd unit
  under that person (section 8). A kernel below 6.5 cannot show that, so the agent reaches nobody
  there. A request made while a helper is leaving can wait up to about a second for it.
- If some people were reached and some were not, the result is marked partial. It never looks
  complete when it is not.

### 4.2 Answer later (a survey with an answer window)

Windows and macOS only. On Linux `answer_window_minutes` is refused, and `survey_result` and
`survey_cancel` answer `status|error|answer-later surveys are not available on this OS`.

The operator adds `answer_window_minutes`, from 1 minute to 24 hours (1440).

1. The agent decides who to ask once, at that moment: every person signed in now, or the one named
   account (even if it is signed out). It writes a survey record to its local store.
2. It replies at once with `status|pending`, a survey id (`stream_id`), the end time (`expires_at`)
   and one `user|` row per person it will ask. The command is finished; the survey carries on in the
   background.
3. The agent shows the form to each person in their own session and keeps asking, as described in the
   table below, until the window ends.
4. Each person ends in exactly one outcome:

| Outcome | Meaning |
|---|---|
| `answered` | They submitted. Their answers are stored. |
| `declined` | They closed or cancelled the form. Final. |
| `suppressed` | Do Not Disturb was on, or the form was invalid. Nothing was shown and nobody asks again. |
| `cancelled` | The operator withdrew the survey while they were still pending. |
| `expired` | Still pending when the window ended. Worked out when read, not stored. |

5. The operator reads progress with `survey_result`, by survey id (one device) or by the command id of
   the send (every device it went to, in one read). The survey as a whole is `pending`, `complete`
   (everyone has a final outcome), `expired` or `cancelled`.
6. The operator can withdraw it with `survey_cancel`, selected the same way.

What happens when something interrupts it:

| Event | What the person sees | What the agent does |
|---|---|---|
| Person closes the form | It goes and does not return | Records `declined`. |
| Do Not Disturb is on | Nothing | Records `suppressed`. It does not ask again, even after Do Not Disturb is switched off. |
| Person signs out with the form open | The form closes | Shows it again at their next sign-in if the window is still open. |
| Helper crashes, is killed or leaves | The form disappears | Tries again after 5 seconds, then 15, 45, 135 and then every 5 minutes, until the window ends. |
| Device restarts, or the agent restarts | The form is gone | Reads its records at start-up and asks again until the window ends. |
| Person unlocks or signs in | The form reappears if still pending | Windows tells the agent a session changed; the agent also looks again every 5 minutes. |
| Someone signs in after the send | Nothing | They are not asked. The audience is fixed when the survey is sent. |
| Window ends | The form closes within seconds | Anyone unanswered reads `expired`. The record is kept 30 days. |
| Operator cancels | The form closes within seconds | Pending people become `cancelled`. Answers already given are kept. A late answer is dropped. |

"Within seconds" means the agent allows a form 10 seconds to close, then closes the helper's
connection itself, or up to 15 seconds later when it is busy starting a helper for someone else
(section 6 says what is not yet confirmed on a real device).

## 5. What the person sees

| Action | What appears | Buttons | Stays up for at most |
|---|---|---|---|
| `notify` | A tray balloon near the clock. The person's own notification settings can hide it. | none | 5 seconds |
| `message_box` | A window with a title and a message. | OK, or OK and Cancel, or Yes and No | 270 seconds |
| `input` | A prompt with a text box, which can start filled in. | OK and Cancel | 120 seconds |
| `survey` | A window of up to 20 questions: free text, a yes or no tick box, or one choice from a list of up to 32. | OK and Cancel | 600 seconds when asked now; the answer window when answer-later |

How a form behaves:

- It is one native Windows window in normal controls and system colours. It scales with the monitor
  and re-lays itself out when the screen scaling changes. A form taller than the screen scrolls.
- It stays on top of other windows but never takes the keyboard, so a keystroke meant for another
  program cannot submit it. The taskbar button flashes three times.
- It works from the keyboard alone: Tab to move, Space on a tick box, Enter for the default button,
  Esc for Cancel.
- Closing it (Cancel, Esc or the close box) means **declined**, not an error. The exception is a
  message box with only an OK button: closing it answers OK, as the Windows message box does; only a
  box with a Cancel button reads as declined. A Yes and No message box has no close box.
- Left alone, an ask-now form closes at its time limit and reports
  `status|unavailable|dialog timed out`. The time limit is shorter when the send itself had little
  time left (the call's time left, less 5 seconds), and a form that would stay up under 2 seconds is
  not shown.
- Signing out closes it.
- **On macOS** the same actions appear as native macOS panels, drawn by the helper in the signed-in
  person's session. A message box, input prompt or survey is a floating panel in system colours that
  appears without taking the keyboard from the program the person is using; they click or Tab into it
  to answer. Return presses the default button and Esc declines (Cancel). The time limits, the
  question limits and what closing means are the same as above, and the title, message and prompt text
  have limits too (256 characters for a title, 4,096 for a message or prompt). `notify` is a small
  panel in the corner of the screen for 5 seconds that takes no click and no key; it is not a
  Notification Center banner, and it looks the same for information, warning and error. Each label
  comes before its control, in the order a screen reader reads, and the panels are built for the
  keyboard; the keyboard and VoiceOver checks on a real Mac are listed in section 9.
- **On Linux** the dialogs are the desktop's own, run by tools the helper starts in the person's
  session: `zenity` for a message box, an input prompt or a survey, and `notify-send` for `notify`.
  Their look and keyboard behaviour are the desktop's. A survey is one dialog per question, shown in
  turn, inside the one time limit. Closing an input prompt or a survey question declines it. A
  message box with only an OK button answers OK when closed, one with OK and Cancel answers Cancel,
  and a Yes and No question answers No. `notify` is the person's own desktop notification, so their
  settings can hide it, and `status|ok` means the tool accepted it, not that it was seen. The time and
  size limits are the same as above. When `zenity` or `notify-send` is not installed, or the person's
  session has no display the helper can reach, a dialog answers `status|unavailable|dialog could not be
  shown` and `notify` answers `status|error|notification could not be shown`; the reason is in the
  provenance (section 10).
- **Do Not Disturb** (`set_dnd`, optionally for a number of minutes) holds back `notify` and `survey`
  on that device. A message box or an input prompt is still shown.
- Limits: 20 questions per survey; 32 choices per question, each up to 255 characters (counted in
  UTF-16 units); a text answer up to 500 characters; an input answer up to 1,024. A form over a limit is refused with the limit
  named and nothing is shown.

## 6. What runs when

- The agent service runs all the time, as it always has.
- The helper is **never always-on**. No helper exists on a device until something needs one. It starts
  on demand, one per target session, and stops after 60 seconds with no work or as soon as its
  connection closes. A survey the helper was showing is held by the agent and shown again by a new
  helper.
- A helper waits for work with a single wait. It does not poll.
- One helper handles at most 4 calls at once; a fifth answers `status|busy`.
- Agent side: while a person is waiting to be asked, it looks at the sessions again when Windows
  reports a session change and at least every 5 minutes. While survey records exist it runs a purge
  pass once an hour.

What is proven, and what is not yet:

| Statement | Proven by | On a real device |
|---|---|---|
| The helper leaves after 60 seconds idle or when its connection closes | Design and unit tests with an in-memory connection | Seen on a Windows 11 host: the helper left about 69 seconds after its last form closed and the task read Ready |
| The helper has no periodic wake-ups | Design (one wait) | Seen on a Windows 11 ARM64 host running the x64 debug build under emulation: no CPU time and no context switches over 60 seconds, idle and with a form on screen (an emulated reading) |
| **The helper stays at or under 10 MB of private memory**, idle and with a survey form on screen | It is the target, not a result | **21 to 24 MB of private memory, idle and with a form on screen, measured on the x64 debug build under emulation (not a native reading); a native release build is not yet measured** |
| A form is on top, not focused, themed and keyboard-complete | Layout, answer rules and the key map unit-tested; the window itself is Windows code | Seen on a Windows 11 host: each form appeared on top, without taking focus, themed; message box, input and survey (with and without a text question) were completed by keyboard alone with Tab, Shift+Tab, Space, Enter and Esc |
| Several people signed in at once, sign-out and sign-in, a reboot with a survey open, other screen scalings | Unit tests only | Not yet exercised |
| 500 surveys within 32 MiB are held, read and refused correctly | A unit test on the real store, in memory | Not applicable |
| The time limits of the three bounded Windows calls (account lookup, starting the task, registering it) | Sized by rule (ADR-3008) from the worst healthy time over ten runs | Stand-in readings over ten runs on a Windows 11 ARM64 host (emulated x64): registering the task 99 ms against 30 s, starting it 53 ms against 10 s, the account lookup 2.2 ms against 5 s; the agent does not log these calls' own times |
| **macOS:** a panel is on top, not focused, takes mouse and keyboard input, and is read by VoiceOver | The form model, the layout and the answer rules are unit-tested on every OS; the panel itself is macOS code, and a stand-in program showed that events reach a panel only under the application's own event loop, which the helper runs | Not run on a real Mac by the author of this change |
| **macOS:** the helper's private memory is at or under 10 MB, idle and with a form on screen | It is the target | A stand-in program with the helper's main-thread shape, built release, read 7.4 MB idle and 16 MB with one panel shown on one Mac: over the target with a panel. The reading of the shipped helper is in the pull request |
| **macOS:** the agent starts the helper in a person's session and the helper connects | Unit tests of the rules and the channel state; stand-in programs for the launchd calls | Measured on one Mac with one signed-in account: starting a stopped job took about 28 ms to the helper's first message, replacing a running one about 1 second. Not measured for another user's session or under fast user switching |
| A second standard user cannot read `kv_store.db`, where surveys are stored (section 7) | Not tested by the bridge's own tests; the file protection comes from the agent's key-value store | The file access lists were read on a Windows 11 host and allow only the system, administrators and the agent's service account; a read by a second standard user could not be started there and **has not been run** |
| **Windows:** `network_config.proxy`, `network_config.mapped_drives` and `printing.printer_connections` report the signed-in person's own settings | Row parsing and the bridge's row reduction are unit-tested on every OS; the WinHTTP, WNet and winspool calls are Windows code | Real-host results are in the pull request body, not in this table |
| **Linux:** a dialog is shown on a real X11 or Wayland desktop, takes input, and the helper sees the person's display variables | The tool's argument lists, the display check and the classification of its endings are unit-tested on every OS; no test starts a tool | Not run on a real desktop |
| **Linux:** the helper's private memory is at or under 10 MB, idle and with a dialog on screen, with no periodic wake-ups | It is the target | Not measured |
| **Linux:** the person's systemd manager starts the helper and the helper connects | Unit tests of the rules and of the socket on a Linux build; the unit files are checked key by key | Stand-in programs for the agent and the helper, with the real unit files, user managers and logind, in containers on a 7.0 kernel: an idle start connected in a median 25 to 29 ms on systemd 255.4, 249.11, 247.3 and 239 (the floor) and 280 ms on 245.4 (20 runs each). With the real helper and the agent library's wait on systemd 259, 80 of 80 starts were served. Not measured on a kernel below 6.5 or on a real desktop |

The Windows readings above come from one Windows 11 ARM64 virtual machine running the x64 debug build under
emulation, so memory, wake-up and timing figures are not native readings. The pull request that
introduced the bridge records the whole run. When a native reading exists, copy it into this table and
change its row. The macOS figures come from one Mac with one signed-in account, measured with stand-in
programs and not with the shipped helper. The Linux figures come from containers, mostly with stand-in programs.

## 7. What is stored, where, and who may read it

| Where | What | For how long |
|---|---|---|
| The device: the agent's local store (`kv_store.db`, in the agent's data directory) | For an answer-later survey: the survey as sent (title and questions), each person's account name and account id (on macOS, the account key `uid:<number>`), their outcome, their answers, and a delivery trail. | 30 days after the window ends, then deleted. A copy of the store that the agent moves aside is not covered (below). |
| The server: the response store | The rows an ask-now call or `survey_result` returned: answers and account names. | The response retention, 90 days by default (`--response-retention-days`). |

- **On Linux** no survey record is kept on the device, because answer-later surveys are not built there.
- **Not kept anywhere else.** The answer of an ask-now call is not kept on the device. The agent's
  duplicate-command store never holds an answer. The live output feed carries nothing for these
  frames. Answers and account names are never logged above debug level, and never appear in metrics,
  the heartbeat or the daily sync.
- **The delivery trail** records, for each person, when the form was requested, requested again, and closed
  and why (`answered`, `suppressed`, `declined`, `cancelled`, `retry`, `disconnect`, `window_end`).
  It is written before a helper is acquired, so a request that never reached a helper still leaves an
  entry. An entry records intent: it does not prove that a request was sent or a form drawn. A person's
  trail keeps at most 16 entries; past that the
  second entry is folded into a count, so the first time a form was requested is always kept.
- **Limits.** At most 16 surveys open at once, 500 kept and 32 MiB of records in all. A survey that
  does not fit is **refused with the limit named**. Nothing unread is ever deleted to make room.
- **An answer the store has not taken.** The form closes when the person submits; the agent writes
  the answer after that. If the write fails it is kept in memory and tried again, and a clean stop
  tries once more. It is lost only to a crash, or to a store that is still failing at the stop; the
  agent's log then lists the surveys it was lost from.
- **Retention is a clock-guarded purge.** It deletes at most 16 surveys an hour, and holds back once
  (with a logged warning) when the clock looks wrong. It cannot tell a permanently wrong clock from
  a right one: a device clock set far ahead can still bring deletion forward, so read
  `survey_result` before the answers matter. The agent's store file does not shrink after a purge;
  freed space is reused. A purged record is removed from the store, but its bytes can remain in the
  file's free pages and write-ahead log until SQLite reuses them; the agent does not overwrite them.
- Cancelling keeps the answers already collected until the 30 days are up.
- Cancelling a survey the device does not hold answers `not_found`. If the agent moved its store aside
  at its last start, the answer also says so (`bridge:store_reset`): the device cannot tell a survey it
  never held from one that went with the old store.

**Who can read the copy on the device.** The right to read results on the server (`Forensics:Read`,
in the next table) does not cover this copy. It is a file on the device, and the bridge does not
encrypt the survey records in it. On Windows, the only system that stores surveys today, the file's
permissions decide who can open it:

- The agent restricts `kv_store.db` and the working files beside it to the Windows system account,
  the Administrators group and the account the agent runs as. Reading them takes an administrator
  with elevated rights, or the agent's own account (or any program running as it, or as the system
  account).
- Anyone who can open the file that way can read the stored surveys without `Forensics:Read`, and
  Yuzu's read audit does not record it.
- **That includes someone allowed to run scripts on the device.** A script that Yuzu runs there uses
  the agent's own account (on Windows, normally the system account). The agent needs to open the
  file, so file permissions cannot stop other code running as that account. Running a script takes
  the right to execute commands (`Execution` Execute) and either an administrator or an approval; it
  does not take `Forensics:Read`. Yuzu records that the command was sent, but writes no survey-read
  audit entry. What the script prints comes back as an ordinary script result, which can also be
  read without `Forensics:Read` and without that entry. Running a staged program
  (`content_dist.execute_staged`) works the same way. This limit is accepted. It comes from reading
  the code and has not been tried on a real machine.
- **File upload is another route.** The `content_dist` upload action takes any regular file on the
  device, chosen by the person who runs it, and sends it to the server under an upload grant. Someone
  with file-retrieval permission and administrator rights or an approval, plus an upload grant
  (`UploadGrant:Write`), could use it to send the store file to the server, without `Forensics:Read`
  and without the survey-read audit entry. The grant fixes the device, a size limit, an optional hash
  and where the server keeps the file, but not which file is sent. The repository's own upload-grant
  docs record a known defect (#5626): "a client that presents only the grant or session header, as
  the shipped `upload_file` client does, cannot open an upload, so the protocol described here cannot
  start" ([REST API, Uploads](user-manual/rest-api.md#uploads)). This route has not been tried on a
  real machine, and it works only when that defect is not in the way. This limit is accepted.
- The protection is **best effort**. If the agent cannot set the permissions, or cannot check who
  owns a file, it logs a warning and uses the file as it is. On a drive that does not record file
  permissions (FAT32 or exFAT), do not rely on the protection.
- **A copy moved aside keeps its survey answers.** If the agent does not accept a store it finds,
  it moves it aside under a name starting `kv_store.db.planted-` and starts an empty one. The main
  file moved aside keeps its earlier permissions, so whoever could read it before still can. Any
  survey answers go with that copy. The agent never reads it again, and the 30-day deletion covers
  only the live store. As read from the code, a copy is not removed because of its age, and the
  agent never removes one: each move adds a copy, and it stays until an administrator deletes it.
  Delete copies once they are not needed. This limit is accepted.

The exact rules and their other limits are in the engineering guide, [section 9](user-session-bridge.md#9-storage-capacity-and-retention),
and the [agent privilege model](agent-privilege-model.md#filesystem-hierarchy).

Who may do what through Yuzu:

| To do this | You need | Notes |
|---|---|---|
| Send `notify`, `message_box`, `input`, `survey` or `set_dnd` | `Infrastructure` Write, as an administrator or with an approval | Can target a group or the whole fleet. |
| Run `survey_result` | `Infrastructure` Read | Runs without approval, but see the next row. |
| Read any `interaction` result stored on the server, including every answer | A global `Forensics:Read` | Built in to `Administrator` and the read-only `ForensicsAnalyst` role. Without it you see nothing: no rows, no marker. Every read that returns rows is audited (`response.forensics.read`). |
| Cancel a survey (`survey_cancel`) | `Infrastructure` Write | Medium risk. No approval step. It closes forms and deletes nothing. |

- A sender without `Forensics:Read` can send a dialog but cannot read anything back. Because the
  survey id is itself a result row, such a sender uses the command id of their own send to cancel.
- The server's switch for `interaction.survey` stops **new** surveys being sent. It does not touch a
  survey already on a device. Use `survey_cancel` for that, and leave it enabled when switching
  `survey` off.

## 8. Privacy and safety limits

- **Answers and account names are personal data.** An answer is free text a person typed, and every
  stored block names the account that gave it. On the server, stored results are served only to
  `Forensics:Read` holders, and every read that returns rows is audited. Neither rule covers the copy
  of an answer-later survey on the device: file permissions protect that one, on a best-effort basis,
  and they do not stop someone allowed to run scripts there (section 7).
- **The form does not say who reads the answer or for how long.** It shows only the sender's words.
  The answer is stored against the person's account: on the device for 30 days after the window
  (possibly longer in a copy of the store moved aside, section 7), and
  on the server for the response retention (90 days by default). A deployer should tell people so.
  For an EU workforce, treat a survey or an input prompt as a works-council co-determination
  trigger. A fixed notice on the form itself is a product change, not built.
- **No impersonation.** The agent never takes on a user's identity, never holds their token, and
  never runs a command as them. Nothing an operator sends names a program to run. The helper runs
  only code from a plugin the agent has loaded and checked by its SHA-256 hash, and only for actions
  that plugin has declared for this purpose.
- **The wrong user or the wrong session is refused.** The pipe can be used only by the agent and the
  one target account, and the agent accepts a connection only from the session it started the helper
  for.
- **A person who cannot be identified is never silently skipped.** If Windows shows someone signed in
  but their account cannot be resolved, they are reported as not reachable (and stay pending in a
  survey) rather than left out.
- **On Linux** the agent publishes its socket for one request and removes it when the request ends. It
  lets in only a connection whose program the kernel shows to be the helper's systemd unit under the
  person it is waiting for: it checks the connecting user's id, takes a handle on the process (a
  kernel of 6.5 or later; one below it reaches nobody, and there is no fallback to the user id alone)
  and reads the process's control group. The helper connects only to a socket in the directory systemd
  made for the agent's own account, and only when that account is listening. A person can stop Yuzu
  showing them dialogs by masking `yuzu-session-helper.path` in their own manager; calls then answer
  `status|not_reachable`.
- **Everything from the helper is treated as untrusted.** The agent limits sizes, decodes strictly,
  strips control characters, enforces the limits again, and writes the `user|`, `session|`,
  `stream_id`, `state`, `expires_at`, `gap` and `trail` rows itself. A helper row that uses one of
  those names is dropped.
- **Accepted risk: a program of the same user in the same session.** The checks prove which user and
  which session are on the other end, not which program. (On Linux a program of that user can put a
  unit of the helper's name in their own manager, and then it is in the helper's unit.) A program already running as that person in
  that session (a script, malware that has already got that far) could connect first, read the request
  (for example a survey's questions) and send back a false answer. This is accepted: such a program
  already acts as that person and could show the same windows. What bounds it is that the agent
  stores the answer under the account and session **it** chose, and the program sees only that one
  person's requests.
- **A look-alike form is possible.** A program can draw a window that resembles a Yuzu form. The
  bridge cannot prevent that.
- **A person can say no.** Closing the form is a decline, and it is final for that survey.

## 9. Status

| Capability | Windows | macOS | Linux |
|---|---|---|---|
| The bridge itself (routing, helper, store) | Built | Built | Built; needs kernel 6.5 or later |
| Helper program and how it starts | Built; the installer registers a scheduled task | Built; the package installs the helper and a LaunchAgent | Built; the `.deb` and `.rpm` packages install the helper and two systemd user units |
| `notify` | Through the helper (balloon) | Through the helper (a transient panel) | Through the helper (`notify-send` in the person's session) |
| `message_box`, `input`, `survey` (ask now) | Through the helper, native form | Through the helper, native AppKit panel | Through the helper (`zenity` in the person's session) |
| Answer-later survey, `survey_result`, `survey_cancel` | Built | Built; a person who signs in later is reached when the console user changes, and the five-minute relist is the backstop | Not built: `answer_window_minutes` is refused and the other two answer `status\|error\|answer-later surveys are not available on this OS` |
| `set_dnd` | Works | Works | Works |

- **Built on Windows:** the bridge and its helper, the native forms, answer-later surveys, result
  and cancel, the installer step and `yuzu-agent --register-session-task` and
  `--unregister-session-task` for a manual install.
- **Built on macOS:** the same set, through the macOS package: it installs `yuzu-session-helper` and
  its LaunchAgent, and the uninstaller removes them and stops the job in every signed-in person's
  session. The person reached is the one signed in on the console (the screen in front of the
  keyboard). A person whose session is in the background under fast user switching is asked only by
  a call that names that person with `session_user`, and then sees the form only after switching back
  to their own session; a call that names nobody, and every survey, ask the console person only.
  The agent only accepts a helper signed with Yuzu's release identity: a build made without that
  identity refuses every helper, so the four actions and `certificates.login_keychain` answer `status|not_reachable` on macOS until the
  release carries it (`macos:peer_identity_unset`). Both macOS package lanes install the helper. The bundle
  lane's copy is signed with a development identity, so it meets the requirement of an agent built with the
  development peer identity only; an agent built with a Team ID refuses it and those actions answer
  `status|not_reachable`. The release ships the loose-lane package.
- **Not checked on a real Mac by the author of this change:** fast user switching, two sessions of
  one user, a second user's helper, the keyboard and VoiceOver rows, and the signing and notarization
  of a release (measured on one Mac with stand-in programs, and by unit tests).
- **Built on Linux:** the bridge and its helper, the dialogs through `zenity` and `notify-send`, the two
  systemd user units and the `.deb` and `.rpm` steps that start the path unit for people already signed
  in (a manager the package cannot reach starts it at that person's next sign-in), and the refusal on a
  kernel below 6.5. The packages suggest `zenity` and `notify-send`; without a tool a dialog answers
  `status|unavailable`.
- **Not checked on a real Linux desktop by the author of this change:** X11 and Wayland sessions (whether
  the person's manager holds the display variables), a kernel below 6.5, SELinux enforcing, a cgroup v1 or
  hybrid host, the shipped daemon with the shipped helper on a real host, and the helper's memory and
  wake-ups. The unit files, the one second hold between starts and the package scripts' steps were run on
  systemd 239 to 255 in containers with stand-in programs.
- **Plugins using the bridge:** `interaction`, `software_actions` (Windows `list_upgradable`), and on Windows
  three read-only actions that report what is set for the signed-in person: `network_config.proxy`,
  `network_config.mapped_drives` and `printing.printer_connections`; on macOS `certificates.login_keychain`,
  which reads the certificates in that person's login keychain. Their rows name the person (`user|`).
  On a device where nobody is signed in they answer `status|not_reachable`. Other plugins are not built. ADR-3003 names the
  macOS Wi-Fi scan and macOS location as possible users. `app_usage` collects per-user foreground
  time on Windows through a standing collector: the agent runs it in every signed-in session, one
  slice of at most five minutes at a time, but only after an operator switches it on for one device
  (`foreground_switch`); it is off otherwise (ADR-3020, section 6.1 of the guide).
- **Windows needs two things the installer puts there:** the task and `yuzu-session-helper.exe`. Agent
  self-update replaces only `yuzu-agent.exe` and places neither, so an agent must run the runtime and
  plugins of its own release's installer or archive (#8934).

## 10. If it does not work

The usual symptom is `status|not_reachable`. The reason is a short provenance token. The server
shows only the row `status|not_reachable`: the token is in the agent's log, in the line
`Command <id> finished (... provenance=<token>)`, which `device.agent_logging.get_log` returns.
Common ones:

| Token | What it means | Check first |
|---|---|---|
| `bridge:no_session` | Nobody is signed in with an active session. | Is someone signed in? A disconnected session (a closed remote-desktop window, say) is not asked. On macOS: is a person signed in at the console, with the login finished (or, for a call that names a person, is that person signed in with the login finished)? On Linux: is the person signed in to an active X11 or Wayland session that logind names as their display session (`loginctl list-sessions`)? A console or ssh login is not asked. |
| `macos:peer_identity_unset` | The agent was built without Yuzu's signing identity, so it refuses every helper. | Is this a release build made with the signing secrets? A development build passes its own identity (a build option). |
| `macos:helper_not_installed` | The helper's LaunchAgent file is not in `/Library/LaunchAgents`. | Install the macOS package again; check `ls -l /Library/LaunchAgents/com.yuzu.session-helper.plist`. |
| `macos:no_gui_session`, `macos:bootstrap_failed`, `macos:trigger_failed`, `macos:trigger:deadline_exceeded` | launchd did not start the helper in that person's session. | `launchctl print gui/<uid>/com.yuzu.session-helper` for the signed-in user; the agent log names the failing step. |
| `macos:no_user_key` | The agent could not turn the person's account key into a user id, so it cannot tell whose session to start the helper in. | The agent log for the command; the key should read `uid:` and a number. Report it if it repeats. |
| `macos:helper_connect_timeout`, `macos:mach_service_unavailable`, `macos:start_in_progress` | The helper was started but did not connect in time, the agent cannot listen on its channel, or another start for that person is still waiting. | Retry once. Check that the agent's definition in `/Library/LaunchDaemons/com.yuzu.agent.plist` carries the `MachServices` entry `com.yuzu.agent.session-bridge`. |
| `linux:peer_pidfd_unavailable` | The kernel does not give the agent a handle on the connecting process (kernels before 6.5), so it refuses before it publishes anything. | `uname -r`. There is no workaround: the agent will not trust the user id alone. |
| `linux:helper_not_installed` | The helper's path unit is in neither `/usr/lib/systemd/user` nor `/etc/systemd/user`. | Install the agent package again; `ls /usr/lib/systemd/user/yuzu-session-helper.*`. |
| `linux:helper_connect_timeout` | The helper did not connect within 10 seconds: the person's manager did not start it (the path unit is not running, is masked, or the manager is not up), or another local account kept the socket's queue full. | As that person, `systemctl --user status yuzu-session-helper.path yuzu-session-helper.service`. A person who was signed in at install and whose manager the package could not reach is served from their next sign-in. |
| `linux:peer_not_helper_unit`, `linux:peer_gone`, `linux:peer_unreadable` | A program of the right user connected, but the kernel did not show it in the helper's unit, it ended before the check finished, or its control group could not be read. | The first is a safety refusal: investigate if it repeats. The last can come from `/proc` mounted with `hidepid` when the agent lacks `CAP_SYS_PTRACE`. |
| `linux:rendezvous_unavailable`, `linux:start_in_progress`, `linux:no_user_key` | The agent could not publish or wait on its socket, another start for that person was still waiting, or the account key did not read `uid:` and a number. | The agent log. Is `/run/yuzu-agent-session` there while the agent runs (the unit's `RuntimeDirectory=yuzu-agent-session`)? Retry once. |
| `windows:session_task_missing` | The scheduled task is not registered. | Is task `YuzuSessionHelper` in Task Scheduler (`schtasks /Query /TN YuzuSessionHelper`)? If not, re-run the installer, or run `yuzu-agent.exe --register-session-task` as an administrator. Is `yuzu-session-helper.exe` next to `yuzu-agent.exe`? |
| `windows:session_task_run_failed:...`, `windows:session_task:...`, `windows:helper_connect_timeout`, `windows:start_timeout`, `bridge:start_timeout` | Windows did not start the helper, or it did not connect in time. | The task and the helper file as above; whether the device was heavily loaded. |
| `bridge:sid_unresolved`, `windows:no_user_sid` | Someone is signed in but their account could not be identified. | The account lookup can need a domain controller, so check the device can reach it; see #8787. |
| `bridge:sessions_unavailable`, `bridge:list_timeout` | Windows did not give the list of sessions in time, or refused it. Linux: logind or the account database did not answer in time or failed a read, or a signed-in account's name or session id could not be used. | The agent log. Under a low-privilege service account the list can be refused; the bridge then falls back to a registry record, and only when that record shows the whole list. Linux: a failed read is logged with the call that failed (`session bridge: the login sessions could not be read (...)`), and a read that did not answer as `login_sessions: no answer`. |
| `bridge:too_many_sessions` | More than 32 sessions are active, or the list of sessions came back cut at its cap. | Naming one account with `session_user` helps only when the list was read whole; a list cut at its cap is refused whatever `session_user` says. |
| `windows:wrong_session`, `bridge:wrong_session`, `bridge:hello_refused` | The connecting helper was not the one expected, and was refused. | This is a safety refusal. Investigate if it repeats. |
| `bridge:call_timeout`, `bridge:channel_closed`, `bridge:helper_idle_exit`, `bridge:busy`, `bridge:store_unavailable` | The helper was reached but the call did not finish. | Retry once. Do not retry in a loop: the form is shown to a person. |
| `bridge:released` | The agent lost its link to the server while the call waited, so it stopped waiting (the form may have been seen). | Retry once, when the agent is back. |
| `bridge:plugin_not_loaded` | The helper started but did not load the plugin the call is for, so nothing was sent. | Is the plugin file readable by the user, unchanged since the agent started, and not blocked? The agent log names the plugin the helper did not load. |
| `bridge:no_backend` | This agent has no bridge backend. It also means the bridge did not start, or has stopped, on an OS that has one. | It is expected on a Linux agent built without libsystemd, which has no logind to ask. Otherwise read the agent log: `session bridge not started: ...` says why. |
| `bridge:store_full` | A survey was refused: 16 open, 500 kept or 32 MiB. | Cancel or wait for old surveys; the refusal names the limit. |

Other things you may see:

- `status|unavailable|dialog timed out`: the form was shown and nobody answered in time. The helper
  keeps serving.
- On Linux, `status|unavailable|dialog could not be shown` or `status|error|notification could not be shown`
  with a provenance of `interaction:zenity_not_installed`, `interaction:notify_send_not_installed`,
  `interaction:no_display`, `interaction:zenity_failed` or `interaction:notify_send_failed`: the tool is
  missing (the packages suggest it), the person's session has no display the helper can reach (as that
  person, `systemctl --user show-environment` should list `DISPLAY` or `WAYLAND_DISPLAY`), or the tool
  failed. An input prompt or a survey question whose display cannot be opened reads as a decline.
- `status|suppressed`: Do Not Disturb is on for that device.
- Nothing comes back for a send that worked: the reader lacks `Forensics:Read` (section 7).
- `state|not_found` with success from `survey_result`: that device holds no such survey, which is
  normal in a fleet-wide read. If it comes with a partial marker (`bridge:store_reset`), the agent's
  store was moved aside when the agent last started: the device cannot tell a survey it never held
  from one that went with the old store. The marker lasts until the agent next restarts, after which
  the read is plain `not_found`; the agent's log and the moved-aside file are the lasting record.

Where to look:

- **Agent log.** The bridge writes `session bridge:` lines (warnings and errors) to the agent log,
  and each command's `Command <id> finished (... provenance=<token>)` line carries the reason a
  target was not reached. A Windows service agent set up by the installer logs to `yuzu-agent.log`
  under `{app}\logs`; one registered by hand without `--log-file` logs under its data directory. Retrieve a tail remotely with `device.agent_logging.get_log`. The helper has no log
  file of its own.
- **Counter.** `yuzu_agent_session_bridge_events_total{event}` counts bridge events, but it is not
  scrapable today, so the log is the practical source.
- **Windows.** Task Scheduler for the task; Task Manager for `yuzu-session-helper.exe` (present only
  while there is work, and for up to a minute after).
- **macOS.** `launchctl print gui/<uid>/com.yuzu.session-helper` for the job, Activity Monitor for
  `yuzu-session-helper` (present only while there is work, and for up to a minute after).
- **Linux.** As the person, `systemctl --user status yuzu-session-helper.path yuzu-session-helper.service`
  and `journalctl --user -u yuzu-session-helper`; `ls -l /run/yuzu-agent-session` shows a socket only
  while a request is waiting.

Known gaps, each tracked:

| Issue | Gap |
|---|---|
| #8934 | Agent self-update places neither the task nor the helper; a Windows agent whose files come only from self-update answers `status\|not_reachable`. The same holds for the macOS helper and its LaunchAgent. |
| #8935 | A standing collector (one that watches continuously) has its agent half: the switch, the slices and the kept day records, used by `app_usage`. The server half is not built: the plugin kill switch does not stop a device that is already switched on. |
| #8936 | `interaction` results sit entirely behind the global `Forensics:Read`; there is no per-action or per-group read. |
| #8937 | Forms ignore presentation mode, screen sharing and quiet hours. Only Do Not Disturb holds one back. |
| #8938 | Titles, messages, questions and choices still pass through a command-line cleaner, so quotes and most other punctuation, and as the code stands any text that is not plain English letters, appear as underscores. |
| #8787 | Under a virtual service account the session list is refused, so the `users` plugin and the Echo user source report nobody signed in. The bridge has its own fallback. |

## 11. Glossary

| Term | Meaning |
|---|---|
| Agent (agent daemon) | The Yuzu background program on each managed device. |
| Session | One signed-in person's desktop on a Windows, macOS or Linux device. Two people signed in at once are in two sessions (on macOS, the one on the console is asked, and a person in the background only by a call that names them; on Linux, one session per person, the one logind names as their display session). |
| Service | A program Windows runs in the background with no desktop. The agent is one. |
| Helper | `yuzu-session-helper.exe` (Windows) or `yuzu-session-helper` (macOS and Linux): a small program the agent starts inside a person's session to show a form. |
| Scheduled task | A Windows Task Scheduler entry. `YuzuSessionHelper` has no schedule; the agent runs it on demand. |
| LaunchAgent | A macOS launchd job description for a signed-in person's session. `com.yuzu.session-helper` has no schedule; the agent starts it on demand. |
| systemd user unit, logind | On Linux, `yuzu-session-helper.path` and `.service` are systemd units run by a signed-in person's own manager, and logind is the service that lists who is signed in. |
| Pipe, socket | A private connection between two programs on one device (a pipe on Windows, a Unix socket on Linux). |
| Plugin | A module the agent loads to do one kind of work. `interaction` is the one that shows forms. |
| Session action | A plugin action that must run in a person's session. A plugin declares it; the agent never runs it in its own process. |
| Survey, answer window | A survey with `answer_window_minutes` is asked again until the window ends. |
| Stream, `stream_id` | The agent's name for an answer-later survey and its handle. |
| `Forensics:Read` | The right needed to read `interaction` results stored on the server. |
| Do Not Disturb | A per-device flag (`set_dnd`) that holds back notifications and surveys. |
| Provenance | A short token on a result that says why it is partial, for example `bridge:no_session`. |
| SID | The unique id Windows gives an account. |
| Declined, suppressed, cancelled, expired | Survey outcomes, section 4.2. |

## 12. Where to read more

- Engineering guide, with the rules, limits and a review checklist: [`user-session-bridge.md`](user-session-bridge.md)
- Decision records: [`adr/3003-user-session-helper.md`](adr/3003-user-session-helper.md) (the Update of
  2026-11-28) and [`adr/3008-bounded-os-calls-in-agent-core.md`](adr/3008-bounded-os-calls-in-agent-core.md)
- The plugin: [`interaction` README](../agents/plugins/interaction/README.md)
- Installing and registering the task: [`user-manual/server-admin.md`](user-manual/server-admin.md)
  and [`user-manual/upgrading.md`](user-manual/upgrading.md)
- Roles and the Forensics read: [`user-manual/rbac.md`](user-manual/rbac.md)
- What each platform supports: [`os-capability-matrix.md`](os-capability-matrix.md)
- How agent rights are kept narrow: [`agent-privilege-model.md`](agent-privilege-model.md)
- How surveys are purged safely: [`clock-guarded-retention.md`](clock-guarded-retention.md)

**Keeping this page current.** Every change that touches the bridge updates this page, or says in
its pull request body why not. The parts most likely to go stale are the status table (section 9),
the not-yet-measured table (section 6), the limits (sections 5 and 7) and the reasons table
(section 10). Facts that are exact numbers should match the guide and the code; if they differ, fix
this page.
