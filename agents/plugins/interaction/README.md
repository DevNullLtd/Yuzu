# interaction

<!-- BEGIN GENERATED: plugin-doc-gen header -->
| | |
|---|---|
| **What it does** | Desktop user interaction — notifications, message boxes, input dialogs, surveys, DND |
| **Version** | 0.4.0 |
| **Kind** | Action · mutating · gathered (device.interaction.notify, device.interaction.message_box, device.interaction.input, device.interaction.survey, device.interaction.set_dnd, device.interaction.survey_result, device.interaction.survey_cancel) |
| **Platforms** | Windows ✅ · macOS ✅ · Linux ✅ |
| **Actions** | `input` (definition `device.interaction.input`) · `message_box` (definition `device.interaction.message_box`) · `notify` (definition `device.interaction.notify`) · `set_dnd` (definition `device.interaction.set_dnd`) · `survey` (definition `device.interaction.survey`) · `survey_cancel` (definition `device.interaction.survey_cancel`) · `survey_result` (definition `device.interaction.survey_result`) |
| **Security** | `notify`: securable `Infrastructure` · operation Write · risk Medium · dispatch Mutating · approval gate AdminOrApproval; `message_box`: securable `Infrastructure` · operation Write · risk Medium · dispatch Mutating · approval gate AdminOrApproval; `input`: securable `Infrastructure` · operation Write · risk Medium · dispatch Mutating · approval gate AdminOrApproval; `survey`: securable `Infrastructure` · operation Write · risk Medium · dispatch Mutating · approval gate AdminOrApproval; `set_dnd`: securable `Infrastructure` · operation Write · risk Medium · dispatch Mutating · approval gate AdminOrApproval; `survey_result`: securable `Infrastructure` · operation Read · risk Medium · dispatch ReadOnly · approval gate None; `survey_cancel`: securable `Infrastructure` · operation Write · risk Medium · dispatch Mutating · approval gate None |
| **Roles** | execute: `notify`: endpoint-admin, endpoint-operator; `message_box`: endpoint-admin; `input`: endpoint-admin; `survey`: endpoint-admin; `set_dnd`: endpoint-admin, endpoint-operator; `survey_result`: endpoint-admin, endpoint-operator; `survey_cancel`: endpoint-admin, endpoint-operator · author: content-author |
<!-- END GENERATED -->

## How it works

On Windows, `notify`, `message_box`, `input` and `survey` run in each signed-in user's session, not in the agent: the agent starts `yuzu-session-helper.exe` there through the installer-registered task `YuzuSessionHelper`, sends the call over a private pipe, and the helper runs this plugin's own code as that user (the user-session bridge; `docs/user-session-bridge.md` has the design and the trust limits). `message_box`, `input` and `survey` are one native window (always on top without taking the keyboard, laid out for the monitor's DPI, complete from the keyboard); `notify` is a tray balloon. Every call's rows start with the agent-written `user|` and `session|` rows naming who was reached; nobody signed in, or no task, answers `status|not_reachable`.
On macOS the same four actions run in the console user's session, or in the session of the user a call names with `session_user` when that user is signed in off the console: the agent asks launchd to start `yuzu-session-helper` there (`launchctl kickstart -k`, loading the package's LaunchAgent once when the job is not loaded), the helper dials the agent's Mach service, and the agent admits it only when its code meets the code-signing requirement compiled into the build (a release's Team ID; a build with no identity refuses every helper). `message_box`, `input` and `survey` are one native AppKit panel (floating, shown without taking the keyboard, drawn from the same form model as Windows, with Return for the default button and Esc to decline); `notify` is a transient panel in the corner of the screen that takes no click and no key. The helper runs `[NSApp run]` on its main thread, which is what delivers mouse and keyboard events to a panel. A call that names no user, and every survey, reaches the console session only. A form shown in a session that is not on the console is not seen until that user switches back to it; the call ends at its time with the status a form nobody answers gets. Nobody signed in on the console, a named user who is not signed in, a package without the helper, or a build with no signing identity answers `status|not_reachable`. For a plain-English overview of how user sessions are used (what the person sees, what is stored, what to check when it does not work), see `docs/user-session-overview.md`.
On Linux the same four actions run in the signed-in user's graphical session (X11 or Wayland): the agent publishes a socket for that user in `/run/yuzu-agent-session`, the user's own systemd manager starts `yuzu-session-helper` from the packaged `yuzu-session-helper.path`, the helper dials the socket, and the agent admits it only when the kernel shows the connecting process to be the helper's unit of that user (`SO_PEERCRED`, `SO_PEERPIDFD` and the process's control group). A kernel below 6.5 has no `SO_PEERPIDFD`, so the four actions answer `status|not_reachable` there. The helper draws no window of its own: `message_box`, `input` and `survey` run `zenity` (a survey is one dialog per question, in turn, inside one time limit) and `notify` runs `notify-send`, each through the bounded argv runner with no shell and the helper's display variables passed on. A dialog runs only when the display is reachable: the socket of the Wayland display (`WAYLAND_DISPLAY`, or `wayland-0`; a relative name under an absolute `XDG_RUNTIME_DIR`, or an absolute path) or of a local X11 display (`:N`, `:N.S`, `unix:N`, `unix:N.S`). An entry or list dialog (`input`, and a text or choice question) is read from stdout alone, so its exit 1 reads as a decline; a message or yes/no dialog is read from its exit code with stderr merged in, so a display it cannot open is told apart. Nobody signed in to a graphical session, a package without the helper's units, or a kernel below 6.5 answers `status|not_reachable`; a missing tool or a display the helper cannot reach answers `status|unavailable` (`status|error` for `notify`). `docs/user-session-bridge.md` section 3.3 has the design and section 8.3 the dialogs.
On Windows and macOS, a `survey` sent with `answer_window_minutes` (1 to 1440) is answer-later: the agent stores it, answers `status|pending` with a `stream_id`, asks each user signed in at that moment until the window ends (again after a sign-out, a crash or a restart; on macOS a user who signs in later is reached when the console user changes, with the five-minute relist as the backstop) and keeps the record for 30 days. The agent core, not this plugin, serves `survey_result` (read one survey by `stream_id` or by the dispatch's `survey_command_id`) and `survey_cancel` (withdraw it, keeping the answers already given) from that record. On Linux `answer_window_minutes` is refused (`bridge:bad_request`), and `survey_result` and `survey_cancel` answer `status|error|answer-later surveys are not available on this OS`.
`set_dnd` is a local KV flag with no OS call; `notify` and `survey` check it first and answer `status|suppressed` while it is on, and the helper reads it afresh on every call. Every dialog action validates its required parameters before any platform leg, so a missing `title` never shows or spawns anything.
On every OS a title over 256 UTF-16 units, or a message, prompt or question prompt over 4,096, is refused with a `status|error` row before any form is drawn or tool run.
The plugin never fabricates an outcome: a refused session, a form that timed out or a failed spawn is an honest `status|not_reachable`, `status|unavailable` or `status|error` line, never a guessed button or cancellation. It is deliberately not a general scripting surface.

```mermaid
flowchart LR
  OP["Operator / workflow"] --> SRV["Server - authz: Infrastructure.Write; stored rows need Forensics:Read"]
  SRV -->|"gRPC mTLS"| HOST["Agent plugin host"] --> RT{"flagged for this OS?"}
  RT -->|"yes"| BR["User-session bridge"]
  BR -->|"Windows: private pipe; macOS: XPC; Linux: Unix socket; in the user's session"| HLP["yuzu-session-helper"] --> DND{"DND active? notify and survey only"}
  DND -->|"yes"| SUP["status suppressed"]
  DND -->|"no"| FORM["native form / balloon / panel; Linux: zenity / notify-send"]
  BR <--> KV[("agent KV store - surveys, 30 days; Windows, macOS")]
  FORM & BR & SUP --> ROWS["key|value rows"] --> RS[("ResponseStore")] --> API["REST /api/responses"]
```

## OS capability

<!-- BEGIN GENERATED: plugin-doc-gen capability -->
| Action | Windows | macOS | Linux |
|---|---|---|---|
| `input` | ✅ supported · rung 1 · user_session_bridge+native_form | ✅ supported · rung 1 · user_session_bridge+native_form | ✅ supported · rung 2 · user_session_bridge+zenity |
| `message_box` | ✅ supported · rung 1 · user_session_bridge+native_form | ✅ supported · rung 1 · user_session_bridge+native_form | ✅ supported · rung 2 · user_session_bridge+zenity |
| `notify` | ✅ supported · rung 1 · user_session_bridge+shell_notifyicon | ✅ supported · rung 1 · user_session_bridge+native_panel | ✅ supported · rung 2 · user_session_bridge+notify_send |
| `set_dnd` | ✅ supported · rung 1 · local_kv_store | ✅ supported · rung 1 · local_kv_store | ✅ supported · rung 1 · local_kv_store |
| `survey` | ✅ supported · rung 1 · user_session_bridge+native_form | ✅ supported · rung 1 · user_session_bridge+native_form | ✅ supported · rung 2 · user_session_bridge+zenity |
| `survey_cancel` | ✅ supported · rung 1 · agent_store | ✅ supported · rung 1 · agent_store | 🟡 planned · rung 1 · user_session_bridge |
| `survey_result` | ✅ supported · rung 1 · agent_store | ✅ supported · rung 1 · agent_store | 🟡 planned · rung 1 · user_session_bridge |

**Declared limits per leg** (descriptor fallback text, verbatim):

- **`input` / Windows** — runs in the signed-in user's session; not_reachable when nobody is signed in or the installer task is absent
- **`input` / macOS** — runs in the console user's session, or in the session of the user session_user names when that user is signed in off the console (a form there is not seen until the user switches back to it); not_reachable when nobody is signed in on the console, when the named user is not signed in, when the session helper is not installed, or when this build carries no signing identity for it
- **`input` / Linux** — runs in the signed-in user's graphical session; not_reachable when nobody is signed in to one, on a kernel without SO_PEERPIDFD, or when the session helper units are not installed; unavailable when the dialog tool is not installed or the display cannot be reached
- **`message_box` / Windows** — runs in the signed-in user's session; not_reachable when nobody is signed in or the installer task is absent
- **`message_box` / macOS** — runs in the console user's session, or in the session of the user session_user names when that user is signed in off the console (a form there is not seen until the user switches back to it); not_reachable when nobody is signed in on the console, when the named user is not signed in, when the session helper is not installed, or when this build carries no signing identity for it
- **`message_box` / Linux** — runs in the signed-in user's graphical session; not_reachable when nobody is signed in to one, on a kernel without SO_PEERPIDFD, or when the session helper units are not installed; unavailable when the dialog tool is not installed or the display cannot be reached
- **`notify` / Windows** — runs in the signed-in user's session; not_reachable when nobody is signed in or the installer task is absent; can be suppressed by the user's notification settings
- **`notify` / macOS** — runs in the console user's session, or in the session of the user session_user names when that user is signed in off the console (a form there is not seen until the user switches back to it); not_reachable when nobody is signed in on the console, when the named user is not signed in, when the session helper is not installed, or when this build carries no signing identity for it
- **`notify` / Linux** — runs in the signed-in user's graphical session; not_reachable when nobody is signed in to one, on a kernel without SO_PEERPIDFD, or when the session helper units are not installed; unavailable when the dialog tool is not installed or the display cannot be reached
- **`survey` / Windows** — runs in the signed-in user's session; not_reachable when nobody is signed in or the installer task is absent
- **`survey` / macOS** — runs in the console user's session, whatever session_user names; asked now, not_reachable when nobody is signed in on the console, when session_user names a user who is not the console user, when the session helper is not installed, or when this build carries no signing identity for it; with answer_window_minutes the call answers pending: a named user who is not on the console, or whose helper cannot start, stays pending until the window ends, and one who is not signed in starts when signing in; an unnamed call with nobody signed in answers not_reachable
- **`survey` / Linux** — runs in the signed-in user's graphical session; not_reachable when nobody is signed in to one, on a kernel without SO_PEERPIDFD, or when the session helper units are not installed; unavailable when the dialog tool is not installed or the display cannot be reached
<!-- END GENERATED -->

## Privileges and prerequisites

| OS | Runs as | Extra grant needed | Measured | If the read is refused |
|---|---|---|---|---|
| Windows | The agent service account (LocalSystem today, #1442); the helper runs as each signed-in user, placed there by Task Scheduler | The installer-registered task `YuzuSessionHelper` and `yuzu-session-helper.exe` beside the agent (`yuzu-agent --register-session-task` does the task by hand). No privilege is added to the agent: it impersonates nobody and holds no token of the user's | Not measured on a real host in this revision: the real-host run (installed service, one console user, and a virtual service account) is recorded in the pull request that introduced the bridge | `status\|not_reachable` when nobody is signed in, the task is absent, no helper connects or the pipe's session is not the target's (the provenance says which); `status\|unavailable\|dialog timed out` when a form reaches its time; the helper keeps serving |
| macOS | root (shipped LaunchDaemon has no `UserName` key); the helper runs as the console user, or as the user a call names who is signed in off the console, placed there by launchd | The package's `yuzu-session-helper` and its LaunchAgent `/Library/LaunchAgents/com.yuzu.session-helper.plist`, and a build carrying the release's signing identity. No privilege is added to the agent: it already runs as root, which `launchctl kickstart` into another user's login session needs (`docs/agent-privilege-model.md`) | Stand-in measurements of the start, the peer check and the event loop on one Mac with one signed-in account; the shipped helper on a real Mac is recorded in the pull request that added this leg, with what was not run (`docs/user-session-bridge.md` section 15) | `status\|not_reachable` when nobody is signed in on the console, a named user is not signed in, the helper or its LaunchAgent is not installed, the build carries no signing identity, launchd does not start the helper or no helper connects in time |
| Linux | The agent's unprivileged account (`yuzu-agent`); the helper runs as each signed-in user, placed there by that user's own systemd manager | The package's `/usr/libexec/yuzu/yuzu-session-helper` and the user units `yuzu-session-helper.path` and `.service` in `/usr/lib/systemd/user`; `zenity` and `notify-send` installed (the packages suggest them); kernel 6.5 or later. No privilege or capability is added to the agent: it runs no `sudo`, `runuser` or `systemctl` and never enters `/run/user/<uid>` (`docs/agent-privilege-model.md`) | Stand-in measurements (containers on a 7.0 kernel with systemd 255.4, 249.11, 247.3, 245.4 and 239, Python programs for the daemon and the helper, the real unit files, user managers and logind), 80 starts of the real helper on systemd 259 and unit tests; no real desktop or kernel below 6.5 (`docs/user-session-bridge.md` section 15) | `status\|not_reachable` when nobody is signed in to a graphical session, the kernel is below 6.5, the units are absent, the user's manager starts no helper in 10 s or the connecting process is not the helper's unit (provenance `linux:<cause>` or `bridge:<cause>`); `status\|unavailable\|dialog could not be shown` when the tool is missing or the display is unreachable, `status\|error\|notification could not be shown` for `notify` |

Binaries/subprocesses: none on Windows (the forms and the balloon are in-process Win32 code in the helper, and no PowerShell runs). None in the plugin on macOS: the panels are AppKit code in the helper, and the agent itself runs `/bin/launchctl` for the helper's start (`agent_core/kick_session_helper#1` and `#2` in `docs/agent-spawn-sink-manifest.md`). On Linux the helper runs `zenity` and `notify-send` (`/usr/bin/zenity`, `/usr/local/bin/zenity`, `/usr/bin/notify-send`, `/usr/local/bin/notify-send`; `interaction/linux_zenity_form#1` and `interaction/linux_notify_send#1` in `docs/agent-spawn-sink-manifest.md`), and the agent daemon runs nothing for these actions. No network access. `set_dnd`, `survey_result` and `survey_cancel` spawn nothing.

## Data contract

### Inputs

<!-- BEGIN GENERATED: plugin-doc-gen inputs -->
| Definition | Parameter | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|---|
| `device.interaction.input` | `title` | string | yes | - | - | Dialog title text. A title over 256 UTF-16 units is refused with a status\|error row. |
| `device.interaction.input` | `prompt` | string | yes | - | - | Prompt text shown above the input field. A prompt over 4,096 UTF-16 units is refused with a status\|error row. |
| `device.interaction.input` | `default_value` | string | no |  | - | Pre-filled default text in the input field |
| `device.interaction.input` | `session_user` | string | no | - | - | Reach only the signed-in account with this name, as the device names it (Windows: usually DOMAIN\name; macOS: the short account name; Linux: the login name), compared without regard to ASCII case. Omit to reach every active session (macOS: the console user's alone; Linux: each signed-in user's active graphical session). On macOS a named account is reached in its own signed-in session even when that session is not on the console; a form shown there is not seen until that user switches back to it, and the call ends at its time with the status a form nobody answers gets. An account that is not signed in (macOS: with the login finished; Linux: to an active graphical session) is answered status\|not_reachable. |
| `device.interaction.message_box` | `title` | string | yes | - | - | Dialog title text. A title over 256 UTF-16 units is refused with a status\|error row. |
| `device.interaction.message_box` | `message` | string | yes | - | - | Dialog body text. A message over 4,096 UTF-16 units is refused with a status\|error row. |
| `device.interaction.message_box` | `buttons` | string | no | ok | - | Button configuration: ok, okcancel, or yesno |
| `device.interaction.message_box` | `session_user` | string | no | - | - | Reach only the signed-in account with this name, as the device names it (Windows: usually DOMAIN\name; macOS: the short account name; Linux: the login name), compared without regard to ASCII case. Omit to reach every active session (macOS: the console user's alone; Linux: each signed-in user's active graphical session). On macOS a named account is reached in its own signed-in session even when that session is not on the console; a form shown there is not seen until that user switches back to it, and the call ends at its time with the status a form nobody answers gets. An account that is not signed in (macOS: with the login finished; Linux: to an active graphical session) is answered status\|not_reachable. |
| `device.interaction.notify` | `title` | string | yes | - | - | Notification title text |
| `device.interaction.notify` | `message` | string | yes | - | - | Notification body text |
| `device.interaction.notify` | `type` | string | no | info | - | Notification severity: info, warning, or error |
| `device.interaction.notify` | `session_user` | string | no | - | - | Reach only the signed-in account with this name, as the device names it (Windows: usually DOMAIN\name; macOS: the short account name; Linux: the login name), compared without regard to ASCII case. Omit to reach every active session (macOS: the console user's alone; Linux: each signed-in user's active graphical session). On macOS a named account is reached in its own signed-in session even when that session is not on the console; a form shown there is not seen until that user switches back to it, and the call ends at its time with the status a form nobody answers gets. An account that is not signed in (macOS: with the login finished; Linux: to an active graphical session) is answered status\|not_reachable. |
| `device.interaction.set_dnd` | `enabled` | string | yes | - | - | Set to 'true' to enable DND, 'false' to disable |
| `device.interaction.set_dnd` | `duration_minutes` | int32 | no | 0 | - | Optional duration in minutes. If set and enabled=true, DND will automatically expire after this many minutes. If 0 or omitted, DND remains active indefinitely until explicitly disabled. |
| `device.interaction.survey` | `title` | string | yes | - | - | Survey window title. A title over 256 UTF-16 units is refused with a status\|error row. |
| `device.interaction.survey` | `questions` | string | yes | - | - | JSON array of question objects. Each object has: prompt (string), type (text\|yesno\|choice), and choices (array of strings, required when type=choice). Example: [{"prompt":"Your name?","type":"text"}, {"prompt":"Agree?","type":"yesno"}, {"prompt":"Department","type":"choice","choices":["IT","HR","Eng"]}] A question prompt over 4,096 UTF-16 units is refused with a status\|error row. |
| `device.interaction.survey` | `answer_window_minutes` | int32 | no | - | minimum 1 · maximum 1440 | Windows and macOS: answer later. The number of minutes (1 to 1440) the survey stays open; the call returns status\|pending at once and the answers are read with device.interaction.survey_result. Omit to wait for the answer in the call. At most 16 surveys are open on a device at once, and a device holds at most 500 surveys and 32 MiB; a survey over a limit is refused with the limit named. Linux does not take it: a call that carries it is answered status\|error and nothing is shown. |
| `device.interaction.survey` | `session_user` | string | no | - | - | Reach only the signed-in account with this name, as the device names it (Windows: usually DOMAIN\name; macOS: the short account name; Linux: the login name), compared without regard to ASCII case. Omit to reach every active session (macOS: the console user's alone; Linux: each signed-in user's active graphical session). On macOS a survey reaches a user only while that user's session is on the console: a named account that is signed in off the console is treated as one that is not signed in. Without answer_window_minutes, an account that is not signed in (Linux: to an active graphical session) is answered status\|not_reachable; with it (Windows and macOS), the named account is kept and asked at its next sign-in inside the window (macOS: when it becomes the console user, with the five-minute relist as the backstop), and the call answers status\|pending. |
| `device.interaction.survey_cancel` | `stream_id` | string | no | - | maxLength 32 | The handle of one survey on this device, as returned by the survey call (32 lower-case hex digits). Give this or survey_command_id, not both. |
| `device.interaction.survey_cancel` | `survey_command_id` | string | no | - | maxLength 256 | The command id of the survey dispatch (printable ASCII, at most 256 characters); every device the survey was sent to selects its own record by it. Give this or stream_id, not both. |
| `device.interaction.survey_result` | `stream_id` | string | no | - | maxLength 32 | The handle of one survey on this device, as returned by the survey call (32 lower-case hex digits). Give this or survey_command_id, not both. |
| `device.interaction.survey_result` | `survey_command_id` | string | no | - | maxLength 256 | The command id of the survey dispatch (printable ASCII, at most 256 characters); every device the survey was sent to selects its own record by it. Give this or stream_id, not both. |
<!-- END GENERATED -->

### Outputs

Each action writes one or more `key|value` lines via `write_output()`. The dashboard/REST layer treats `interaction` as a key/value plugin and splits each line into exactly a key and the remainder of the line as its value, so a value can itself contain literal `|` characters, e.g. `status|error|missing required parameter: title` has key `status` and value `error|missing required parameter: title`. Not every declared column is written on every invocation: `response`/`cancelled` are mutually exclusive per action, and `status` appears only on a validation failure, a suppressed DND, an unreachable or unavailable dialog or a refused survey, or on a `notify` (`ok` or `error`); a clean button press or survey completion emits no `status` line. On every OS the agent itself writes a `user|<account>` row and a `session|<id>` row ahead of each reached session's rows (the plugin never writes them, and a row of the plugin's own with one of the agent's reserved keys `user`, `session`, `stream_id`, `state`, `expires_at`, `gap` or `trail` is dropped), so a call to several users answers several blocks. A survey sent with `answer_window_minutes` answers `status|pending`, `stream_id`, `expires_at` and one `user|` row per user it will ask; `survey_result` and `survey_cancel` rows are described in the fence below. `message_box`'s `status` fires on every OS, not only macOS: a validation failure (all three), `not_reachable`, `unavailable|dialog timed out`, or a Linux zenity delivery failure.

<!-- BEGIN GENERATED: plugin-doc-gen outputs -->
**`device.interaction.input` — `user|session|response|cancelled|status`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `user` | string | - | Windows, Linux, macOS | `CORP\alice` | The account of each session the call reached, one user row per session, written by the agent and never by the plugin; the session row after it names the session and the rows after that are that session's answer. Values: account name (Windows: usually DOMAIN\name; macOS: the short account name; Linux: the login name). |
| `session` | int64 | - | Windows, Linux, macOS | `2` | The id of the session named by the user row before it (macOS: the audit session id; Linux: the logind session id as a number, and the id logind gives a session it counts for itself, the letter c and digits, as 2147483648 plus the digits). Values: integer. |
| `response` | string | - | Windows, Linux, macOS | `-` | The text the operator/user entered and confirmed (empty when OK was pressed with no text). Absent when the dialog was cancelled or could not be shown. Values: free text. |
| `cancelled` | bool | - | Windows, Linux, macOS | `true` | true when the user dismissed the dialog without entering text (Escape, Cancel, or the close box); omitted otherwise. On Linux the same answer is given when zenity could not show the entry on the display, because its exit code is the same. |
| `status` | string | - | Windows, Linux, macOS | `error\|missing required parameter: title` | Set instead of response/cancelled when the dialog never ran: a validation failure (every platform), not_reachable (Windows: nobody signed in, or the installer task is absent; macOS: nobody signed in on the console (a call that names a user: that user not signed in with the login finished), the session helper is not installed, or this build carries no signing identity for it; Linux: nobody signed in to an active graphical session, a kernel older than 6.5, the session helper units not installed, or the helper did not connect in time), an unavailable dialog (including a form that reached its time; on Linux the cause is zenity not installed or zenity failing, which the typed result names as interaction:zenity_not_installed or interaction:zenity_failed), busy (four calls already run on that helper, try again later), or timeout (the call was sent and its time ran out, and the form may have been seen). Values: not_reachable, busy, timeout, error\|<reason>, unavailable\|<reason>. |

**`device.interaction.message_box` — `user|session|response|status`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `user` | string | - | Windows, Linux, macOS | `CORP\alice` | The account of each session the call reached, one user row per session, written by the agent and never by the plugin; the session row after it names the session and the rows after that are that session's answer. Values: account name (Windows: usually DOMAIN\name; macOS: the short account name; Linux: the login name). |
| `session` | int64 | - | Windows, Linux, macOS | `2` | The id of the session named by the user row before it (macOS: the audit session id; Linux: the logind session id as a number, and the id logind gives a session it counts for itself, the letter c and digits, as 2147483648 plus the digits). Values: integer. |
| `response` | string | - | Windows, Linux, macOS | `ok` | The button the operator/user clicked on the dialog. Absent when the dialog could not be shown — see status. Values: ok, cancel, yes, no. |
| `status` | string | - | Windows, Linux, macOS | `error\|missing required parameter: title` | Set when no button could be returned: a validation failure (missing title/message, a title or message over its limit, or a bad buttons value — every platform), the not_reachable sentinel (Windows: nobody signed in, or the installer task is absent; macOS: nobody signed in on the console (a call that names a user: that user not signed in with the login finished), the session helper is not installed, or this build carries no signing identity for it; Linux: nobody signed in to an active graphical session, a kernel older than 6.5, the session helper units not installed, or the helper did not connect in time), a dialog that could not be shown or that reached its time (unavailable\|dialog could not be shown, or unavailable\|dialog timed out; on Linux the cause is zenity not installed, no display to show it on, or zenity failing, which the typed result names as interaction:zenity_not_installed, interaction:no_display or interaction:zenity_failed), busy (four calls already run on that helper, try again later), or timeout (the call was sent and its time ran out, and the form may have been seen). Empty on a normal button-press response. Values: not_reachable, busy, timeout, error\|<reason>, unavailable\|<reason>. |

**`device.interaction.notify` — `user|session|status`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `user` | string | - | Windows, Linux, macOS | `CORP\alice` | The account of each session the call reached, one user row per session, written by the agent and never by the plugin; the session row after it names the session and the rows after that are that session's answer. Values: account name (Windows: usually DOMAIN\name; macOS: the short account name; Linux: the login name). |
| `session` | int64 | - | Windows, Linux, macOS | `2` | The id of the session named by the user row before it (macOS: the audit session id; Linux: the logind session id as a number, and the id logind gives a session it counts for itself, the letter c and digits, as 2147483648 plus the digits). Values: integer. |
| `status` | string | - | Windows, Linux, macOS | `error\|missing required parameter: title` | Outcome of the notification attempt: ok (shown, or handed to the OS successfully), suppressed\|<reason> (Do Not Disturb was active), error\|<reason> (missing/invalid parameter, an unsupported platform, or a notification the system could not show; on Linux that is notify-send not installed or not exiting cleanly, which the typed result names as interaction:notify_send_not_installed or interaction:notify_send_failed), not_reachable (Windows: nobody signed in, or the installer task is absent; macOS: nobody signed in on the console (a call that names a user: that user not signed in with the login finished), the session helper is not installed, or this build carries no signing identity for it; Linux: nobody signed in to an active graphical session, a kernel older than 6.5, the session helper units not installed, or the helper did not connect in time), busy (four calls already run on that helper, try again later), or timeout (the call was sent and its time ran out, and the notification may have been seen). Values: ok, suppressed\|<reason>, error\|<reason>, not_reachable, busy, timeout (reason is free text). |

**`device.interaction.set_dnd` — `dnd_enabled|dnd_duration_minutes|dnd_expires_at|status`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `dnd_enabled` | bool | - | Windows, Linux, macOS | `true` | The DND state after this call — true when DND is now active, false when cleared. Values: true, false. |
| `dnd_duration_minutes` | int32 | - | Windows, Linux, macOS | `-` | The duration parameter echoed back, in minutes. Only emitted when DND was enabled with a positive duration_minutes. Values: integer. |
| `dnd_expires_at` | int64 | - | Windows, Linux, macOS | `-` | Unix epoch seconds when DND auto-clears. Only emitted alongside dnd_duration_minutes (enabled with a positive duration); 0 or omitted means indefinite. Values: epoch seconds, or omitted. |
| `status` | string | - | Windows, Linux, macOS | `ok` | ok when the setting was stored. error\|<reason> when it could not be (the agent's store is unavailable): no dnd_* rows are then returned and the setting is unchanged. Values: ok, error\|<reason>. |

**`device.interaction.survey` — `user|session|stream_id|expires_at|cancelled|question_count|answer_0|answer_1|answer_2|answer_3|answer_4|status`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `user` | string | - | Windows, Linux, macOS | `CORP\alice` | The account of each session the call reached, one user row per session, written by the agent and never by the plugin; the session row after it names the session and the rows after that are that session's answer. Values: account name (Windows: usually DOMAIN\name; macOS: the short account name; Linux: the login name). |
| `session` | int64 | - | Windows, Linux, macOS | `2` | The id of the session named by the user row before it (macOS: the audit session id; Linux: the logind session id as a number, and the id logind gives a session it counts for itself, the letter c and digits, as 2147483648 plus the digits). Values: integer. |
| `stream_id` | string | - | Windows, macOS | `0123456789abcdef0123456789abcdef` | Windows and macOS, with answer_window_minutes: the handle of the answer-later survey on this device, 32 lower-case hex digits, returned with status\|pending. Values: 32 hex digits. |
| `expires_at` | int64 | - | Windows, macOS | `1764000000` | Windows and macOS, with answer_window_minutes: when the answer window ends, in Unix epoch seconds, returned with status\|pending. Values: epoch seconds. |
| `cancelled` | bool | - | Windows, Linux, macOS | `true` | true when the user dismissed the survey (Cancel, Escape, or the close box) before answering every question. On Linux the same answer is given when zenity could not show a text or choice question on the display, because its exit code is the same. |
| `question_count` | int32 | - | Windows, Linux, macOS | `-` | The number of questions in the submitted survey. Only emitted when the survey completed without cancellation or failure. Values: integer. |
| `answer_0` | string | - | Windows, Linux, macOS | `-` | The answer to question 0 (0-indexed): free text for a text question, yes/no for a yesno question, or the chosen item's text for a choice question. Omitted if the survey was cancelled or could not be shown. Values: free text, or yes/no for a yesno question. |
| `answer_1` | string | - | Windows, Linux, macOS | `-` | The answer to question 1 (0-indexed), same convention as answer_0. Omitted past question_count-1. Values: free text, or yes/no for a yesno question. |
| `answer_2` | string | - | Windows, Linux, macOS | `-` | The answer to question 2 (0-indexed), same convention as answer_0. Omitted past question_count-1. Values: free text, or yes/no for a yesno question. |
| `answer_3` | string | - | Windows, Linux, macOS | `-` | The answer to question 3 (0-indexed), same convention as answer_0. Omitted past question_count-1. Values: free text, or yes/no for a yesno question. |
| `answer_4` | string | - | Windows, Linux, macOS | `-` | The answer to question 4 (0-indexed), same convention as answer_0. Omitted past question_count-1. Values: free text, or yes/no for a yesno question. |
| `status` | string | - | Windows, Linux, macOS | `error\|missing required parameter: title` | Set instead of cancelled/answers when the survey never completed or has not been answered yet: pending (Windows and macOS, with answer_window_minutes), a validation failure (every platform, e.g. missing title or unparseable questions; on Linux also a call that carries answer_window_minutes), a suppressed Do Not Disturb, not_reachable (Windows: nobody signed in, or the installer task is absent; macOS: nobody signed in on the console, the session helper is not installed, or this build carries no signing identity for it; Linux: nobody signed in to an active graphical session, a kernel older than 6.5, the session helper units not installed, or the helper did not connect in time), an undeliverable dialog (including a form that reached its time; on Linux the cause is zenity not installed, no display to show it on, or zenity failing, which the typed result names as interaction:zenity_not_installed, interaction:no_display or interaction:zenity_failed), busy (four calls already run on that helper, try again later), or timeout (the call was sent and its time ran out, and the form may have been seen). Values: pending, suppressed\|<reason>, error\|<reason>, not_reachable, busy, timeout, unavailable\|<reason>. |

**`device.interaction.survey_cancel` — `stream_id|state|cancelled_members`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `stream_id` | string | - | Windows, macOS | `0123456789abcdef0123456789abcdef` | The survey's handle on this device. Absent when no survey matched. Values: 32 hex digits. |
| `state` | string | - | Windows, macOS | `cancelled` | The survey after the call: cancelled when this call withdrew it, the survey's own state (complete, expired or cancelled) when it had nothing left to cancel, or not_found when this device holds no such survey (the call still succeeds). Values: cancelled, complete, expired, not_found. |
| `cancelled_members` | int32 | - | Windows, macOS | `1` | How many users this call withdrew the survey from; 0 when there was nothing left to cancel. Values: integer. |

**`device.interaction.survey_result` — `stream_id|state|expires_at|user|status|cancelled|question_count|answer_0|gap|trail`**

| Field | Type | Values | Available | Example | Description |
|---|---|---|---|---|---|
| `stream_id` | string | - | Windows, macOS | `0123456789abcdef0123456789abcdef` | The survey's handle on this device. Absent when no survey matched. Values: 32 hex digits. |
| `state` | string | - | Windows, macOS | `pending` | The survey as a whole: pending (somebody can still answer), complete (every user answered, declined or was suppressed), expired (the window ended with someone still pending), cancelled, or not_found (this device holds no such survey; the call still succeeds). Values: pending, complete, expired, cancelled, not_found. |
| `expires_at` | int64 | - | Windows, macOS | `1764000000` | When the answer window ends, in Unix epoch seconds. Values: epoch seconds. |
| `user` | string | - | Windows, macOS | `CORP\alice` | One row per user the survey was sent to; the rows after it, up to the next user row, are that user's. Values: account name (Windows: usually DOMAIN\name; macOS: the short account name). |
| `status` | string | - | Windows, macOS | `answered` | Where this user stands: pending, answered, suppressed (Do Not Disturb), declined (the form was closed without answering), cancelled (withdrawn before an answer), or expired (the window ended first). Values: pending, answered, suppressed, declined, cancelled, expired. |
| `cancelled` | bool | - | Windows, macOS | `false` | The survey's own answer row for this user: false when it was submitted, true when it was dismissed. Values: true, false. |
| `question_count` | int32 | - | Windows, macOS | `3` | The number of questions answered by this user. Only present for a submitted survey. Values: integer. |
| `answer_0` | string | - | Windows, macOS | `-` | This user's answer to question 0 (0-indexed), in the form the survey call documents; the later questions follow as answer_1, answer_2 and so on, up to the survey's question_count. Values: free text, or yes/no for a yesno question. |
| `gap` | string | - | Windows, macOS | `-` | A stretch of the user's collection that was not kept, as <from>/<to> <reason> (epoch seconds), so a missing answer is never silent; its presence makes the answer partial. Values: <from>/<to> <reason>. |
| `trail` | string | - | Windows, macOS | `-` | When the daemon recorded the intent to request the form of the helper, to request it again, or closed it for this user and why, newest events last, each with a UTC time; an entry is written before a helper is acquired, so it records intent, not that a request was sent or a form drawn; the count is capped, and an elided count says how many older events were dropped. Values: <event> [<reason>] <time>, or elided <count>. |
<!-- END GENERATED -->

### Result status

| Status | Completeness | Provenance | When |
|---|---|---|---|
| `UNDECLARED` (agent-recorded default) | `UNKNOWN` | none | Every clean dialog outcome (a button press, survey answers, a DND-suppressed run, a validation failure) and every `survey_result`/`survey_cancel` that finds its survey (on Linux, the refusal of an answer-later call). |
| `UNAVAILABLE` | `PARTIAL` | `interaction:window_create_failed` | A form could not be made (Windows), or a yes/no message box ended in a way its buttons cannot answer. |
| `UNAVAILABLE` | `PARTIAL` | `interaction:notify_icon_failed` | The shell did not accept the tray balloon (Windows `notify`): nothing was shown. |
| `UNAVAILABLE` | `PARTIAL` | `interaction:notify_no_time` | macOS `notify`: the call had less than 2 s to show the notification after its 5 s return margin, so nothing was shown: `status\|error\|no time left to show the notification`. |
| `UNAVAILABLE` | `PARTIAL` | `interaction:zenity_not_installed`, `interaction:no_display`, `interaction:zenity_failed` | Linux `message_box`, `input` or `survey`: `status\|unavailable\|dialog could not be shown`. There is no `zenity` at `/usr/bin` or `/usr/local/bin`; the display the helper holds names no reachable socket (a Wayland display or a local X11 display); or `zenity` could not start, ended in a way no button, decline or timeout explains, or its output was cut at the capture. A text or choice dialog whose display cannot be opened cannot be told from a decline and reads as one. |
| `UNAVAILABLE` | `PARTIAL` | `interaction:notify_send_not_installed`, `interaction:notify_send_failed` | Linux `notify`: `status\|error\|notification could not be shown`. There is no `notify-send`, or it could not start or did not exit 0 within 10 s. |
| `CONSTRAINED` | `PARTIAL` | `interaction:dialog_deadline` | A form reached its time (the fixed time for its kind, or the call's time left less 5 s) and was closed: `status\|unavailable\|dialog timed out`. |
| `CONSTRAINED` | `PARTIAL` | `interaction:session_ended` | The user signed out while the form was up. |
| `CONSTRAINED` | `PARTIAL` | `interaction:dialog_cancelled` | The agent withdrew the form (a survey's window ended, `survey_cancel`, or the agent stopping). |
| `UNAVAILABLE` / `CONSTRAINED` | `PARTIAL` | `bridge:<cause>`, `windows:<cause>`, `macos:<cause>`, `linux:<cause>` | Set by the agent, not this plugin, when a flagged action did not reach a user: nobody signed in, no task or helper, a timeout, a busy helper, a full survey store. The cause tokens are listed in `docs/user-session-bridge.md`; an `OK` answer from a helper that lost output is raised to `CONSTRAINED` + `PARTIAL` with `bridge:output_dropped`. |

### Where the data goes

- **Instruction result.** Rows travel over the agent's mTLS gRPC channel as the command response and land in the ResponseStore (90-day default retention), queryable at `/api/responses/{id}`. **Every row of this plugin is in the Forensics read tier**: a caller needs a global `Forensics:Read` on top of `Response:Read`, because the rows name the account that gave an answer; to any other caller they are absent, with no marker, and a read that serves them writes the audit row `response.forensics.read`. A sender can dispatch a dialog (`Infrastructure` Write, approval for a non-administrator) and read nothing back.
- **On the device.** A survey sent with `answer_window_minutes` is kept in the agent's key-value store (`kv_store.db`, namespace `__bridge__`): the survey as sent (title and questions), each user's account and SID, state, answers and a delivery trail, until 30 days after the window ends (a clock-guarded purge, at most 16 surveys an hour). At most 16 surveys are open, 500 kept and 32 MiB in all; a survey that does not fit is refused, nothing is evicted. A call's answers are not kept on the device, and the command dedup store never holds one.
- **Not consumed by** daily-sync inventory, Echo, DEX or metrics (the bridge's one counter, `yuzu_agent_session_bridge_events_total`, has only a fixed `event` label). Nothing runs on a schedule; the plugin executes only when an operator or workflow dispatches one of its seven definitions. The dashboard's generic key/value renderer is the only non-ResponseStore consumer of these rows.
- **Sensitivity.** Personal data. A `response` or `answer_N` is free text the signed-in user typed, and every row block names the account (`user|DOMAIN\name` on Windows, the login name on macOS and Linux) and session that gave it; a stored survey on the device carries the account, the SID and the questions as sent. The read tier above controls the rows on the server only; it does not govern the device file. On Windows the agent restricts that file to SYSTEM, Administrators and its own account, on a best-effort basis (`docs/user-session-bridge.md`, section 9). That does not stop code running as the agent: someone allowed to run scripts on the device (`script_exec`, which runs as the agent's account) can read the file without `Forensics:Read` and without a `response.forensics.read` row (an accepted limit, read from the code and not tried on a real machine; section 9). Neither the bridge nor the plugin logs an answer or an account name above debug level.
- **Siblings:** none; no other plugin performs desktop notification/dialog interaction.
- **MCP / REST.** Discover: `discover_plugins` (summary), `yuzu://plugin-docs` (this page as data), `discover_instructions` / `get_definition("device.interaction.notify")`. Run: `execute_instruction {definition_id, parameters}`. Read (needs `Forensics:Read`): `/api/responses/{id}`.

## Sample output

<!-- BEGIN GENERATED: plugin-doc-gen samples -->
**Windows** — captured: windows Windows 10.0.26200 x86_64 · bare-metal · 2026-12-03 · interactive user (elevated) · leg-hash 159074deb606

```
== action=notify
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=message_box
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=input
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=survey
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=set_dnd
status|error|do-not-disturb setting could not be stored
[result_status] UNDECLARED / UNKNOWN
[rc] 1

== action=survey_result
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=survey_cancel
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1
```

**macOS** — captured: macos macOS 27.2.1 arm64 · bare-metal · 2026-12-10 · euid 501 · leg-hash 159074deb606

```
== action=notify
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=message_box
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=input
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=survey
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=set_dnd
status|error|do-not-disturb setting could not be stored
[result_status] UNDECLARED / UNKNOWN
[rc] 1

== action=survey_result
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=survey_cancel
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1
```

**Linux** — captured: linux Ubuntu 26.04.1 LTS aarch64 · container · 2026-12-10 · euid 0 · leg-hash 159074deb606

```
== action=notify
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=message_box
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=input
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=survey
status|not_reachable
[result_status] UNAVAILABLE / PARTIAL / bridge:no_backend
[rc] 1

== action=set_dnd
status|error|do-not-disturb setting could not be stored
[result_status] UNDECLARED / UNKNOWN
[rc] 1

== action=survey_result
status|error|answer-later surveys are not available on this OS
[result_status] UNDECLARED / UNKNOWN
[rc] 1

== action=survey_cancel
status|error|answer-later surveys are not available on this OS
[result_status] UNDECLARED / UNKNOWN
[rc] 1
```
<!-- END GENERATED -->

## Caveats and known gaps

1. **No sample shows a real dialog.** All three captures run through the capture harness with zero parameters and no session bridge, so on every OS the four dialog actions answer `status|not_reachable` (provenance `bridge:no_backend`) because the harness has no bridge to hand them to. `response`, `cancelled`, `answer_0`, `question_count`, `dnd_duration_minutes`, `dnd_expires_at` and the `user`, `session`, `stream_id` and `trail` rows have no observed real value in this repo; see Data contract for what populates them.
2. **All three OSes have a bridge; answer-later surveys are Windows and macOS only.** On Linux `survey_result` and `survey_cancel` are `planned` and answer `status|error|answer-later surveys are not available on this OS`, and `answer_window_minutes` is refused. The macOS capture runs through the harness, which has no bridge, so it shows `bridge:no_backend`; on a real Mac the four dialog actions reach a user only through the helper and LaunchAgent the package installs, in a build that carries a signing identity (`docs/user-session-bridge.md` section 3.2). On macOS the panels taking mouse and keyboard input, VoiceOver and fast user switching have not been run on a real Mac by the author of the change that added the leg (section 15 of that guide lists the rows). On Linux the dialogs on a real X11 and Wayland desktop, a kernel below 6.5, a cgroup v1 or hybrid host, SELinux, `hidepid` without `CAP_SYS_PTRACE` and the helper's memory were not run (section 15 lists the rows); the start figures in `docs/user-session-bridge.md` come from containers, most with stand-in programs. A Linux text or choice dialog cannot tell a display it could not open from a decline.
3. **Honest status is a hard invariant, not a bug to "fix".** Every dialog leg treats a refused session, a missing task or helper, a non-zero exit, a runner failure or an unreachable GUI session as `not_reachable`, `unavailable` or `error`, never a fabricated button. An undelivered dialog must never report `response|ok`; do not reintroduce a catch-all "unrecognized output means ok" branch on any platform.
4. **The bridge's trust limits are accepted and are in its guide.** A process of the same user in the same session can connect to the helper's pipe first (on Linux, a process of that user in the helper's own systemd unit, which the user can arrange in their own manager), read the call and forge an answer for that user; the agent stamps `user|` and `session|` itself so the forgery is still attributed to that user's own account. Several users signed in at once, sign-out and sign-in, a reboot with a survey open and DPI scales other than the test host's are proved by unit tests only (`docs/user-session-bridge.md`, "Trust limits" and "What is proven").
5. **`executeRoles` differs per action.** `notify`, `set_dnd`, `survey_result` and `survey_cancel` allow `endpoint-operator`; `message_box`/`input`/`survey` are `endpoint-admin`-only. `survey_cancel` and `survey_result` need no approval, `survey_cancel` returns its rows only to a caller with `Forensics:Read`, and a server kill switch for `survey` stops new surveys but not pending ones, which `survey_cancel` withdraws. Do not assume one roles line covers every action of this plugin.

## Source and tests

<!-- BEGIN GENERATED: plugin-doc-gen source -->
- Plugin: `agents/plugins/interaction/src/interaction_form_linux.cpp` · `agents/plugins/interaction/src/interaction_form_mac.mm` · `agents/plugins/interaction/src/interaction_form_model.hpp` · `agents/plugins/interaction/src/interaction_form_run.hpp` · `agents/plugins/interaction/src/interaction_form_tools.hpp` · `agents/plugins/interaction/src/interaction_form_win.cpp` · `agents/plugins/interaction/src/interaction_parsers.hpp` · `agents/plugins/interaction/src/interaction_plugin.cpp`
- Definitions: `content/definitions/interaction.yaml`
- Capability rows: `server/core/src/capability_decls/plugin_action_catalogue_interaction.hpp`
- Tests: `tests/unit/test_interaction_form_model.cpp` · `tests/unit/test_interaction_form_tools.cpp` · `tests/unit/test_interaction_parsers.cpp`
- Privilege row: `docs/agent-privilege-model.md`
- Changelog: `changelog.d/2026-12-08-interaction-macos-user-session-bridge.added.md` · `changelog.d/3211-interaction-user-session-bridge.added.md` · `changelog.d/3211-interaction-user-session-bridge.changed.md` · `changelog.d/8730-interaction-linux-user-session-bridge.added.md` · `changelog.d/9345-interaction-set-dnd-one-value.fixed.md`
<!-- END GENERATED -->
