# The user-session bridge

How the agent daemon runs work in a signed-in user's session: the design as built, its trust limits,
and what a plugin author does to use it. Every later bridge change updates this file.

For a plain-English overview for operators, support staff and product owners (what the person sees,
what is stored and who can read it, what to check when it does not work), read
`docs/user-session-overview.md`. This guide is the place for the normative rules, the wire details
and the review checklist; every bridge change updates both pages, or says in its pull request why
not.

Status: the bridge core, the wire, the helper loop and the Windows and macOS backends are built. Linux
has no backend, so no plugin declares session work there and that leg does not use the bridge.
Decision record: `docs/adr/3003-user-session-helper.md`, the Update of 2026-11-28 (it names the
clauses this design supersedes). Bounded OS calls: `docs/adr/3008-bounded-os-calls-in-agent-core.md`.

## 1. What it is, and what it is not

The agent daemon runs outside every user's session (a Windows service in session 0, a daemon with no
login session elsewhere), so it cannot show a window to the person at the keyboard, read their login
keychain or ask their desktop a question. A plugin that needs that declares an action as a **session
action**. The daemon never runs a session action in its own process. It starts a short-lived
**helper** in each target user's session, sends the call over a private pipe, and treats everything
that comes back as untrusted data.

Three verbs make the whole vocabulary:

- **call** a flagged action, now, in the sessions that exist;
- **start** a flagged collector for each signed-in user, to gather an answer that may arrive later
  (a survey with an answer window);
- **cancel** a flagged collector.

What it is not:

- It is not a way to run a command as a user. Nothing a caller sends names a program. The helper runs
  code of a plugin the daemon loaded and hash-checked, entered only through an action that plugin
  declared.
- It is not a sandbox. Flagged code runs as the signed-in user with everything that user may do. The
  flag is a reviewed grant, recorded in the plugin's descriptor and reviewed in the change that adds
  it.
- It is not a privilege. The daemon takes no token, borrows no identity and impersonates nobody;
  Task Scheduler places the helper in the user's session.

## 2. Architecture

```
 agent daemon (session 0, system service)                  user session N (one per signed-in user)
 +----------------------------------------------+         +-----------------------------------+
 | plugin host                                  |         | yuzu-session-helper.exe           |
 |   route_execute()  <- the ONLY execute site  |         |   helper loop (session_helper)    |
 |     |  flagged on this OS?                   |  pipe   |   loads only the plugin files the |
 |     +-- no  -> plugin.execute() in process   | <=====> |   daemon lists (path + SHA-256)   |
 |     +-- yes -> SessionBridge                 |         |   runs flagged actions/collectors |
 |          call / defer / result / cancel      |         |   as the user; exits when idle    |
 |          stream owner thread + KV store      |         +-----------------------------------+
 |          SessionBackend (Windows backend)    |                   ^
 +----------------------------------------------+                   | started by Task Scheduler
        |  RunEx(session id, 1 arg)                                 | (installer-registered task
        +---------------------------------------------------------- +  YuzuSessionHelper)
```

| Piece | Where | Role |
|---|---|---|
| ABI 5 descriptor tables | `sdk/include/yuzu/plugin.h` | A plugin's session actions, collectors and storage keys. Appended after the ABI 4 fields, so the agent loads a plugin built against ABI 1-4 as it is. |
| Loader gate | `plugin_loader.cpp`, `session_bridge_route.hpp` | Reads the tables only when `abi_version >= 5`; rejects an invalid declaration (`invalid session declaration`); `load_listed` loads only named files, by hash. |
| Routing | `agent.cpp` `route_execute`, `session_bridge_route.hpp` `decide_route` | The one caller of a plugin's `execute`. Sends a flagged action to the bridge, never to the plugin. The mode (`daemon` or `helper`) is an argument, never process state. |
| Bridge | `session_bridge.{hpp,cpp}` | Fan-out call, survey creation, the stream owner thread, the store index, `survey_result` and `survey_cancel`, handle replay, the purge, shutdown. |
| Pure stream state | `session_stream_state.hpp` | The survey record, admission arithmetic, the one open-set rule, the reducer, backoff, purge plan, result rendering. No OS call, no clock. |
| Wire | `agents/shared/session_bridge_wire.hpp` | The frame codec, the helper-frame validators and the row canonicaliser, shared by both ends; fuzzed (`tests/fuzz/fuzz_session_bridge_wire.cpp`). |
| Helper loop | `session_helper.{hpp,cpp}` | Portable: serves one daemon over a channel, loads listed plugins, runs calls and collectors, idle exit. |
| Windows backend | `session_bridge_win.cpp`, `session_bridge_win_rules.hpp` | The pipe, the session lookup, the helper's end of the pipe. The rules are pure and tested on every OS. |
| Bounded OS calls | `win_account_sid.cpp`, `win_session_task.cpp` | Account-name to SID lookup and Task Scheduler calls, each on the ADR-3008 driver with its own slot and deadline. The session list is `read_wts_sessions`; the registry fallback is `read_hklm_values`. |
| Helper executable | `session_helper_win_main.cpp` | `yuzu-session-helper.exe`: a windowless stub over `yuzu_agent_core.dll`, per-monitor-v2 DPI aware. |
| macOS backend | `session_bridge_mac.mm`, `session_bridge_mac_rules.hpp`, `session_bridge_mac_state.hpp` | The XPC listener and channel, the start of the helper and its peer check (`.mm`, ARC); the pure rules and the channel state, tested on every OS. |
| macOS sessions and start | `mac_gui_sessions.{hpp,cpp}`, `mac_session_trigger.{hpp,cpp}` | The graphical sessions (one bounded SystemConfiguration read) and the `launchctl` start of the helper, each on the ADR-3008 driver with its own deadline. |
| macOS helper executable | `session_helper_mac_main.mm`, `session_helper_mac.plist` | `yuzu-session-helper`: owns NSApplication and its event loop on the main thread and the bridge loop on a thread of its own; the plist is embedded in the binary. |

The diagram shows the Windows layout; the macOS layout is in section 3. The daemon constructs the bridge
after plugins are loaded and stops it before plugins are shut down. With no backend (Linux) a flagged
action answers `status|not_reachable` with provenance `bridge:no_backend`.

## 3. How a helper is started and checked

### 3.1 Windows

**Registration.** The installer registers the scheduled task `YuzuSessionHelper` after the service
(`yuzu-agent --register-session-task`), and removes it on uninstall (`--unregister-session-task`; see
`docs/user-manual/server-admin.md`). The task is the reviewable artefact:

| Property | Value |
|---|---|
| Principal | group `Users` (`S-1-5-32-545`), group logon, least privilege |
| Triggers | none; started on demand only; hidden; parallel instances; no time limit |
| Action | `"<install dir>\bin\yuzu-session-helper.exe" $(Arg0)` |
| Security descriptor | `D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;<service SID>)`: SYSTEM and Administrators full control, the agent service's own SID read and execute, nobody else |

The service SID is derived from the service name by the operating system's naming rule for service
SIDs; it is a name derivation, not a protection. Registration and removal are bounded calls (30 s).

**One start.** For a target session the daemon:

1. creates a pipe `\\.\pipe\yuzu-sh-<32 random hex>` as the first and only instance, with remote
   clients refused; the daemon is the owner;
2. sets the pipe's access list to the daemon (full control) and the target user's SID, with the access
   mask `0x12008b` (`FILE_GENERIC_READ` plus `FILE_WRITE_DATA`) and no right to create an instance;
3. runs the task for the target session id with the pipe suffix as its one argument (`RunEx`, a
   bounded call, 10 s);
4. waits for the connection (10 s), then reads the connecting client's **session id from the pipe**
   and accepts it only if it equals the target session id; any other session id is refused by the
   backend (provenance `windows:wrong_session`) and the bridge counts that as `start_failed`. The
   bridge checks the same fact again on the channel it is handed, and only that check counts
   `wrong_session`;
5. sends `Hello` (the plugin files the helper may load, each with its SHA-256) and requires a
   `HelloAck` within 10 s. There is no protocol version on the wire: the daemon and the helper are one
   library, and the installer ends a live helper before it replaces files.

**The helper's checks.** `yuzu-session-helper.exe` takes the suffix as its only
argument, refuses anything else, and opens the pipe at **anonymous impersonation level**, so the
daemon can never act as the user through it. It proceeds only if the pipe's owner is LocalSystem or the
agent service's own SID and the server end of the pipe is in session 0.

**Which plugin files the helper loads.** Only the files in the daemon's `Hello`: the plugins the agent
itself loaded, each by the absolute path it loaded from (its `--plugin-dir`) and the SHA-256 it
hashed. The helper opens that same path as the signed-in user, requires an absolute path ending in
`.dll`, a regular file and a matching hash, and unloads a plugin that declares nothing for this OS or
whose `init()` fails. A plugin the helper did not load answers `bridge:plugin_not_loaded`. So the file
must sit where the agent loads it, be readable and executable by the signed-in user (the helper runs
with a Users-group token), and not change after the agent started. This guide specifies no ACL beyond
that.

**What is deliberately not used.** No `ImpersonateNamedPipeClient`, no `WTSQueryUserToken`, no
`CreateProcessAsUser`, no token of the user's ever held by the daemon, no process id, no executable
path or signature check of the peer. The agent therefore needs neither `SeImpersonatePrivilege` nor
`SeTcbPrivilege` for this.

### 3.2 macOS

```
 agent daemon (root, system domain)                     user session (gui/<uid>, one per signed-in user)
 +--------------------------------------+              +-----------------------------------------+
 | MacSessionBackend                    |  XPC (Mach   | yuzu-session-helper                     |
 |   listens on the Mach service        | <==========  |   main thread: NSApplication, [NSApp run]|
 |   com.yuzu.agent.session-bridge      |   service)   |   loop thread: helper loop              |
 |   code-signing requirement on peers  |              |   loads only the plugin files the       |
 |   start: launchctl kickstart -k      |              |   daemon lists (path + SHA-256)         |
 +--------------------------------------+              +-----------------------------------------+
        | launchctl kickstart -k gui/<uid>/com.yuzu.session-helper                 ^
        +-------------------------------- launchd starts the LaunchAgent --------+  the helper dials
```

**Why the helper dials.** No public call reaches another user's login session from a root daemon, so
the daemon cannot connect to a service the helper owns. The daemon listens on a Mach service it
registers in the system domain (its LaunchDaemon plist declares `com.yuzu.agent.session-bridge`),
asks launchd to start the helper in the user's session, and the helper dials the service: the same
shape as the Windows pipe and task. A system-domain process that dialled a service in a user's domain
by name got `Connection_invalid` in a stand-in measurement on one Mac; the helper dialling the system
service was accepted.

**What is installed.** The loose-lane package (the macOS package the release ships) puts the helper at
`/usr/local/bin/yuzu-session-helper` and its LaunchAgent at
`/Library/LaunchAgents/com.yuzu.session-helper.plist`, both root-owned and not writable by another
account. The plist holds four keys: `Label`, `ProgramArguments` (the helper, no argument),
`LimitLoadToSessionType` `Aqua` and `ThrottleInterval` `1`. It has no `RunAtLoad`, no `KeepAlive`, no
`MachServices`, no watch, queue or timer key and no socket: launchd loads the job in each graphical
session and never starts it; only the agent starts it. `ThrottleInterval` is what bounds a start that
replaces a running instance: 10.03 s under launchd's default interval and 1.04 s under 1 (stand-in
measurement, `kickstart -k`, ten runs each, the same whether the old process exits at once or ignores
its stop). The install and uninstall scripts treat both files like the agent's own (section 16).

**One start.** For a target session the daemon:

1. takes the uid from the session's account key (`uid:<decimal>`, section 4) and the code-signing
   requirement from the build option `macos_session_peer_identity` (below). With no usable
   requirement it answers `macos:peer_identity_unset` **before** it creates a listener or runs
   anything, so a build without an identity never opens XPC and never starts a process;
2. creates the listener once, on first use, with the requirement set before activation; an invalid
   listener marks the backend `macos:mach_service_unavailable` and logs the Mach service name. launchd
   binds a `MachServices` entry when the job is loaded, so a running agent cannot gain the name later:
   restart the agent under a LaunchDaemon definition that declares the service;
3. registers a wait slot for that uid, then runs `launchctl kickstart -k gui/<uid>/com.yuzu.session-helper`
   through the bounded argv runner (5 s for every `launchctl` run of one start together). When
   launchctl answers that the job is not loaded in that domain (exit 113, measured on kickstart in a
   stand-in: a user who signed in before the install, or a job that was booted out) it runs `launchctl bootstrap gui/<uid>
   /Library/LaunchAgents/com.yuzu.session-helper.plist` once and starts again; nothing is remembered
   between calls. Exit 112, launchctl's own code for a missing domain (`launchctl error 112` prints "Could not find
   specified domain"; a kickstart into a gui domain that does not exist was not run), is
   `macos:no_gui_session`; a plist missing at its fixed path
   (one `lstat`, before any `launchctl` run) is `macos:helper_not_installed`; a deadline is
   `macos:trigger:deadline_exceeded`; a bootstrap that failed and a second start that still found no
   job is `macos:bootstrap_failed`; anything else is `macos:trigger_failed`. A second start for a uid
   whose start is still waiting is `macos:start_in_progress`;
4. waits up to 10 s for the helper's first message (`macos:helper_connect_timeout` past it). XPC shows
   the listener a peer only when its first message arrives, so the helper's first message is a
   **knock**: a dictionary with no key. The accept handler reads the peer's effective user id and
   audit session id from the public getters and hands the connection to the wait slot of that uid; a
   different audit session id is delivered and refused by the portable check (`bridge:wrong_session`);
   a peer no slot expects is dropped with one warning line;
5. sends `Hello` and requires a `HelloAck`, as on Windows.

**Why a start replaces a running instance (`-k`).** A launchd job is one instance. The bridge asks for
a start only when it holds no live channel to that session, and does so at once after an idle helper
said goodbye, while the process that said it may still be exiting. A plain `kickstart` of a running
job starts nothing: no helper would dial and the call would end `not_reachable`. With `-k` launchd
ends that instance and starts one that dials. An instance the daemon holds no channel to serves
nobody, so ending it costs no call.

**The frames.** One XPC message carries one whole wire frame as one data value under one key; the one
shared decoder reads it and no field of the message is read any other way (one fuzz target). A frame
is sent with a reply expected, and the receiver answers with an empty reply once the frame is in its
bounded inbox (two frames), waiting for room first, for at most 10 s: an inbox that stays full that long
means the reader is wedged, and the channel is closed. `send` answers ok on that reply, closed on an error
reply and timeout at the caller's deadline; one frame per direction is unacknowledged at a time, so a
peer that stops reading costs its sender one frame and its deadline and never an unbounded queue in the
XPC library. A reply that is neither empty nor an error, and a message of any other shape, closes the
channel. Frames sent before a peer went away are read before the channel reports closed.

**The peer check.** The listener carries a code-signing requirement and refuses every connection whose
code does not meet it; the operating system decides, never a process id (`xpc_connection_get_pid` and
`audit_token_to_pid` are forbidden under `agents/` by the route gate). The requirement comes from the
build option `macos_session_peer_identity`:

| Option value | Requirement | Use |
|---|---|---|
| empty (the default) | none: every helper is refused (`macos:peer_identity_unset`) | a build with no signing identity |
| ten upper-case letters or digits (a Team ID) | `anchor apple generic and identifier "com.yuzu.session-helper"` and the Developer ID Application certificate chain markers and `certificate leaf[subject.OU]` equal to the Team ID | a release |
| the lower-case word `adhoc` | `identifier "com.yuzu.session-helper"` | a development build only; a test pins that no workflow, script or packaging file passes it and that the option's default stays empty |

`release.yml` passes the notarization Team ID as the option, signs the helper under its identifier
(`codesign --identifier com.yuzu.session-helper`: the linker's default identifier is the file name and
does not bind the embedded Info.plist) and proves the signed file against the same requirement with
`codesign --verify -R`; the route gate pins that the two requirement texts are one. A build whose
signing secrets are absent carries no Team ID, so its agent refuses every helper and the four
interaction actions answer `not_reachable` (`macos:peer_identity_unset`) on macOS.

**The helper's checks.** `yuzu-session-helper` takes no argument and refuses any (exit 2). It does not
check the daemon's signature: only root can register the name in the system domain. The helper holds a
connection to the daemon and nothing else; when the daemon goes away or the helper is idle it exits.

**Which plugin files the helper loads.** As on Windows, only the files in the daemon's `Hello`, by
the absolute path the agent loaded from and the SHA-256 it hashed. The load goes through the descriptor
the hash was taken from (`/dev/fd/<n>`, which opens the held inode even if the path was renamed over
another file in the meantime), makes no fallback to the path in the loader (when the held file is not a loadable image, dyld itself retries the descriptor's own path), and passes `RTLD_NODELETE`, so
a plugin the helper loaded is never unmapped: a block the plugin queued to the main thread, or an
AppKit object it owns, can run after the plugin's shutdown call without running unmapped code. The
helper does not look a symbol up by address after a close.

**What is deliberately not used.** No process id, no audit-token getter, no private launchd or XPC
interface, no impersonation and no user token held by the daemon.

**Linux.** Linux declares no session work. It gets its own backend on this seam in a later change (a
different start and a different peer check; the premise in ADR-3003 about `/run/user/<uid>` is
restated there). On Linux a plugin's own leg runs in the agent daemon.

## 4. Which sessions a call reaches

Three bounded reads, none of them blocking the daemon without a deadline of its own:

| Source | What it proves | What it does not |
|---|---|---|
| Terminal Services session list (`read_wts_sessions`, 5 s) | Which sessions exist, which are active, and which `DOMAIN\name` is signed in. | Carries no SID. |
| Account lookup (`read_account_sids`, 5 s, up to 64 names) | That the name resolves to this SID (user accounts only) right now. May reach a domain controller. | That the person at the keyboard is that account's owner; only the name the session list gave it is looked up, never operator input. |
| Registry `SessionData` (`read_hklm_values`, 5 s) under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\SessionData\<session id>` (`LoggedOnUserSID`, `LoggedOnSAMUser`) | A SID and account name per session. | Any session state; it is undocumented by the vendor and used only as a fallback. |

Order of use:

1. With a usable session list (completed, enumerated, not cut at its cap), every **active** session
   that has a user is a target and none is dropped. Its SID is the account lookup's answer for that
   name; failing that, the SID of the registry row that names the **same account** (compared without
   regard to ASCII case); failing that, the target stays in the list with **no SID**.
2. A target with no SID is reported `status|not_reachable`, provenance `bridge:sid_unresolved`, in a
   call, and stays a **pending member** of a survey until it is identified or the window ends. It is
   never left out: a signed-in user who cannot be identified is a visible gap, not a silent omission.
   No helper is started for it (there is no SID for the pipe's access list).
3. A list cut at its cap answers `status|error|too many sessions (limit 32)` whatever `session_user`
   says; so does a call or survey not addressed to one account when more than 32 sessions are active.
   Nothing is started.
4. Without a usable list the registry is the only source and carries no session state, so its rows are
   used only when the read shows the **whole** list (no child unreadable, not cut). Anything else is
   unavailable and nothing is started (`not_reachable`, fail closed).
5. Registry text is checked before use: a SID must be `S-1-` and decimal groups (at most 184 bytes), so
   that text read from the registry cannot add an access-control entry of its own to a pipe.

A user signed in in two sessions is asked in one session only for a survey (the lowest session id).
A call reaches every active session.

**macOS.** One bounded read, `read_gui_sessions` (5 s, ADR-3008), copies the SystemConfiguration
dynamic-store value `State:/Users/ConsoleUser` and its `SessionInfo` array: per row the user id, the <!-- personal-data-ok: a SystemConfiguration key name, not a home path -->
audit session id, the short account name, and whether the session is on the console and the login is
done. A row that is missing a key or has a key of the wrong type, an account name in **any** row that is
empty, over 256 bytes or not printable text (whether or not that session is on the console), a read
that did not complete and an array over 256 rows each make the list **unknown**, never an empty list;
an unknown list reaches nobody (`not_reachable`, fail closed). From a usable list:

1. a session is a **target** only when it is on the console, its login is done and its user id is not
   0. The login window, a session in the background under fast user switching and root are not
   targets, so one signed-in console user is the one target;
2. the bridge's **session id** is the audit session id, and the account's identity in portable code is
   one string, the account key `uid:<decimal>` (the stored survey record keeps its JSON key `user_sid`;
   its value on macOS is the account key). `session_user` is the short account name, compared without
   regard to ASCII case, and reaches no other key. The `user|` row of a stored result is the short
   name and the `session|` row the audit session id;
3. a user id seen in two audit sessions is one survey member, asked once;
4. more than 32 on-console rows answer `status|error|too many sessions (limit 32)`, as on Windows.

The five-minute relist that starts a waiting survey member is the only way a user who signs in later
is reached: there is no session-change notification on macOS, so a survey for a user who is not signed
in at the send time is shown at the next relist, at most five minutes after the user signs in.

## 5. Calls

A call is a flagged action run now, with no `answer_window_minutes`.

- **Parameters.** `session_user` (the account, as the device names it, usually `DOMAIN\name`,
  compared without regard to ASCII case) limits the call to that account; an account that is not
  signed in answers `status|not_reachable`. Both `session_user` and `answer_window_minutes` belong to
  the host: the plugin never receives them.
- **One deadline.** The daemon takes `until = now + the action's deadline_seconds` (0 means 120; at
  most 3600) once. Every phase is bounded by it: the session list, the per-session lock, starting the
  helper, the session check, `Hello`, `HelloAck`, sending the call and waiting for the result. A phase
  that runs out **before** the helper is authenticated closes the channel and makes that target
  `not_reachable` (provenance `bridge:<phase>_timeout`); after the call is sent it is `status|timeout`
  and the helper is told to cancel. The time left is passed to the plugin as
  `yuzu_ctx_time_left_ms()` (see section 8).
- **At most 4 calls at once per helper**; a fifth answers `status|busy`. A helper that exits idle
  between the daemon's decision and the send is retried once on a fresh helper inside the same
  deadline; a helper that closes without a goodbye is not retried.
- **A stream that ends.** When the command stream goes away (a reconnect, or the agent stopping) the
  daemon releases every call still waiting on a helper: each answers `status|timeout` with
  provenance `bridge:released` and its helper is told to stop (Cancel, then the stop grace). The
  answer has no stream to go to, and the command pool waits for these calls before it can be
  rebuilt. A call that begins afterwards is not affected.
- **Output.** For each target the daemon writes `user|<account>` and `session|<id>` itself, then the
  helper's rows after they have been reduced to the row form the server reads (section 7). A target
  that did not run says `status|not_reachable`, `status|busy`, `status|timeout` or
  `status|error|<text>`.
- **Aggregate typed result.** One target: its status, completeness and provenance pass through.
  Several: `rc` is 0 only when every target returned 0; all unreachable is `UNAVAILABLE`; one shared
  pair stands; only `OK` or `UNDECLARED` with nothing partial is `UNDECLARED` (and `FULL` only when
  every target said `FULL`); anything else is `CONSTRAINED` + `PARTIAL` with provenance
  `bridge:mixed`. Lost output is never `OK`: a truncated result, or a line the daemon dropped, raises
  the target to `CONSTRAINED` + `PARTIAL` (a reported `UNAVAILABLE` or `PERMISSION_DENIED` stands).
  Every adverse flag survives the merge.
- **Why a target was not reached: the provenance.** Each not-reached target carries a token, and the
  aggregate keeps it when every target says the same. The server shows only the row
  (`status|not_reachable`): the token is in the agent's log, in the line
  `Command <id> finished (... provenance=<token>)`, which `device.agent_logging.get_log` returns.
  Carrying it to the server is not built.

  | Group | Tokens |
  |---|---|
  | Nothing to reach | `bridge:no_backend` (no backend on this OS; also the bridge did not start, or has stopped, on an OS that has one: the agent log says why, in a line `session bridge not started: ...`), `bridge:no_session`, `bridge:sessions_unavailable`, `bridge:list_timeout`, `bridge:too_many_sessions`, `bridge:sid_unresolved` |
  | Starting the helper | `windows:no_user_sid`, `windows:pipe_setup_failed`, `windows:start_timeout`, `windows:session_task:<deadline_exceeded, call_in_progress or abandoned_call_pending>`, `windows:session_task_missing` (the task is not registered), `windows:session_task_run_failed:<hresult>`, `windows:helper_connect_timeout`, `windows:wrong_session`, `bridge:start_timeout`, `bridge:lock_timeout`, `bridge:peer_timeout`, `bridge:wrong_session`, `bridge:hello_refused`, `bridge:hello_failed`, `bridge:hello_timeout`, `bridge:hello_ack_timeout`, `bridge:plugin_not_loaded` (the helper did not load the plugin the call is for: the plugin file is unreadable by the user, changed since the agent started, or blocked) |
  | Starting the helper (macOS) | `macos:peer_identity_unset` (the build carries no usable signing identity), `macos:mach_service_unavailable` (the Mach service cannot be listened on), `macos:no_gui_session`, `macos:helper_not_installed`, `macos:bootstrap_failed`, `macos:trigger:deadline_exceeded`, `macos:trigger_failed`, `macos:helper_connect_timeout`, `macos:start_in_progress`, `macos:no_user_key` (the session's account key is not `uid:<decimal>`); the set is closed and a test pins it. The `bridge:` start and hello tokens above apply too. |
  | During the call | `bridge:send_timeout`, `bridge:call_timeout`, `bridge:released` (the command stream ended while the call waited), `bridge:channel_closed`, `bridge:helper_idle_exit`, `bridge:busy`, `bridge:store_unavailable` (the agent's store could not be read for the call), `bridge:bad_request`, `bridge:not_a_session_action`, `bridge:stopped`, `bridge:plugin_exception` (the plugin threw inside the helper: `status|error|plugin threw exception`), `bridge:error` |
  | The merged answer | `bridge:mixed`, `bridge:output_dropped` |
  | Surveys | `bridge:store_full`, `bridge:capacity_deferred`, `bridge:answer_held` (the store has not yet taken the survey's answer, so it is held in memory), `bridge:store_reset` (the agent's store was moved aside at this start, so a read that finds no survey cannot tell it from one that went with the old store), `bridge:rows_limited`, `bridge:bad_route` |

- **No answer reaches the dedup store.** Bridge output leaves only through the command's output rows;
  nothing is put on the terminal frame, so the command dedup store never holds an answer.

## 6. Streams: answer-later surveys

A session action that names a `deferred_collector`, called with `answer_window_minutes` (digits only,
1 to 1440), creates a **stream** instead of asking now.

**Creating one.** The daemon lists the sessions, decides the **audience once, at send time** (one
member per signed-in user, keyed by SID, or by account when no SID is known; or the single
`session_user`, kept even when that user is signed out), builds one record and writes it to the agent's
KV store in one `set()` before anything is shown. Only then does it answer, at once, with the handle:

```
status|pending
stream_id|<32 lower-hex characters>
expires_at|<epoch seconds>
user|CORP\jsmith            (one row per member)
```

A user who signs in after the survey was sent is not asked. A device with nobody to ask answers
`status|not_reachable`; more than 32 members is `status|error|too many sessions (limit 32)`.

**Collecting.** For each member with an active session the daemon starts the collector in a helper in
that session. The collector shows the form, emits rows and returns a code (section 12). A member ends
in exactly one of these outcomes:

| Outcome | Meaning |
|---|---|
| `answered` | The user submitted. The rows are the member's answers. |
| `suppressed` | Do-not-disturb was on, or the form was refused as invalid; nothing was shown and the daemon does not ask again. |
| `declined` | The user closed or cancelled the form. Final; it is not shown again. |
| `cancelled` | The survey was withdrawn with `survey_cancel` while the member was pending. |
| `expired` | Not stored: the member was still pending when the window ended. Reported as `status|expired`. |

**Re-showing.** Until the window ends the daemon asks again after anything that lost the form: a
helper crash, the helper's idle exit, the agent restarting, a reboot, a sign-out and sign-in, an
unlock (the service's session-change notification wakes the bridge at once; otherwise it looks again
every 300 s). A run that did not end in an answer discards its rows, records a gap and waits its
backoff: 5, 15, 45, 135, then 300 s. The collector's return code `RETRY` means the same. A run that
ignores a stop for 10 s has its channel closed by the daemon, or up to one helper start (15 s) later
when the bridge thread is busy starting a helper for another survey; the helper exits on the closed
pipe, and **every other form that helper was showing is shown again** by a new helper (they end as a
disconnect, not as an answer).

**A session that cannot start a helper.** A start that finds the session's helper unusable (the
task or the helper file blocked, a helper that never connects) costs one attempt in that pass: the
session's other pending surveys fail without a second attempt and wait their own backoff, so one dead
session does not keep the bridge thread for one start per survey.

**Delivery trail.** Each member's record carries a trail written **before** a form is shown:
`shown`, `re_shown` (once any earlier one was), and `closed <reason>` (`answered`, `suppressed`,
`declined`, `cancelled`, `retry`, `disconnect`, `window_end`). A member holds at most 16 entries; at
the cap the second entry is folded into a count (`trail|elided <n>`), so the first time a form was
shown is never lost and the loss is never silent.

**Reading a survey: `survey_result`.** The agent core answers it from its store, by exactly one of:

- `stream_id`: the handle the survey call returned; one per device;
- `survey_command_id`: the command id of the survey's dispatch. The server mints one command id per
  dispatch, so a single read of one command id reaches every device the survey went to. A caller
  without `Forensics:Read` cannot see stream ids at all, which is why this selector exists.

```
stream_id|<id>
state|pending | complete | expired | cancelled
expires_at|<epoch seconds>
user|CORP\jsmith
status|answered | pending | suppressed | declined | cancelled | expired
<the member's answer rows>
gap|<from>/<to> <reason>           (a row the agent could not keep: row_limit, row_dropped, retry, disconnect, start_failed)
trail|shown 2026-11-28T09:00:00Z
trail|closed answered 2026-11-28T09:04:12Z
```

The first `status|` row after a `user|` row is the agent's own statement of that member's outcome.
The rows after it are the collector's, and may include the plugin's own `status|` rows (for example
`status|suppressed|do not disturb is active`): `status` is not a reserved key, because the plugin
uses it for its own output. A helper cannot open a member block or name another user, since `user`
and `session` are reserved, so it can only speak about its own member.

A device that holds no such survey answers `state|not_found` with `rc` 0, so a fleet read is not a
wall of failures. After a start at which the agent moved its store aside (section 9) the answer keeps
those rows but is `CONSTRAINED` + `PARTIAL` with provenance `bridge:store_reset`: the device cannot
tell a survey it never held from one that went with the old store. The marker lasts until the agent
next restarts, after which the read is plain `not_found`; the agent's log and the moved-aside file
are the lasting record. A survey waiting for room (section 9) reads `pending` with `CONSTRAINED` +
`PARTIAL` and provenance `bridge:capacity_deferred`. A survey whose answer the store has not yet
taken (an outcome held in memory, written again on the backoff schedule) keeps its rows and state
but reads `CONSTRAINED` + `PARTIAL` with `bridge:answer_held`, until the answer is stored. A survey
that lost rows to the row limit reads `CONSTRAINED` + `PARTIAL` with `bridge:rows_limited`.

**Cancel: `survey_cancel`.** Selected the same way. Every pending member becomes `cancelled`, the
record's `cancelled_at` is set, live collectors are told to stop, and their forms close within the
10 s stop grace. It answers `stream_id`, `state` and `cancelled_members|<n>`. The `state` row is the
survey after the call: `cancelled` when this call withdrew it, otherwise the survey's own state
(`complete`, `expired` or `cancelled`) with `cancelled_members|0`. That includes a survey whose last
answer was held in memory: this call stores it, and the survey then reads `complete`. A cancel of a
survey the device does not hold answers `state|not_found` like a read does, and after a store reset it
also carries `bridge:store_reset` (`CONSTRAINED` + `PARTIAL`): it cannot tell a survey it never held from one that went
with the old store.

- **Answers already collected are kept** until the 30-day purge. Cancel withdraws the question; it
  does not delete what was answered. That includes an answer the store has not taken yet: it is kept
  in memory and written again on the backoff schedule, a cancel stores it in the same write as the
  cancellation, and a clean stop of the agent tries once more to store it. It is lost only to a crash
  or to a store that is still failing at the stop.
- **A late answer is dropped.** An answer that arrives after the cancel was stored is discarded and
  counted (`row_dropped`).
- A second cancel, or a cancel of a survey that is complete or past its window, changes nothing and
  reports `cancelled_members|0`.
- The store write is one `set()`: if it fails, memory is unchanged and the collectors keep running,
  and the call reports the store as unavailable.

**Handle recovery.** The survey command holds a claim in the agent's command dedup store
(`docs/command-dedup.md`). If the agent stops after the record was written but before the claim was
resolved, the start-up pass resolves the claim from the durable record (it records the same
handle-rows success a normal answer would have) and counts `claim_resolved`; a failed recovery write
is retried on the backoff schedule until it is stored. A duplicate delivery of the same command id
re-sends the handle rows (`stream_id`, `expires_at`, the `user|` rows) instead of creating a second
survey.

## 7. What the daemon does with the helper's data

The helper is a process of the signed-in user. Everything it sends is untrusted.

- **Frames.** A frame is a 4-byte little-endian length (at most 1 MiB, checked before any buffer is
  made), a type, an id and fields. The decoder rejects short or over-long frames, unknown types, a
  wrong field count, trailing bytes, a NUL in an identifier and identifiers outside `[A-Za-z0-9_]`.
  A channel that has had more than 256 rejected or unknown frames is closed. `Hello` is accepted once, as the first frame, from
  the daemon; the helper treats a second one as a protocol error.
- **Typed results are clamped.** A status outside the known set becomes `UNDECLARED`; a completeness
  outside it `UNKNOWN`; a collector code other than done, suppressed or declined means `RETRY`.
- **Rows are reduced to the server's row form before any check.** Each line is UTF-8 scrubbed, split
  on LF, stripped of every byte below 0x20 and 0x7F, and its key is read exactly as the server's own
  row parser reads it (the text up to the first `|` not preceded by a backslash). A line whose key is
  not non-empty printable ASCII, or whose lower-cased key is **daemon-reserved**, is dropped and
  counted. The reserved keys are `user`, `session`, `stream_id`, `state`, `expires_at`, `gap` and
  `trail`: the daemon writes those rows itself, so a helper can never forge who answered, in which
  session, or what the record says.
- **Budgets are enforced again by the daemon**, whatever the helper claims: a call's captured output
  is at most 960 KiB (a frame's result field is that plus room for the truncation sentinel); a
  collector run is at most 64 rows, 4,096 bytes a row and 32,768 bytes a run. A row over a budget is
  refused (`yuzu_stream_emit` returns non-zero) and recorded as a `row_limit` gap, which makes the
  result partial. A frame that reduces to no line at all (empty, or control bytes only) still takes
  one of the 64 rows, so a helper cannot send them without limit; past the budget each is refused
  and counts toward the 256 rejected frames the channel allows; one more closes it.
- **A row the sanitiser drops from a stream run** is stored as a `row_dropped` gap and makes the
  result `CONSTRAINED` + `PARTIAL`; it is never silently absent.
- **What the helper is given.** Parameters (at most 64), the values of the plugin's declared storage
  keys (at most 16, each at most 4 KiB), the time left, and the plugin names and hashes. No secret of
  the agent's, no config (`get_config` answers null in a helper), no trigger engine.

## 8. Native forms (the `interaction` plugin)

### 8.1 Windows

`message_box`, `input` and `survey` are one native window, drawn by the helper in the user's session on
the user's desktop; there is no PowerShell and no subprocess. `notify` is a tray balloon from the same
process.

- **Appearance.** Standard themed controls (the helper carries a manifest for them) in system colours,
  always on top (`WS_EX_TOPMOST`) and shown without taking the keyboard (`SWP_NOACTIVATE`), with the
  taskbar button flashed three times. It never takes focus, so a keystroke meant for another program
  cannot submit it. The helper is per-monitor-v2 DPI aware; the layout is a pure function of the DPI and
  is redone on `WM_DPICHANGED`. A form taller than the work area scrolls, with the buttons fixed below.
- **Keyboard.** Tab order, Enter for the default button, Esc for Cancel, Space on a check box; every
  label precedes its control.
- **Ending.** OK (or Yes/No) answers. Cancel, Esc or the close box is **declined** (in a call, `cancelled|true`
  for `input` and `survey`; a message box with Cancel answers `response|cancel`). Closing an OK-only
  message box answers `response|ok`, as the Windows message box does; only a box with Cancel answers
  `response|cancel`. A yes/no message box has no close item and ignores a close request. A form that reaches its time answers
  `status|unavailable|dialog timed out`; the user signing out closes it (`session ended`); the daemon's
  cancel (a survey's window ending, `survey_cancel`, the agent stopping) closes it within seconds.
  An `input` answered with OK and no text answers an empty `response|` row (it is not a cancel).
- **Time.** A form stays up for the fixed time of its kind (message box 270 s, input 120 s, survey
  600 s, balloon 5 s) or the call's **time left less 5 s**, whichever is shorter, so the answer can
  still be returned; a form that would stay up under 2 s is not shown. A slow start therefore shortens
  the time on screen. The wait is one `MsgWaitForMultipleObjectsEx` with that timeout: no timers and no
  polling. A survey collector's time is its window plus a 30 s backstop.
- **Limits.** 20 questions per survey; 32 choices per question, each at most 255 UTF-16 units; a text
  answer at most 500 units, an input answer or default at most 1,024. A form past a limit is refused
  with `status|error|<limit>` and nothing is shown. The limits are asserted at compile time to fit the
  per-run row budget (a full survey always fits).
- **Do-not-disturb.** `set_dnd` writes a flag in the agent's store. The helper reads it **on every
  call** through the storage mirror, so a toggle made in the daemon is seen by a helper that is
  already running. With it on, `notify` and `survey` answer `status|suppressed`; a windowed survey
  records `suppressed` and does not ask again.
- **A two-session user** is asked in one session only for a survey (the lowest id); a call reaches
  every session.

### 8.2 macOS

`message_box`, `input` and `survey` are one native AppKit panel (`NSPanel`), drawn by the helper in the
console user's session from the same pure form model as Windows (validation, layout, identifiers,
default button, answer cleaning, outcomes, waits and limits are one copy). `notify` is a transient
panel from the same process. There is no `osascript` and no subprocess in any of them.

- **Event loop.** The helper's main thread runs `[NSApp run]` with the accessory activation policy
  (no Dock icon, no menu bar). A bare CoreFoundation run loop services the main queue but dispatches no
  mouse or keyboard event to a panel (stand-in measurement: an event posted to the application
  reached `-sendEvent:` under `[NSApp run]` and never under a bare `CFRunLoopRun`), so the forms take
  input only under `[NSApp run]`. The bridge loop runs on a thread of its own; the plugin queues
  every AppKit call to the main queue and pumps nothing. AppKit links into the helper executable only.
  When the loop ends, it stops the application from the main queue (`[NSApp stop:]` plus a posted event,
  which returned `[NSApp run]` in 9.9 ms at worst over 20 runs) and waits 5 s for the main thread's
  acknowledgement; past that the process ends itself.
- **Appearance.** A titled, non-activating, floating panel in system colours, centred, shown without
  taking the keyboard from the active application; several may be open at once. The layout is the
  model's at 96 dpi in a flipped document view inside a scroll view (a form taller than the screen
  scrolls, with the buttons below). Controls are text fields, check boxes and pop-up lists.
- **Keyboard.** Tab reaches the buttons as the user's keyboard-navigation setting allows; Return is the
  default button and Esc always declines (the key-equivalent of Cancel). Each label precedes its
  control in the order a screen reader reads.
- **Ending.** As on Windows, the model decides what each ending answers: a button answers; Cancel, Esc
  or the close box is **declined**; a yes/no message box has no close item; a form that reaches its time
  answers `status|unavailable|dialog timed out`; the daemon's cancel closes it. One `FormRun` per call
  ties the worker, the queued main-queue blocks and the panel: the first ending wins, a block that runs
  after the worker has returned still owns it, and one close block takes the panel down (the worker waits
  for it 5 s).
- **Time, limits, do-not-disturb.** The same as section 8.1: the fixed time of the kind or the call's
  time left less 5 s, 20 questions, 32 choices, answer and default limits, and `set_dnd` read on every
  call. Title, message and prompt text are bounded in the shared model (a title at most 256 UTF-16
  units, a message or prompt at most 4,096), so a longer text is refused with `status|error|<limit>` on
  both operating systems.
- **Notify.** A borderless non-activating panel in the corner of the screen that takes no click and no
  key and goes when its hold (5 s, or the call's time left) ends. It is not a Notification Center
  banner: a plain Mach-O has no bundle to register one. The panel does not change with the
  notification's level.
- **Two ways it can answer `not_reachable` on macOS besides nobody being signed in on the console:** the
  package did not install the helper and its LaunchAgent (`macos:helper_not_installed`), or the build
  carries no signing identity (`macos:peer_identity_unset`, section 3.2).

## 9. Storage, capacity and retention

**Where a survey lives.** In the agent's `kv_store.db`, namespace `__bridge__` (reserved: no plugin may
use the name), one row per survey at key `stream/<id>`, value one JSON record: the request's
parameters (the survey's title and questions as sent, at most 16 KiB), the audience (account and SID
per member), each member's state, answer rows, gaps and delivery trail. The purge's clock reading is
the row `retention` in the same namespace.

**Caps.** At most **16 surveys open** (a live or pending collector), **500 kept** and **32 MiB** of
records in all. The caps **refuse and never evict**: a survey that does not fit is refused with its
limit named (`too many pending surveys (limit 16)`, `survey store full (limit 500 surveys)`,
`survey store full (limit 32 MiB)`) and nothing unread is deleted to make room. While any stored
survey is waiting for room, a new one is refused with the limit that held that one back, so an older
survey goes first. A record is at most about 2.2 MiB (a first serialisation of 64 KiB plus 32 members
at their worst growth).

**Admission is exact.** Closed records count their stored bytes; an open record reserves the worst-case
growth of its pending members; a survey is admitted only if the count, the reserved bytes and the open
count all stay inside the caps. One pure function (`select_open`) chooses the open set at start-up, at
every reconcile and before every admission, so a survey that a clock correction brings back is opened
only inside the same limits and otherwise **waits**, unshown and pending, until room frees
(`reopen_deferred`).

**What is refused, and what it says.** A refusal is `status|error|<text>` with `rc` 1 and `CONSTRAINED` +
`PARTIAL`; nothing is started or stored.

| Request | Limit | Text (provenance) |
|---|---|---|
| `answer_window_minutes` | digits only, 1 to 1440 | `answer_window_minutes must be a whole number of minutes from 1 to 1440` (`bridge:bad_request`) |
| `answer_window_minutes` on an action with no collector | none allowed | `answer_window_minutes is not accepted by this action` (`bridge:bad_request`) |
| The survey's parameters | 16 KiB of key and value bytes, at most 64 parameters; and a first record of at most 64 KiB | `the parameters are over the 16 KiB limit`, `the survey is over the 64 KiB limit` (`bridge:bad_request`) |
| Who is asked | at most 32 members, 32 sessions | `too many sessions (limit 32)` (`bridge:too_many_sessions`) |
| Surveys open on the device | 16 | `too many pending surveys (limit 16)` (`bridge:store_full`) |
| Surveys kept | 500 | `survey store full (limit 500 surveys)` (`bridge:store_full`) |
| Bytes of records | 32 MiB, counting each open survey's worst growth | `survey store full (limit 32 MiB)` (`bridge:store_full`) |
| A selector | exactly one of `stream_id` (32 lower-case hex digits) and `survey_command_id` (printable ASCII, at most 256 bytes) | `give stream_id or survey_command_id` (`bridge:bad_request`) |
| One collector run | 64 rows, 4,096 bytes a row, 32,768 bytes a run | not refused as a request: the row is refused to the plugin, a `row_limit` gap is stored and the result is partial |
| One call's output | 960 KiB | the target's result is `CONSTRAINED` + `PARTIAL` (`bridge:output_dropped`) |
| Calls on one helper | 4 at once | `status|busy` (`bridge:busy`) |

**Memory and disk.** The daemon never holds all records. It keeps an **index** (at most 500 small
entries) and a full record only for an open survey (at most 16). A read loads one record by primary
key; nothing scans values. At start-up it lists keys and sizes, then reads each record once, keeping
only its index entry (one record in memory at a time, the worst case 32 MiB read once per start, on
the bridge thread). Each KV call holds the store's one mutex for one record; the largest single write
is about 2.2 MiB at `synchronous=FULL`. The file can grow by up to 32 MiB plus the write-ahead log
and **does not shrink** after a purge: freed pages are reused and the agent never runs `VACUUM`. A
purged record is removed from the store, but its bytes can remain in the file's free pages and the
write-ahead log until SQLite reuses them; the agent does not overwrite them (it sets no
`secure_delete`). The same file already carries the Guardian journal at a 32 MiB / 1,000-row ceiling.

**Retention: 30 days after the window ends.** A survey becomes eligible for deletion when
`expires_at + 30 days` has passed, whether it was answered, cancelled or left to expire.
**Expiry is derived**, from `expires_at` and the clock, and is never stored: nothing is deleted or
rewritten because the window ended, and a clock that comes back restores a record. Only the purge
deletes.

**The clock guard** (`docs/clock-guarded-retention.md`, all seven parts; the per-store reasoning is in
that doc's adoption register). One pass runs hourly of steady time while records exist:

1. It reads the persisted reading (`retention`) and the clock, and derives the facts: does the pass
   expire anything (`has_expired`); would it expire **every** datable record (`would_wipe`, counting
   only records whose eligibility date is within 32 days; a record dated further ahead is excluded as
   implausible); did the clock move by at least 24 hours since the stored reading (`big_step`); is the
   stored reading negative or ahead of now (`prev_unusable`); is there no stored reading
   (`no_anchor`, which **declines**: a missing anchor is never taken for a good clock).
2. Any anomaly **deletes nothing**: it writes the facts and the reading, counts `purge_declined` and
   logs a warning. A **second pass that finds the very same facts goes ahead**; a different anomaly is
   declined again.
3. A clean pass writes the new reading **first**, and only once that is stored deletes at most **16**
   surveys, oldest window first. A survey with a live collector, or an answer the store has not yet
   taken, is left out of the pass whatever the clock says, and a later pass finds it again. A pass
   that removed surveys logs how many and their ids (no answers, no account names).

What a clock that stays wrong still does: ahead of real time, it declines once and then, on the
identical repeat, deletes up to 16 surveys an hour, oldest first, before their 30 days are really up.
The guard limits the rate and leaves a warning and a counter; it cannot tell a permanently wrong clock
from a right one. Read `survey_result` before the answers matter. Behind real time nothing is
eligible, so nothing is deleted, windows last longer and a restored record can be shown again. A
record that cannot be parsed is kept, never opened and counted; the purge dates it from whatever
`expires_at` can be salvaged.

**Where answers are, and are not.**

| Place | Holds |
|---|---|
| The device: `kv_store.db`, `__bridge__` | The survey record described above: questions as sent, the account and SID of each member, every answer, the trail. 30 days after the window. |
| The server: the response store | The rows a call or `survey_result` returned, like any result, **in the Forensics read tier** (section 10), for the response retention. Answers of a windowed survey reach it only when `survey_result` is read. |
| Not: the command dedup store | Only the terminal frame (status, exit code, a short text); never an answer. |
| Not: the live output bus | The bus emits nothing for these frames. |
| Not: logs above debug, metrics labels, the heartbeat, daily sync | Answers and account names are never logged above debug; the bridge counter's only label is the fixed `event` set. |

**Who can read the device store.** The endpoint's file permissions decide. The Forensics read tier
(section 10) is a server control and does not govern `kv_store.db`: a local read of the file needs no
`Forensics:Read` and writes no `response.forensics.read` row. The bridge does not encrypt its records.
The protection belongs to the agent's key-value store, not to the bridge, and is Windows only (no
other OS has a bridge backend):

- `kv_store.db` and its `-wal`, `-shm` and `-journal` files carry a protected DACL (SYSTEM,
  Administrators and the agent's account, no inheritance), created or re-applied before every open
  and once more at its end. Reading them needs an elevated administrator or the agent's own account;
  code running as SYSTEM or as that account has the same access.
- It is **best effort**. A file that passes the owner and hard-link checks but denies the agent the
  right to change its permissions keeps them. When the agent cannot apply the DACL, or cannot read a
  file's owner, it logs a warning and uses the file as it is (without the foreign-owner test in the
  second case). When it cannot build the DACL at all, it secures nothing.
- On a volume that does not report persistent ACLs (FAT32, exFAT), do not rely on the protection.
- Outside WAL mode (the store asks for WAL), SQLite re-creates `-journal` per write with the
  inherited ACL.
- A store the agent moves aside (`kv_store.db.planted-<epoch>[-n]`) can hold survey records. The main
  aside file keeps the owner and ACL it had; a moved sidecar that passes the owner and link checks is
  given the protected DACL where the agent can set it. The agent never reads aside files, so the
  survey purge does not reach them. The agent never removes an aside set, so each move adds one: delete
  a set (as an administrator) once it is not needed. The new store starts empty, without the
  surveys the old one held.

**A moved-aside copy keeps its survey answers (accepted limit).** The agent moves a store aside when
it does not accept it (above). Survey answers in the store go with the copy; the 30-day
purge covers only the live store. As read from the code, copies do not expire by age and the agent
never removes them: each move adds one, and it stays until an administrator deletes it.

**Running a script on the device reaches the store (accepted limit).** `script_exec.exec` and
`script_exec.powershell` (`script_exec.bash` is refused on Windows) start their program as a child of
the agent without changing user, so it runs as the agent's account, normally LocalSystem on Windows.
That account must be able to open the store, so file permissions cannot stop code running as it. Someone
allowed to run these actions can therefore read the store without `Forensics:Read`, and the read
writes no `response.forensics.read` row. `content_dist.execute_staged` runs a staged program the same
way.

- **What it takes:** `Execution` Execute and the `AdminOrApproval` gate (an administrator, or an
  approval). These actions are classed Destructive; the `script_exec` ones are risk tier Critical,
  `execute_staged` is High.
- **What is recorded:** the sending of the command, in the audit trail as for any command
  (`command.dispatch` on the command routes, naming the caller, plugin and action). That row does not
  say what the program read.
- **What the program prints** is stored as a `script_exec` or `content_dist` result, outside the
  Forensics tier. Reading it needs no `Forensics:Read` and writes no `response.forensics.read` row,
  so survey answers printed this way reach whoever can read that result (`Response:Read`).

This comes from reading the code; it has **not been tried on a real machine**.

**Uploading the store file to the server (accepted limit).** `content_dist.upload_file` takes any
regular file path on the device and sends it to the server under an upload grant. The `path` is the
caller's own parameter, and so is the optional `base_dir` that would limit it. Someone who has
file-retrieval permission (`FileRetrieval` Write) and administrator rights or an approval
(`AdminOrApproval`; risk tier High), plus an upload grant (`UploadGrant:Write`), could therefore use
it to send `kv_store.db` to the server, without `Forensics:Read` and without the survey-read audit
row. The grant fixes the agent id, a size cap, an optional hash and a destination the server
chooses, but not which file is sent. The repository's own upload-grant docs record a known defect
(#5626): "a client that presents only the grant or session header, as the shipped `upload_file`
client does, cannot open an upload, so the protocol described here cannot start"
([REST API, Uploads](user-manual/rest-api.md#uploads)). This route has **not been tried on a real
machine**, and it works only when that defect is not in the way.

The full rules are in the [agent privilege model](agent-privilege-model.md#filesystem-hierarchy) and
in the `kv_store.db` entry of the [upgrade guide](user-manual/upgrading.md).

## 10. Authorization, audit, kill switch

- **Dispatch** of `notify`, `message_box`, `input`, `survey` and `set_dnd` is `Infrastructure` Write,
  `AdminOrApproval`, not single-target (a dialog or survey must be sendable to a group or the fleet).
  `survey_result` is `Infrastructure` Read, no gate. `survey_cancel` is `Infrastructure` Write,
  risk tier Medium, **no approval**: the sender must already be allowed to dispatch to the device, and it
  closes forms and deletes nothing. A policy never dispatches it: policy evaluation refuses every
  mutation that cannot be undone as `destructive`, because a policy runs under a system caller with
  no per-command audit row and no sender to check. Only an operator withdraws a survey.
- **Reading** is gated separately. Every `interaction` action's stored result (the text a user typed,
  the account that gave it, even a notification's status) is served only to a caller holding a global
  `Forensics:Read`, through the existing Forensics read tier and its existing audit row
  `response.forensics.read`. This gate covers the rows the server stores, not the device store (section
  9). The tier is per plugin, so all seven rows carry the flag. A sender with no
  `Forensics:Read` can send a dialog and read nothing back; the command id of the sender's own dispatch
  still selects a survey for `survey_cancel`. See `docs/authz-model.md` section 4.
- **Audit.** Dispatch is audited as `command.dispatch`; every row-returning read of stored interaction
  rows is audited as `response.forensics.read`. **Not covered, and not built:** aggregate reads write no
  audit row (existing behaviour), and there is no server audit row per delivery to a session; the
  `user|` and `session|` rows the daemon stamps in the stored result are that record.
- **Kill switch versus cancel.** The server's plugin-enablement switch for `interaction.survey` stops
  **new** surveys being sent. It does not touch a survey already on a device: its forms keep appearing
  until the window ends. `survey_cancel` is what withdraws a pending survey, so leave that action
  enabled when switching `survey` off.

## 11. Trust limits and the accepted risk

| Question | Answer |
|---|---|
| Can another user's process connect to the pipe? | No: the access list names the daemon and one SID. |
| Can the same user's process in a different session? | No: the client's session id must equal the target. |
| Can another process claim the pipe name first? | No: the daemon creates it as the first instance before it starts the task, and a connecting helper refuses a pipe not owned by the daemon. |
| Can a fake server impersonate the user through the pipe? | No: the helper opens at anonymous impersonation level. |
| Can a process **of that same user, in that same session** connect first? | **Yes. Accepted.** |
| Who can start the task? | SYSTEM, Administrators and the agent's service SID. The helper's file is the one the installer put in the install directory; replacing it needs the right to write there. |
| Who can read the survey records stored on the device? | SYSTEM, Administrators and the agent's account, by the file's DACL, which is best effort (section 9). That includes someone allowed to run scripts on the device, because they run as the agent's account. `Forensics:Read` has no part in it. That a second standard user cannot has **not yet been run** on a real host (section 15). |

**The accepted same-user impostor risk.** The checks prove which **user** and which **session** are on
the other end, not which **program**. Any process running as that user in that session (a script, a
browser extension host, malware that already runs as the user) can win the connection race with the
helper and receive the call the daemon was about to send. What it can do: read the parameters of that
call (a message, a survey's questions, the do-not-disturb value), and send back rows the person never
gave, including a false answer. That is accepted: such a process already acts as that user and could
show the same dialogs and read the same screen. What bounds it:

- The daemon trusts nothing from the helper (section 7): bounded frames, a strict decoder, budgets it
  enforces again and rows reduced to the server's form.
- The daemon writes `user|` and `session|` itself and reserves those keys, so a false answer is stored
  under the account and session the daemon chose, never under someone else's.
- The impostor receives only calls for **its own user's session**; it never sees another user's call.
- Plugin files are loaded in the helper only by path and SHA-256, under a held handle, so a plugin
  file replaced after the daemon verified it is refused before it is mapped. The impostor cannot make
  the helper run code of its choosing through the bridge.

Residual risks, stated plainly: a same-user impostor can intercept or forge one user's own calls and
answers; a form can be spoofed by a program that draws a look-alike; the helper's checks are only as
strong as the Windows session and pipe-ownership guarantees.

**macOS, stated separately.**

| Question | Answer |
|---|---|
| Can another user's process connect to the Mach service? | Only code that meets the code-signing requirement, and then only for the uid and audit session the daemon is waiting for: the accept handler reads the peer's user id and audit session id from the public getters, a different user id finds no wait slot and is dropped with a warning, a different audit session id is refused as `bridge:wrong_session`. |
| Can another process claim the service name first? | No: launchd registers the name for the daemon from its LaunchDaemon plist, in the system domain, which only root can load into. |
| Can a process of that same user in that same session connect first? | Only if its code meets the requirement. In a release that means code signed by the release's Developer ID Team under the helper's identifier, so a script or other program of the user cannot. In a development build that passes `adhoc` it means any program that signs itself under the identifier: that value is for development and a test pins that no workflow, script or packaging file passes it. |
| What does a build with no signing identity do? | It refuses every helper (`macos:peer_identity_unset`) before it opens XPC or runs anything: the four interaction actions answer `status|not_reachable` on macOS. A release built without the Team ID secret is such a build. |
| Can a user start or end the job in their own session? | Yes: `launchctl` lets a user kickstart or stop their own job. A helper started that way finds no wait slot and is refused; ending one ends the call that was using it (`not_reachable` or `timeout` by its phase). The user can already close any form they see. |
| What can root do? | Root can replace the agent, the helper and the plist, so root is outside the model, as on Windows. Root cannot make a helper meet the Developer ID requirement without the Team's certificate. |
| Does the helper check the daemon? | No. Only root can register the name in the system domain, and a helper has no secret to give a fake daemon beyond the calls the real one would send. |
| Who can read the survey records stored on the device? | The agent's data directory permissions decide (it is root-owned). `Forensics:Read` has no part in it. That a second standard user cannot read it has **not been run** on a real host (section 15). |

Residual risks on macOS: the trigger runs as root (`launchctl kickstart` into another user's login
session needs root, `docs/agent-privilege-model.md`); a form can be spoofed by a program that draws a
look-alike; whether `launchctl kickstart` is refused for a graphical session of **another** user is
**unmeasured**, because the Mac that measured the topology had one signed-in account.

## 12. How a plugin opts in

### 12.1 The declaration

A plugin sets `abi_version = 5` (`YUZU_PLUGIN_ABI_VERSION`) and fills three appended descriptor
fields. With the C++ wrapper it overrides the virtuals; with the C descriptor it sets the fields.

```cpp
const YuzuSessionAction kSessionActions[] = {
    // action,   os_mask,                 deadline_seconds, deferred_collector
    {"message_box", YUZU_SESSION_OS_WINDOWS, 300, nullptr},
    {"survey",      YUZU_SESSION_OS_WINDOWS, 630, "survey"},
};
const YuzuSessionCollector kSessionCollectors[] = {
    // name,    os_mask,                 run,            result_action,   cancel_action
    {"survey",  YUZU_SESSION_OS_WINDOWS, &survey_collect, "survey_result", "survey_cancel"},
};
const char* const kSessionStorageKeys[] = {"dnd_state", nullptr};

// in the Plugin subclass (every other table keeps its default of nullptr / 0):
const YuzuSessionAction* session_actions() const noexcept override { return kSessionActions; }
size_t session_action_count() const noexcept override { return std::size(kSessionActions); }
const YuzuSessionCollector* session_collectors() const noexcept override { return kSessionCollectors; }
size_t session_collector_count() const noexcept override { return std::size(kSessionCollectors); }
const char* const* session_storage_keys() const noexcept override { return kSessionStorageKeys; }
```

The C declarations behind this (`sdk/include/yuzu/plugin.h`; `plugin.hpp` wraps the handles as
`CommandContext`, `StreamContext` and `PluginContext`):

```c
/* the descriptor's appended fields (set them when you build the descriptor in C) */
const YuzuSessionAction*    session_actions;    size_t session_action_count;      /* at most 32 */
const YuzuSessionCollector* session_collectors; size_t session_collector_count;   /* at most 8 */
const char* const*          session_storage_keys;           /* NULL-terminated, at most 16, or NULL */

typedef struct { const char* action; uint32_t os_mask; uint32_t deadline_seconds;
                 const char* deferred_collector; } YuzuSessionAction;
typedef struct { const char* name; uint32_t os_mask; YuzuSessionCollectorFn run;
                 const char* result_action; const char* cancel_action; } YuzuSessionCollector;

/* descriptor.execute: runs a session action (C++: int execute(CommandContext&, string_view action, Params)).
   A row is one write_output("key|value") call: yuzu_ctx_write_output(ctx, text) */
typedef int (*YuzuCommandHandler)(YuzuCommandContext* ctx, const char* action,
                                  const YuzuParam* params, size_t param_count);
/* a collector: always a plain C function, with no virtual in the C++ wrapper. Returns a YUZU_COLLECT_* code */
typedef int (*YuzuSessionCollectorFn)(YuzuPluginContext* plugin, YuzuStreamContext* stream,
                                      const YuzuParam* params, size_t param_count);

int     yuzu_stream_emit(YuzuStreamContext* stream, const char* row);   /* 0 on success; one row per call */
int64_t yuzu_stream_expires_at(YuzuStreamContext* stream);
int     yuzu_stream_on_cancel(YuzuStreamContext* stream, void (*fn)(void* user), void* user);
int64_t yuzu_ctx_time_left_ms(YuzuCommandContext* ctx);
const char* yuzu_ctx_storage_get(YuzuPluginContext* ctx, const char* key);  /* NULL if absent; else free with yuzu_free_string() */
int     yuzu_ctx_storage_set(YuzuPluginContext* ctx, const char* key, const char* value);  /* 0 on success */
```

Every action named here, and the collector's `result_action` and `cancel_action`, must also be in the
plugin's `actions[]`. `os_mask` says where an entry applies (`YUZU_SESSION_OS_LINUX 0x1`, `_MACOS 0x2`,
`_WINDOWS 0x4`); **never `#ifdef` the tables on the target OS**.

**What runs when.** A session action's own `execute` is what a call without `answer_window_minutes`
runs: in each reached session's helper, with `session_user` and `answer_window_minutes` removed, after
the plugin's `init()` has run there (with no config, and a store that lives in memory only). Its rows
and return code are the call's answer (section 5). Every session action therefore needs a working
`execute`, whether or not it names a `deferred_collector`. With `answer_window_minutes` on an action
that names one, `execute` is not called for that dispatch: the collector runs instead, with the same
parameters (section 6). On an OS with no entry for the action, `execute` runs in the daemon, as for
any other action.

### 12.2 Normative rules

1. **Declared, not discovered.** An action runs in a session only if the descriptor says so for the
   host OS. The daemon never executes it in its own process; the helper runs nothing else.
2. **Uniqueness (checked at load; a failure rejects the plugin with `invalid session declaration`).**
   At most 32 session actions, 8 collectors and 16 storage keys. Names are identifiers
   (`[A-Za-z0-9_]`). Every session action is in `actions[]`; `os_mask` has only the three known bits;
   `deadline_seconds` is at most 3600 (0 means 120). Two entries for one action have **disjoint**
   `os_mask`s, so one action has one routing role per OS. Collector names are unique. A
   `deferred_collector` names a declared collector whose `os_mask` covers the action's. A
   `result_action` is in `actions[]` and is not a session action; a `cancel_action` is null or in
   `actions[]`, not a session action and not the `result_action`; for two collectors whose masks
   intersect, no name is shared between their `{result_action, cancel_action}` sets. Routing therefore
   never depends on table order. **Choosing `deadline_seconds`:** it bounds a call without
   `answer_window_minutes` end to end (section 5), and the call that starts a helper spends part of it
   on the start (up to 10 s each for the task run, the pipe connection and `HelloAck`, section 3). Set
   it to the longest legitimate run of `execute` plus about 30 s, as `interaction` does (a 270 s message
   box is 300, a 120 s input 150, a 600 s survey 630, a balloon 30). Too low turns a slow but healthy
   call into `status|timeout`; the value does not bound a survey's answer window, and the set-up of an
   answer-later survey has its own 30 s bound.
3. **Reserved parameters.** `session_user` and `answer_window_minutes` are the host's on a session
   action and are not passed to the plugin. That holds where the action is a session action on this
   OS; on an OS outside the action's `os_mask` the action runs in the daemon with its parameters as
   sent, and the plugin receives these two as ordinary parameters. `answer_window_minutes` on an
   action with no `deferred_collector` is refused.
4. **The result and cancel actions are served by the agent core** from its store, on every OS where the
   collector is declared. The plugin's own `execute` sees them only elsewhere; it should answer a
   plain error, as `interaction` does. Their names are free: any identifier (rule 2) that is in
   `actions[]` and obeys the uniqueness rules there. `survey_result` and `survey_cancel` are
   `interaction`'s choice, not the host's. Whatever they are called, they take the same two selectors
   as section 6 (`stream_id` or `survey_command_id`, exactly one); the core reads no other parameter
   of them, and a collector's result and cancel actions act only on a survey of the plugin that
   declared them.
5. **No thread, no detach.** Plugin code starts no thread and never calls `.detach(` (the helper and the
   daemon own all threads; a form runs on the worker thread that runs its action or collector, and
   pumps its own messages there). Enforced by `tests/test_bounded_os_call_lexical.py`.
6. **No second route to a session.** A plugin never calls the primitives in the next section.
7. **Honour the time left.** `yuzu_ctx_time_left_ms()` (`CommandContext::time_left_ms()`) is the number
   of milliseconds before the host stops waiting for this command: never negative, and `-1` when the
   host set no deadline. Every wait, window or dialog the plugin starts must end before it, with room
   to return an answer (`interaction` stops a form 5 s early).
8. **Rows are `key|value` lines.** Each is reduced to its key and value by the daemon (section 7). Emit
   no reserved key, no key with a space, control byte or non-ASCII byte, no row over 4,096 bytes, and no
   multi-line value (a newline starts a new row). Budget: 64 rows, 4,096 bytes a row and 32,768 bytes a
   run for a collector; 960 KiB for a call.
9. **Storage is a read-only mirror.** In a helper `storage_get` reads the **live mirror** of the
   declared `session_storage_keys`: the daemon reads each key and installs the values, in the order it
   read them, before it starts the call or collector run that carries them; one mirror per plugin, not
   one copy per run, so a later call's snapshot is seen by a collector already running. A value over
   4 KiB, or one the daemon cannot read, **fails the call or the start** (`status|error|agent store
   unavailable`); it is never left out, so a safety flag such as do-not-disturb is never skipped on a
   read error. The reads are not atomic across keys: **values that must agree belong in one key**.
   Writes land in a memory store and vanish with the helper. `get_config` answers null.
   **Writing a key** is done in the daemon, by an action that is not a session action on this OS (for
   `interaction`, `set_dnd`): `yuzu_ctx_storage_set(ctx, key, value)` (C++ `PluginContext::storage_set`)
   on the context `init()` received. The bridge reads each declared key from that plugin's own
   namespace in the agent's store, so a key is per plugin and shared by all its actions and
   collectors; a key that was never set, or was deleted, is simply absent in the helper
   (`yuzu_ctx_storage_get` returns NULL; C++ `storage_get` returns an empty string). A value is an
   opaque string to the bridge, up to 4,096 bytes; its format is the plugin's own. `interaction`
   keeps one key, `dnd_state`: `false`, or `true <expires_at>` with `expires_at` in decimal epoch
   seconds, where 0 or less means no end; any other value reads as off. Storage-key names are
   identifiers too (rule 2: `[A-Za-z0-9_]`, at most 64 bytes). Only a namespace is reserved
   (`__bridge__`, section 9), never a key name inside the plugin's own namespace.
10. **Personal data.** If the rows name a person or what they typed, say so: decide the stored-row
    read tier in the capability catalogue row (`StoredRowTier::ForensicsRead`, per plugin), and add the
    plugin to every Forensics-tier list in the docs.

### 12.3 Forbidden primitives

Outside the bridge's own files, a plugin may not name any of these (the lexical gate
`scripts/ci/check-plugin-spawn-lexical.sh` fails the build): `WTSQueryUserToken`,
`ImpersonateNamedPipeClient`, `ImpersonateLoggedOnUser`, `DuplicateTokenEx`, `LogonUser` and its
variants, `CreateNamedPipe`, `WTSSendMessage`, `RunEx`, `run_session_task`, `register_session_task`,
the words `asuser` and `runuser` in a string literal, and the raw Unix-domain socket spellings
`AF_UNIX`, `AF_LOCAL`, `PF_UNIX`, `PF_LOCAL` and `sockaddr_un`. The plugin clients of an OS-owned
socket that existed before the bridge are frozen by file and token; a new one is a design decision.
`sudo -u` and `su -` through a runner-sanctioned argv are not detectable lexically and are enforced in
review. The wiring is pinned by `tests/test_session_route_wiring_lexical.py`: one `execute` call site,
the helper mode named in two files, the handle replay before the duplicate response, the bridge
stopped before plugins are shut down, and the OS calls named only in their bounded files.

### 12.4 Collector return codes

| Code | Value | Meaning |
|---|---|---|
| `YUZU_COLLECT_DONE` | 0 | The emitted rows are final: the member answered. |
| `YUZU_COLLECT_RETRY` | 1 | Discard the rows and run again after the backoff, until the window ends. **Every value not listed here means this**, as does an exception, so a collector never answers by accident. |
| `YUZU_COLLECT_SUPPRESSED` | 2 | Nothing was shown and nothing will be; final. |
| `YUZU_COLLECT_DECLINED` | 3 | The user dismissed it; final. |

### 12.5 The cancel callback

`yuzu_stream_on_cancel(stream, fn, user)` (`StreamContext::on_cancel`) sets the function that is told
the run is cancelled. `fn` is called at most once, **from another thread**, when the run is cancelled,
or at once if it already was. Passing `NULL` clears it and does not return while a call of `fn` is in
progress. `fn` must not block and must not call any `yuzu_stream_*` function. `yuzu_stream_emit`
returns non-zero when the run is cancelled, a budget would be passed,
the host is gone or the host could not send the row;
`yuzu_stream_expires_at` (epoch seconds) is the one other read. A
collector must end within seconds of a cancel: after a 10 s grace (or up to one helper start, 15 s,
later when the daemon is busy starting another) the daemon closes the helper's channel, which also
ends every other run in that helper.

### 12.6 Review checklist

- The declaration is valid under 12.2 rule 2, and its `os_mask` names only OSes that have a bridge
  backend (today Windows).
- The flagged action needs only what the signed-in user may do. It does not use the agent's identity,
  config, trigger engine or writable storage.
- No thread, no detach, no forbidden primitive; no IPC of its own.
- Every wait ends within `time_left_ms()`; `deadline_seconds` covers the worst legitimate run with
  margin.
- A collector returns the right code for each way it can end, handles cancel through the callback
  without blocking, and keeps its rows inside the budget.
- `session_storage_keys` lists only keys the plugin reads, each value fits 4 KiB, and values that must
  agree are one key.
- The rows hold no reserved key, and no more personal data than the action needs; the read tier and
  the docs lists are updated when they name a person.
- The server side is complete: catalogue rows (and their stored-row tier), enablement units,
  definitions with the `user` and `session` result columns, and honest capability descriptors (legs
  with no backend are `planned`, never `supported`).
- Tests follow the repo's test-efficiency rules: a pure core, an injected boundary, no process, file or
  network in a unit test; the fixture plugin under `tests/fixtures/abi5/` is the model for a bridge
  test.

## 13. Worked example

### 13.1 `interaction.message_box` to a signed-in user (a call)

1. An operator dispatches `device.interaction.message_box` (`title`, `message`, `buttons`). The server
   checks `Infrastructure` Write and the approval gate and sends the command; the agent claims it in the
   dedup store.
2. `route_execute` finds `message_box` flagged for Windows, so it does not call the plugin. It asks the
   bridge for a **call**. The bridge reads the session list, looks up SIDs and picks every active user
   session, say session 2 with `CORP\jsmith` (`S-1-5-21-1111111111-2222222222-3333333333-1001`).
3. For session 2 the bridge creates the pipe, runs `YuzuSessionHelper` for session 2, accepts the client
   only from session 2, sends `Hello` and gets `HelloAck`.
4. It reads the storage key the plugin declared (`dnd_state`) and sends `Call` with
   the parameters and the time left (300 s less what the start took).
5. In the helper the loop checks `message_box` is flagged for Windows, installs the storage snapshot,
   and runs the plugin's `execute` on a worker. The plugin draws the form on the user's desktop, waits
   for the shorter of 270 s and the time left less 5 s, and returns `response|ok` (or `cancelled`, or
   `status|unavailable|dialog timed out`).
6. The helper returns the rows and a typed result. The daemon reduces them to the server's row form,
   writes `user|CORP\jsmith` and `session|2` ahead of them, and sets the typed result. The command's
   terminal frame carries no answer.
7. The rows go to the response store; the operator reads them only with `Forensics:Read`. With nobody
   signed in, or the task missing, the answer is `status|not_reachable` (provenance `bridge:no_session`
   or `windows:session_task_missing`).

### 13.2 A windowed survey

1. The same dispatch of `device.interaction.survey` with `answer_window_minutes|240`. `route_execute`
   sees the window parameter and routes to **defer**.
2. The bridge decides the audience (every signed-in user now), checks the caps, writes the record in one
   `set()` and answers `status|pending`, `stream_id|…`, `expires_at|…` and one `user|` row per member.
   The command is finished; the claim is resolved.
3. The stream owner thread starts the `survey` collector for each member in a helper in that user's
   session. The collector reads do-not-disturb from the mirror, validates the form, shows it, and waits
   until the user answers, closes it or the daemon cancels it.
4. Answer: rows are committed with the outcome `answered` in one write, with the trail
   (`shown`, `closed answered`). Close: `declined`, never shown again. Do-not-disturb: `suppressed`.
   Anything else (sign-out, crash, reboot, restart) retries after the backoff until the window ends.
5. Later, `survey_result` with `survey_command_id` reads every device at once; `survey_cancel` with the
   same selector withdraws the pending members and closes their forms.

## 14. Footprint, and how it is measured

The helper idles at no cost beyond one process: it waits on one condition variable, with no periodic
wake-up, and exits after 60 s with no work or when its pipe closes. The
target is **at or under 10 MB of private bytes and no periodic wake-ups**, with the `interaction` plugin
loaded, both idle and with a survey form on screen and untouched.

Measured on a real host with the helper process started through the task: sample the helper's **private
bytes**, **thread count**, **handle count** and the **change in context switches** over 60 s, once idle
(loop waiting, no form) and once with a survey form showing. Compare against the target; a periodic
wake-up shows as context switches accumulating while nothing is happening. The same procedure at the
settled build is the proof; the readings for this change are recorded in its pull request, not here.
The three bounded-call deadlines (`read_account_sids`, `run_session_task`, `register_session_task`) are
sized by ADR-3008 D6 from the worst healthy time over ten runs each.

**macOS.** The target is the same. The helper holds an initialised NSApplication while it runs, because
forms take no input without it, so its idle reading is higher than a program with no event loop; it
exists only while a call or an open survey keeps it and leaves after its idle time (60 s with no work).
Measured with `footprint -p <pid>` and `top -stats pid,idlew` on the helper started through its job,
once idle and once with a panel on screen. The only readings so far are **stand-ins**, from a program
with the helper's real main-thread shape (accessory policy, `[NSApp run]`) built release `-O2` on one
Mac: **7.4 MB idle and 16 MB with one panel shown**, so the panel reading is over the target. The
reading of the shipped helper on a native release build is recorded in the pull request, with the host
and the build type; a reading over the target is disclosed there and tracked. The deadlines of the
macOS bounded calls are sized the same way, from stand-in measurements on one Mac: the session read
answers in 18 to 70 µs and has 5 s; a start answers in about 1 s (a start that replaces a running
instance, with the plist's throttle at 1 s) and 28 ms (a first start) and has 5 s, with 10 s for the
helper to dial in; one 1 MiB frame is acknowledged in 45 µs (median of 100) and a send has the caller's
deadline.

## 15. What is proven, and where

- **Unit tests, every OS.** The wire and its decoders (with a fuzz target), routing and declaration
  validation, the stream state machine (including cancel during a retry, budgets, admission, outcomes
  and the clock-guarded purge), the bridge against a fake backend and an in-memory helper (deadline
  phases, handle recovery, store faults, the 500 survey / 32 MiB capacity proof on a real in-memory KV
  store), the helper loop, the Windows rules (SID and descriptor strings, pipe owner, session
  resolution) and the form model (validation, layout at two DPIs, scrolling, answer cleaning).
- **Compiled and exercised only on Windows.** The pipe transport, the task calls, the account lookup,
  the helper's end of the pipe and the form shell. The unit suites cover their decisions; the calls
  themselves are exercised by the Windows build and the real-host run.
- **Real-host case, not yet run:** a second standard user cannot read `kv_store.db` (section 9).
- **macOS, unit tests on every OS.** The pure rules (account key, session resolution, the peer
  requirement, message and reply classification, the `launchctl` command lines and exit codes, the
  closed provenance set), the channel state (inbox, acknowledgement, wait slots, containment) with
  bounded waits that fail on expiry, the bounded session read through its test seam, the listed load
  through the held descriptor (a file renamed over the listed one after the hash check is not loaded)
  and the form run's settle-once state. Route-gate rules pin the macOS primitives to their files, and the
  packaging, release-requirement and deployment-target tests run on the macOS leg.
- **macOS, compiled and exercised only on macOS.** The XPC listener and channel, the `launchctl` start,
  the SystemConfiguration read, the AppKit shell and the helper's event loop; the unit suites cover
  their decisions.
- **macOS, real-host rows not run by the change's author:** the root topology (a root LaunchDaemon with
  a system Mach service and a root `kickstart` into a graphical session) was measured with stand-in
  programs only, never with the shipped helper; a panel taking mouse and keyboard input, VoiceOver, and
  the real LaunchAgent install, each on a native release build; the Team requirement string and the
  hardened runtime with notarization (no signing identity was available; `release.yml`'s verify step
  is the first to evaluate them); fast user switching, one user id with two audit sessions, and XPC from
  a second user's helper (unit-tested only); `kickstart` into another user's graphical session
  (unmeasured); uninstall with a directory account signed in (a stubbed process table only); the
  login-window state; and any macOS other than the one measured (the floor is 13.3: the three
  Objective-C++ binaries are inspected for a 13.3 deployment target, none was run there).
- **Proved by unit tests only, not on a real host:** several users signed in at once, sign-out and
  sign-in, a reboot with a survey open, and DPI scales other than the test host's (the layout
  function itself is checked at two scales).
- **Not built:** a Linux backend; a macOS helper in the bundle-lane package (the release ships the
  loose lane, and the bundle lane delivers no helper); a macOS session-change notification (a waiting
  survey member is reached at the next five-minute relist); the daemon's own plugin scan on macOS
  loads by path (only the helper loads by descriptor); a scoped (per management group) `Forensics:Read` for
  interaction results; any provision for a Windows agent whose files come only from self-update (which
  replaces only `yuzu-agent.exe` and places neither the task nor the helper, #8934; a supported agent
  runs the runtime and plugins of its own release's installer or archive); an enable or disable
  trigger for standing collectors; quiet-hours and presentation-mode awareness for forms.

## 16. Where the code is

| Concern | File |
|---|---|
| Descriptor, collector and stream API | `sdk/include/yuzu/plugin.h`, `sdk/include/yuzu/plugin.hpp` |
| Routing and the one execute site | `agents/core/src/agent.cpp` (`route_execute`), `agents/core/src/session_bridge_route.hpp` |
| Bridge, helper loop, stream state | `agents/core/src/session_bridge.{hpp,cpp}`, `session_helper.{hpp,cpp}`, `session_stream_state.hpp` |
| Wire | `agents/shared/session_bridge_wire.hpp` |
| Windows backend | `agents/core/src/session_bridge_win.cpp`, `session_bridge_win_rules.hpp`, `session_helper_win_main.cpp`, `win_session_task.{hpp,cpp}`, `agents/core/include/yuzu/agent/win_account_sid.hpp` |
| macOS backend | `agents/core/src/session_bridge_mac.mm`, `session_bridge_mac_rules.hpp`, `session_bridge_mac_state.hpp`, `mac_gui_sessions.{hpp,cpp}`, `mac_session_trigger.{hpp,cpp}`, `session_helper_mac_main.mm`, `session_helper_mac.plist`; the listed load through the held descriptor is `plugin_loader.cpp` (`load_listed`) |
| Native forms | `agents/plugins/interaction/src/interaction_form_model.hpp`, `interaction_form_win.cpp`, `interaction_form_mac.mm`, `interaction_form_run.hpp` (the settle-once state of one form, portable) |
| Installers and CLI | `deploy/packaging/windows/yuzu-agent.iss`, `agents/core/src/main.cpp`, `deploy/packaging/macos/` (`com.yuzu.session-helper.plist`, `com.yuzu.agent.plist`, `build-pkg.sh`, `preinstall`, `postinstall`, `uninstall.sh`), `.github/workflows/release.yml` (signing, the requirement check) and `pre-release.yml` (the install check) |
| Server rows | `server/core/src/capability_decls/plugin_action_catalogue_interaction.hpp`, `enablement_units.hpp` |
| Gates | `tests/test_session_route_wiring_lexical.py` (including the macOS rules and the release requirement), `tests/test_macos_deployment_target.py`, `tests/test_macos_app_packaging.py`, `scripts/ci/check-plugin-spawn-lexical.sh`, `tests/test_bounded_os_call_lexical.py`, `tests/test_file_search_read_tier_tripwire.py` |
