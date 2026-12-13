# Resource Ledger: linux-user-session-bridge.YXjoMZ

Range 8b4451521512..40e732026a (the user-session bridge, Linux leg). Read from the code at 40e732026a. SBL = agents/core/src/session_bridge_linux.cpp, UCH = session_unix_channel.hpp, LLS = linux_login_sessions.cpp.

| # | Resource | Owner type | Acquired | Released | Transfer | Failure / early-return cleanup | Status |
|---|---|---|---|---|---|---|---|
| 1 | rendezvous listener fd | `ScopedFd` member of `Rendezvous` | SBL:101 | `~Rendezvous` (after the unlink) | none | every failure return in `publish` leaves the object to its destructor | confirmed |
| 2 | staging and published socket file | `Rendezvous` (path_) | SBL:106 (bind) | `~Rendezvous` unlink, the only unlink (SBL:90-93) | path_ moves from staging to published at SBL:114 | a stale staging file is removed by a throw-away `Rendezvous` (SBL:330) | confirmed |
| 3 | accepted peer fd | `ScopedFd` | SBL:136 | scope exit, or moved into `UnixChannel` (SBL:265) | moved | every refusal path returns before the move | confirmed |
| 4 | SO_PEERPIDFD descriptor | `ScopedFd` | SBL:308-309 (owned at once) and SBL:291-292 (probe) | scope exit | none | RAII from creation | confirmed |
| 5 | /proc/<pid>/cgroup fd | `ScopedFd` | SBL:159 | scope exit | text copied | read loop bounded at kMaxCgroupBytes | confirmed |
| 6 | probe socketpair | two `ScopedFd` | SBL:285 | scope exit | none | both owned after a successful call | confirmed |
| 7 | helper dial socket | `ScopedFd` | SBL:374 | moved to the caller, then `UnixChannel` (SBL:415) | moved | connect, PEERCRED and trust failures return an error with the fd owned | confirmed |
| 8 | stream end (shutdown) | `UnixChannel::StreamEnd` | UCH:51 | its destructor, the one shutdown (UCH:124) | none | `close()` resets it under `live_mu_`; sock_ closes after (member order, UCH:157) | confirmed |
| 9 | per-uid start slot | `StartGuard` | SBL:205 | destructor | none | RAII | confirmed |
| 10 | sd-login strings, passwd buffer | worker-owned, deleters (LLS:30-33) | in the worker | worker end | rows copied | incomplete read is never an empty success (ADR-3008 D4) | confirmed |
| 11 | helper workers at helper end | threads carried in `HelperExit::workers` | agent core | `hard_exit` (SBL:433-434), the process ends | none | documented in hard_exit.hpp; not a manual cleanup in this change | confirmed |
| 12 | `sockaddr_un` casts | stack, `reinterpret_cast<const sockaddr*>` | SBL:106, :389 | n/a | none | passed for the call only, nothing reads through the cast (comment at SBL:104) | confirmed |

No thread is created by the backend: the daemon waits on `poll`, the helper's workers are the existing helper loop's.

Added after the review fixes, read from the code at 44c3831c2d.

| # | Resource | Owner type | Acquired | Released | Transfer | Failure / early-return cleanup | Status |
|---|---|---|---|---|---|---|---|
| 13 | logind read worker thread | detached thread of the single-flight driver (`win::detail::run_bounded_read`, ADR-3008) | LLS:148 and :158 | when the read returns; a caller that times out leaves it running | none | it owns every sd-login string and buffer (row 10); the caller receives copied rows only | confirmed |
| 14 | `g_login_sessions_slot` | process-wide `SingleFlightSlot&`, never destroyed | LLS:27 | never (process lifetime, so an abandoned worker never touches a destroyed slot) | none | one read in flight; a second caller is answered busy | confirmed |

This supersedes the sentence above the table's end that says no thread is created by the backend: the login-session read runs on the driver's worker thread (row 13). The daemon's wait itself is still a `poll`, and the helper's workers are the existing helper loop's.
Row 2 also: while a start waits, `path_` moves between the published and the staging name at each re-publish (SBL:176-182) and names the file at every step; the destructor stays the only unlink (SBL:97).

Correction to row 14: the login-session read waits inside its deadline for a read already in flight (`SlotWait::within_deadline`, agents/core/src/win_bounded_run.hpp) and answers busy only when that wait does not get the slot.

Added in review, read from the code at 249b7ac360. IFL = agents/plugins/interaction/src/interaction_form_linux.cpp, SR = agents/core/src/subprocess_runner.cpp. Rows 1 to 14 are unchanged at this commit: the files they cite have not changed since 44c3831c2d.

| # | Resource | Owner type | Acquired | Released | Transfer | Failure / early-return cleanup | Status |
|---|---|---|---|---|---|---|---|
| 15 | zenity child process, its process group and output pipes (`interaction/linux_zenity_form#1`) | `run_bounded_subprocess` (`ChildGuard` and the runner's fd owners in SR), in the helper | IFL `run_zenity` | reaped by the runner before it returns | captured output is moved into `ToolRun`; no handle leaves the runner | spawn failure returns `ran = false`; at the deadline the process group is killed (SIGKILL, no soft grace) and the reap is bounded, with a detached reaper behind it; an unwinding exception runs `ChildGuard` | confirmed |
| 16 | notify-send child process, its process group and output pipes (`interaction/linux_notify_send#1`) | as row 15 | IFL `run_notify_send` | as row 15 | as row 15 | as row 15 | confirmed |

Helper hard exit (rows 15 and 16): `hard_exit` (row 11) runs no destructor, so a tool still running then is not ended by the runner. It stays in the control group of `yuzu-session-helper.service`, which sets no `KillMode=`, so systemd's default (`control-group`) ends it when the service stops.
