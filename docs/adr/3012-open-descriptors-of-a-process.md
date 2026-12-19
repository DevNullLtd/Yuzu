---
status: accepted
date: 2026-12-12
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision). Ratified by PR approval from the
  engineering colleagues under the dev-branch protection rule.
effective: >-
  Binding on merge for `read_open_descriptors` and for any code that lists what a process has open,
  on any OS.
scope: >-
  agent-core: what one listing of a process's open descriptors reports, the one identity check that
  decides whether its rows are returned, what the snapshot does not prove, the outcomes and caps,
  and which OS answers what
builds-on: >-
  ADR-3008 (bounded OS calls in agent-core)
related: ["3008-bounded-os-calls-in-agent-core", "3009-cap-sys-ptrace-on-the-packaged-linux-agent"]
context-refs: ["agents/core/include/yuzu/agent/open_descriptor_read.hpp", "agents/core/src/open_descriptor_read.cpp", "agents/shared/open_descriptors.hpp", "agents/shared/proc_net_sockets.hpp", "tests/test_open_descriptors_lexical.py", "tests/unit/test_open_descriptors_linux.cpp", "tests/unit/test_open_descriptors_macos.cpp", "tests/unit/test_open_descriptor_read.cpp", "agents/core/src/open_descriptor_read_win.cpp", "agents/core/src/open_descriptor_probe_lane.hpp", "agents/shared/open_descriptors_win.hpp", "tests/unit/test_open_descriptors_win.cpp", "tests/unit/test_open_descriptor_probe_lane.cpp"]
---

# ADR-3012: the open descriptors of a process

## Context

Agent-core counts a process's descriptors (`read_process_details`, ADR-3008) and describes none of
them. A later action that answers "which process holds this file" or "which process listens on this
port" needs each descriptor's number, kind, name and, for a socket, its endpoints, for one process or
for every process, in one bounded call. This decision is that primitive for Linux, macOS and Windows.

No plugin action calls the reader and no instruction row exists for it. Which securable guards a
listing of file names and socket endpoints belongs to the change that adds the action.

## Decision

### D1. One bounded function that describes and never reads

`yuzu::agent::read_open_descriptors(pid, deadline)` (`open_descriptor_read.hpp`) runs on its own
single-flight slot, `g_open_descriptor_slot`, under ADR-3008 D1 to D4: one exported function, the
worker owns every OS resource and the caller receives copied rows. `pid` names one process; without
it every process is read, up to `kMaxProcessDetailRows` (16,384). On Windows the queries on a
duplicated handle also run on a probe thread, under the dated update to ADR-3008 D2.

The reader describes a descriptor and never opens, reads from, receives from, maps or sends a control
request to what it names. A pipe keeps its bytes and a file keeps its offset. Linux asks `readlinkat`
for the text of the link and `statx` for the type, inode and link count; macOS asks libproc for the
record of the descriptor's type; Windows duplicates a File handle with no access rights and asks the
duplicate for its device type, standard information and name. `tests/test_open_descriptors_lexical.py`
pins the calls in source text, and a unit case lists this process while it holds a pipe with unread bytes and a file at a
non-zero offset and checks both afterwards (on Windows it also holds a second pipe with a read pending, which a byte
written after the listing reaches).

### D2. A row

A row holds the descriptor's `number`, its `kind` (`file`, `directory`, `pipe`, `socket`, `device`,
`other`), its `name`, an `object_id` (inode on Linux, vnode inode on macOS, pipe handle or socket id
where the OS gives one), a `link_state` (`linked`, `unlinked`, `unknown`), and for a socket an
`endpoint_state` (`joined`, `not_ip`, `not_in_tables`, `unavailable`, `pid_only`) with, when
`joined`, an index into the list's `endpoints`. On Windows `number` is the handle value, a socket row
reads `pid_only` when its process has endpoints (listed in the process's `pid_endpoints`; which is
this socket's is not known) and `not_in_tables` when it has none, and a process entry counts in
`stalled` the handles that were not described. `not_ip` is the OS's own word that the socket is not an IPv4 or IPv6 TCP or UDP one
(macOS). `not_in_tables` is Linux's answer for a socket that is in none of the four tables it reads
(D4); it is not proof that the socket is not an IP socket. `unavailable` means the answer could not
be read.

The name is the OS's text for the target, byte for byte: nothing is trimmed, decoded or escaped. On
Windows that text is UTF-16, so the name is the same text as UTF-8, an unpaired surrogate replaced. An
empty name is a value: a pipe on macOS has none, and on Windows an anonymous pipe has none and a pipe
client whose server has closed reads empty too, because the name query answers both alike and a
duplicate with no access cannot tell them apart. A name the OS did not give is a cause (`oversized`,
`unreadable`, on Windows also `permission_denied`), not an empty string. On Linux and macOS two
descriptors of one socket, in one process or in two, point at one endpoint; Windows gives no socket
identity.

### D3. The identity invariant

One closing identity read decides whether a process's rows are returned. The descriptors are read
between two identity reads of the same process, and the rows are returned only when the closing read
shows the same live process.

- **Linux.** The identity is `/proc/<pid>/stat`, read twice through the pid directory the reader
  holds open. The rows are returned only when both reads parse, the start ticks (field 22) are equal
  and neither shows state `Z`, `X` or `x` or the exiting flag.
- **macOS.** The identity is `proc_pid_rusage(RUSAGE_INFO_V2)`, sampled twice. The rows are returned
  only when both samples answer, the start stamps are equal and neither carries an exit stamp. The
  exit stamp is what tells an exited process its parent has not reaped from a live one: rusage still
  answers for it.

- **Windows.** The identity is the process creation time: the process snapshot gives it, and
  `GetProcessTimes` on the opened process is read before the first handle and after the last. Rows are
  returned only when all three show the same creation time and neither sample carries an exit time,
  which the reader zeroes before each call because a running process leaves it undefined. No handle is
  duplicated before the first sample agrees. The handle list and the endpoint tables are read after the
  process snapshot and before the first sample, so an entry under a pid whose creation time holds is
  that process's; the handles are described between the two samples.

On Linux nothing is re-resolved from a path after the pid directory is open, so a recycled pid or a
planted link cannot redirect a read.

| Event | Linux | macOS |
|---|---|---|
| Gone before the read | `exited` (the pid directory is absent; for a named pid, where `/proc` shows every process, D4) | `exited` (rusage answers `ESRCH`) |
| Zombie or exiting at the open | `exited`; `leader_exited` when other threads still run | `exited` (exit stamp set) |
| Gone during the read | `changed_during_read`; `leader_exited` when other threads still run | `changed_during_read` |
| Pid reused during the read | `changed_during_read` (the held pid directory never resolves to a recycled number: the closing read answers gone, or the start ticks differ) | `changed_during_read` (start stamps differ) |
| One descriptor closed between the list and its describe | no row, counted in `vanished` | no row, counted in `vanished` |
| No descriptor at all while the process holds memory | `changed_during_read` (the read of an exec by another thread) | not applicable |
| The OS refused | `refused` | `refused` |
| Any other failed read | `unreadable`, the errno recorded | `unreadable`, the errno recorded |

| Windows event | Answer |
|---|---|
| W1: the pid is gone before it is opened | `exited` |
| W2: the creation time is not the process snapshot's | `exited`, nothing duplicated |
| W3: the first sample carries an exit time | `exited`, nothing duplicated |
| W4: the open is refused | `refused`, counted |
| W5: a handle closes before it is duplicated | no row, counted in `vanished` |
| W6: its value is reused for an object that is not a File | no row, counted in `vanished` |
| W7: its value is reused for another File | a row for what the value names when it is described, all from one duplicate |
| W8: the duplicate is refused or fails | no row, the code recorded (a refusal counted in `refused`), `partial_enumeration_error` |
| W9: a query does not answer in its stall wait | a row of kind `other`, counted in `stalled`, `partial_enumeration_error` |
| W10: the process exits or changes before the closing sample | `changed_during_read`, no rows |
| W11: a handle opens after the handle snapshot | not listed |
| W12: the pid is not in the process snapshot | `exited` |

### D4. What the snapshot does not prove

The invariant says the process was the same at both ends. It does not say the table never changed in
between.

- **`execve` by another thread.** The start ticks and stamp do not change across an exec, so a read
  that straddles one can mix descriptors from before and after it. Nothing detects it.
- **A path-named descriptor reused between its two reads.** A descriptor is described by two calls
  (its name, then its type and inode). A socket or pipe name carries its own inode and is checked
  against the second call; the name of a file, directory or device is not, so a descriptor closed and
  reopened onto another file between the two can pair one file's name with another's inode.
- **Inode numbers wrap and are reused**, so `object_id` identifies an object only within one listing.
- **`hidepid`.** On a Linux host whose `/proc` is mounted with `hidepid=2` or above, a process the
  kernel hides from the agent is absent from the enumeration, so a listing of every process is
  shorter than the host's process table and no outcome says so. For a named pid whose directory is
  absent, the reader reads this process's own mount table once (`/proc/self/mountinfo` through held
  descriptors, 1 MiB at most) and answers `exited` only where the mount options of `/proc` show
  every process; where they carry `hidepid=2` or above, where the table cannot be read and where it
  names no `/proc`, the answer is `unreadable` with the open's errno kept, because an absent
  directory is then the answer for a pid that does not exist and for one the kernel hides. A pid
  the full enumeration listed was shown to the agent and still answers `exited`. Under `hidepid=1`
  a process the kernel refuses the agent answers `refused`. What the packaged unit's capability
  changes about what the agent is shown is in ADR-3009; this decision claims nothing beyond what
  the kernel shows the agent.
- **The four tables, read once.** The endpoints of a socket come from the agent's own network
  namespace on Linux, from `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` read once before any process is
  walked. A socket that is in none of them reads `not_in_tables`: a UNIX-domain, netlink or other
  non-IP socket, an IP socket in another namespace, a socket opened after the tables were read and
  one a concurrent change to a table hid from that read all read the same, and none of them is
  proof that the socket is not an IP socket.
- **UNIX-domain sockets** carry no path and no peer.
- **Cached attributes.** `statx` is asked with `AT_STATX_DONT_SYNC`, which asks for cached
  attributes where the filesystem has them. On a network filesystem the link count can be stale, so
  `link_state` can be wrong or `unknown`. The flag is not credited with preventing a stalled call.
- **A stalled network or FUSE mount.** On either OS a descriptor on an unresponsive mount can hold
  the one describe call. The caller is bounded by its deadline and answers `TimedOut`; the worker
  stays abandoned until the OS answers, and every call made meanwhile answers `Abandoned`
  (ADR-3008 D4).
- **The process list is a snapshot.** A process that starts after the enumeration is not in it.
- **Windows: File handles only.** The handles come from one snapshot of the system handle table, and
  only those of the File object type are listed (the type index of the reader's own handle on `NUL`).
  Keys, events, sections, processes and threads are not listed.
- **Windows: a query that does not answer.** A query on a file opened for synchronous I/O waits for as
  long as another thread's operation on it does. A query that misses the stall wait (D5) leaves its
  thread parked until the OS answers, holding its duplicate, which has no access rights but keeps the
  object open, so the object's last close can then happen in the agent. While a probe is stuck a
  handle of the same object is not queried: the same object address where the OS shows it, else the
  same pid, creation time and handle value (a token that reads object addresses as zero matches only
  the same handle). The address is the handle snapshot's: a value reused before it is duplicated (W7)
  lists the probe under the earlier object's address, so another object there can read `stalled` until
  the probe ends, and the stuck one can cost one more thread inside the cap.
- **Windows: the reader's own duplicates.** A duplicate is a handle of the agent process, so a
  listing that reads that process meets it. The probe job names its duplicate, by the agent's pid and
  the handle value, from when it is made until just before it is closed. An entry that names one,
  parked or still running, in this listing's lane or another's, is not duplicated or queried: it reads
  `stalled`, so the agent process's outcome is then `partial_enumeration_error`. This holds with or
  without object addresses. A snapshot entry of the agent's own process whose handle value a duplicate
  has taken since the snapshot reads `stalled`, in that listing only, if the duplicate is still named
  when the entry is checked.
- **Windows: closing a duplicate can block** for as long as the query on it could (measured: a pipe or
  socket with a read pending after its owner closed, and a share-0 file with a lock waited for, until
  the owner process ended). So a handle is duplicated only once a probe thread can take it, every
  duplicate is closed on a probe thread, and a parked thread counts against the cap until its duplicate
  is closed. At the cap, or when no thread starts, a handle is not duplicated. Each such handle reads
  `stalled`.
- **Windows: the parked cap is shared.** Once 32 probes are parked, every further handle of every
  process reads `stalled`, in that listing and later ones, until one ends; any local process can keep
  it there. The list still reads `listed`.
- **Windows: what a held duplicate changes for its owner** (measured on one Windows 11 x64 host,
  with child processes the probe owned, the peer watched for 1 to 2 s). While the agent holds its
  duplicate of another program's pipe or socket handle, that program's own close can behave
  differently. With a pipe read or a synchronous socket receive pending, the owner's close call
  returns at once where it would otherwise wait; the peer is disconnected at the same point as without
  the duplicate. With an overlapped socket, the owner's close does not cancel a pending receive or
  accept, sends no reset for the receive and leaves a listening port open until the duplicate is
  released. The duplicate is released after its queries answer. A query on the duplicate parked in the
  synchronous pipe and socket cases, so there the duplicate is held, and the owner's close returns at
  once, until the other program's operation ends. No query on an overlapped socket parked, so the
  overlapped effects last only while its queries run.
- **Windows: endpoints are per process.** The four owner-pid tables are read once, after the process
  snapshot. They name a pid, not a handle. An AF_UNIX socket is a socket row and is in none of them.

### D5. The outcomes

Each entry in `processes` ends in one of eleven outcomes. Rows are kept for the first six and are
empty for the other five.

| Outcome | Set by |
|---|---|
| `complete` | every descriptor read, the closing identity read shows the same live process, no cut |
| `partial_descriptor_cap` | the process holds more than 65,536 descriptors; the first 65,536 are read |
| `partial_list_cap` | the list's row cap (262,144) or name-byte cap (32 MiB) filled during this process |
| `partial_time_budget` | the time budget (D6) was spent between two descriptors |
| `partial_enumeration_error` | the descriptor directory could not be fully walked, or a describe call failed for a reason other than the descriptor closing (Linux) |
| `partial_name_cap` | a name filled its buffer (4,096 bytes of link text on Linux, the path buffer on macOS); that row's name is `oversized` |
| `refused` | the OS refused the open or the identity read |
| `exited` | the process was gone or exiting before the read began |
| `changed_during_read` | the closing identity read did not show the same live process, or the table read empty for a process that holds memory |
| `leader_exited` | the thread-group leader exited while other threads still run (Linux), so the leader's entry cannot stand for the process |
| `unreadable` | any other failure, the errno recorded in `error` |

On Windows `partial_enumeration_error` also covers a handle that could not be duplicated or that reads
`stalled`, `partial_name_cap` a name over 4,096 bytes of UTF-8 or one that overflowed the query's
buffer, and a `refused` or `unreadable` entry records a Win32 code. The stall wait
`kDescriptorProbeStall` is 250 ms and the parked cap `kMaxParkedDescriptorProbes` is 32. Both come
from one measured host (2026-12-16, Windows 11 x64, about 101,000 handles of which 4,500 to 4,700 were
File handles, an administrator token with the debug privilege, a program making the same calls):
answered queries took up to 136 ms, so a wait under about 150 ms would call healthy handles stalled,
and 22 distinct objects did not answer, the same number as LocalSystem. A healthy query slower than the
wait reads `stalled`.

A process cut more than one way reports the first cut the read met; a name cut is reported only when
nothing else cut it. A cut is never reported as `complete`.

The list has its own outcome: `listed`; `cut_process_cap` (more than 16,384 processes, the rest not
listed); `cut_list_cap` and `cut_time_budget` (the list stopped, `not_read` counts the processes not
reached and the entries read are kept; a limit of the whole list ends the list at the process that
reached it, whichever cut that process reports for itself); `failed` (the process enumeration did not finish or held no
process, or on Windows the handle snapshot could not be read or is malformed; `list_error` set, no
entries); `unsupported`. A listing that is not `listed` is never
reported as one, and a call that did not complete (`TimedOut`, `Busy`, `Abandoned`, `Rejected`)
returns an empty list with outcome `failed` and `list_error` 0.

### D6. Caps and the time budget

`kMaxDescriptorsPerProcess` 65,536; `kMaxDescriptorRows` 262,144 and `kMaxDescriptorNameBytes`
32 MiB over the whole list; `kDescriptorNameCap` 4,096 for one name; `kProcNetTableCap` 8 MiB for one
`/proc/net` table. A table that is unreadable, past its cap or holds a line that is not a line of the
table makes the endpoint join incomplete (`endpoint_tables_complete` false) and the sockets it would
have held read `unavailable`, not `not_in_tables`. The tables are read once, before any process is
walked, and the walk may run for three quarters of the deadline below. A missing IPv6 table is an
IPv6-less host, not a failed read. A TIME_WAIT or SYN_RECV line has inode 0 and belongs to no
descriptor.

`kOpenDescriptorsDeadline` is 30,000 ms. The deadline is counted from the call, so the wait for the
slot is inside it. The worker takes no new process or descriptor after three quarters of it, checked
before each process and before every 64th descriptor, so a cut listing returns inside the caller's
wait with the rows it has.

On Windows the stall waits come out of the same budget: the reader checks before every handle and
counts one stall wait as already spent, so it takes no further handle once less than a stall wait
remains before the three-quarters point.
`kWinEndpointTableCap` is 8 MiB for one owner-pid table; a table that could not be read makes every
socket row `unavailable`. The process and handle snapshots are each capped at 64 MiB; a handle snapshot
that is not a list makes the listing `failed`.

### D7. Support by OS

| | Linux | macOS | Windows |
|---|---|---|---|
| Answer | listing | listing | listing of File handles |
| Names | the link text; a deleted file's text ends in ` (deleted)`; a pipe is `pipe:[N]`, a socket `socket:[N]` | the vnode path; a pipe or socket has an empty name; kinds without a vnode (kqueue, shared memory and the like) are `other` and named by a closed label | the NT object name (`\Device\...`); an anonymous pipe, and a pipe client whose server closed, have an empty name |
| `object_id` | inode | vnode inode, pipe handle, socket id | none (0): the kernel object address is never reported |
| `link_state` | from the link count when the answer carries it, else `unknown` | from the vnode's link count; `unknown` for a pipe or socket | a file or directory: `unlinked` when delete-pending or with no link, else `linked`; other kinds `unknown` |
| Socket endpoints | joined by inode to the agent's own `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` | taken from the same libproc answer as the socket id | per process, in `pid_endpoints`, for the processes whose rows are returned; a row is `pid_only`, `not_in_tables` or `unavailable` |
| UNIX-domain sockets | `not_in_tables`, no path | `not_ip`, no path | a socket row in no owner-pid table: `pid_only` when its process has other endpoints, else `not_in_tables` |

The Windows kind comes from the device type and the standard information, never from the name: a socket
is the named-pipe device type whose standard query answers "not implemented", and a disk object that
refuses that query is a volume or raw disk (`device`). What the two cannot separate is `other`. The
socket rule is not a proof: any named-pipe-device object answering "not implemented" reads `socket`
(on the measured host all 179 such handles were `\Device\Afd`).

### D8. Rights used

No grant is added on any OS.

- **Linux:** the agent's own. It opens `/proc` and `/proc/<pid>` as directories without following a
  link, reads `stat` through the pid directory, lists `fd`, and asks `readlinkat` and `statx` about
  its entries. Reading another account's `fd` directory needs the ptrace access check ADR-3009
  describes; a process the agent may not inspect is `refused`.
- **macOS:** `proc_listallpids`, `proc_pid_rusage` (V2), `proc_pidinfo` (descriptor list) and
  `proc_pidfdinfo` (vnode, pipe and socket records). No task port is taken. What the OS refuses
  for the agent's account is `refused`.
- **Windows:** `OpenProcess` with `PROCESS_DUP_HANDLE` and `PROCESS_QUERY_LIMITED_INFORMATION` only,
  not inheritable, and no privilege is enabled. `DuplicateHandle` with no access and not inheritable;
  the queries are `NtQueryVolumeInformationFile`, `NtQueryInformationFile` and `NtQueryObject`. The
  duplicate right is strong (its holder can duplicate the target's own process handle and so gain full
  access to the process), so one translation unit takes it and the source gate holds it there. A
  process the account may not open is `refused`: on the measured host, 15 to 19 processes for the
  administrator token with the debug privilege, 152 to 159 for a restricted, medium-integrity token of
  the same account, and 17 for LocalSystem (7 more had exited). LocalSystem holds the debug privilege,
  so a process's access list does not limit the open; those refusals are the remaining limit.

## Consequences

- A consumer treats a row set as meaningful only for the outcomes that keep rows, and reads
  `not_read`, `refused` and `endpoint_tables_complete` before it says anything about what is absent
  from a listing.
- On Windows the first listing of a host with stuck objects waits one stall for each (measured: 5.7 s
  for the whole host as administrator and 5.9 s as LocalSystem, then 104 to 439 ms for later listings
  by the administrator's process while those probes stayed parked). A parked probe thread and its duplicate stay until the OS answers or the agent exits.
