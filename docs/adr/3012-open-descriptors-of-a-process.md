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
context-refs: ["agents/core/include/yuzu/agent/open_descriptor_read.hpp", "agents/core/src/open_descriptor_read.cpp", "agents/shared/open_descriptors.hpp", "agents/shared/proc_net_sockets.hpp", "tests/test_open_descriptors_lexical.py", "tests/unit/test_open_descriptors_linux.cpp", "tests/unit/test_open_descriptors_macos.cpp", "tests/unit/test_open_descriptor_read.cpp"]
---

# ADR-3012: the open descriptors of a process

## Context

Agent-core counts a process's descriptors (`read_process_details`, ADR-3008) and describes none of
them. A later action that answers "which process holds this file" or "which process listens on this
port" needs each descriptor's number, kind, name and, for a socket, its endpoints, for one process or
for every process, in one bounded call. This decision is that primitive for Linux and macOS. Windows
answers `unsupported`: its handle leg is a separate change with its own rights and its own limits.

No plugin action calls the reader and no instruction row exists for it. Which securable guards a
listing of file names and socket endpoints belongs to the change that adds the action.

## Decision

### D1. One bounded function that describes and never reads

`yuzu::agent::read_open_descriptors(pid, deadline)` (`open_descriptor_read.hpp`) runs on its own
single-flight slot, `g_open_descriptor_slot`, under ADR-3008 D1 to D4: one exported function, the
worker owns every OS resource and the caller receives copied rows. `pid` names one process; without
it every process is read, up to `kMaxProcessDetailRows` (16,384).

The reader describes a descriptor and never opens, reads from, receives from, maps or sends a control
request to what it names. A pipe keeps its bytes and a file keeps its offset. Linux asks `readlinkat`
for the text of the link and `statx` for the type, inode and link count; macOS asks libproc for the
record of the descriptor's type. `tests/test_open_descriptors_lexical.py` pins the calls in source
text, and a unit case lists this process while it holds a pipe with unread bytes and a file at a
non-zero offset and checks both afterwards.

### D2. A row

A row holds the descriptor's `number`, its `kind` (`file`, `directory`, `pipe`, `socket`, `device`,
`other`), its `name`, an `object_id` (inode on Linux, vnode inode on macOS, pipe handle or socket id
where the OS gives one), a `link_state` (`linked`, `unlinked`, `unknown`), and for a socket an
`endpoint_state` (`joined`, `not_ip`, `not_in_tables`, `unavailable`) with an index into the list's
`endpoints`. `not_ip` is the OS's own word that the socket is not an IPv4 or IPv6 TCP or UDP one
(macOS). `not_in_tables` is Linux's answer for a socket that is in none of the four tables it reads
(D4); it is not proof that the socket is not an IP socket. `unavailable` means the answer could not
be read.

The name is the OS's text for the target, byte for byte: nothing is trimmed, decoded or escaped. An
empty name is a value (a pipe on macOS has none). A name the OS did not give is a cause (`oversized`,
`unreadable`), not an empty string. Two descriptors of one socket, in one process or in two, point at
one endpoint.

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

Nothing is re-resolved from a path after the pid directory is open, so a recycled pid or a planted
link cannot redirect a read.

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

A process cut more than one way reports the first cut the read met; a name cut is reported only when
nothing else cut it. A cut is never reported as `complete`.

The list has its own outcome: `listed`; `cut_process_cap` (more than 16,384 processes, the rest not
listed); `cut_list_cap` and `cut_time_budget` (the list stopped, `not_read` counts the processes not
reached and the entries read are kept; a limit of the whole list ends the list at the process that
reached it, whichever cut that process reports for itself); `failed` (the process enumeration did not finish or held no
process, `list_error` set, no entries); `unsupported`. A listing that is not `listed` is never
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

### D7. Support by OS

| | Linux | macOS | Windows |
|---|---|---|---|
| Answer | listing | listing | `unsupported`, `Completed`, no worker |
| Names | the link text; a deleted file's text ends in ` (deleted)`; a pipe is `pipe:[N]`, a socket `socket:[N]` | the vnode path; a pipe or socket has an empty name; kinds without a vnode (kqueue, shared memory and the like) are `other` and named by a closed label | none |
| `object_id` | inode | vnode inode, pipe handle, socket id | none |
| `link_state` | from the link count when the answer carries it, else `unknown` | from the vnode's link count; `unknown` for a pipe or socket | none |
| Socket endpoints | joined by inode to the agent's own `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` | taken from the same libproc answer as the socket id | none |
| UNIX-domain sockets | `not_in_tables`, no path | `not_ip`, no path | none |

### D8. Rights used

No grant is added on any OS.

- **Linux:** the agent's own. It opens `/proc` and `/proc/<pid>` as directories without following a
  link, reads `stat` through the pid directory, lists `fd`, and asks `readlinkat` and `statx` about
  its entries. Reading another account's `fd` directory needs the ptrace access check ADR-3009
  describes; a process the agent may not inspect is `refused`.
- **macOS:** `proc_listallpids`, `proc_pid_rusage` (V2), `proc_pidinfo` (descriptor list) and
  `proc_pidfdinfo` (vnode, pipe and socket records). No task port is taken. What the OS refuses
  for the agent's account is `refused`.
- **Windows:** none.

## Consequences

- A consumer treats a row set as meaningful only for the outcomes that keep rows, and reads
  `not_read`, `refused` and `endpoint_tables_complete` before it says anything about what is absent
  from a listing.
- The Windows handle leg, the ceiling on its handle snapshot and its privilege-model row are a
  separate change.
