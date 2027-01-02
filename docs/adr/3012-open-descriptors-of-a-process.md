---
status: accepted
date: 2026-12-12
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision). Ratified by PR approval from the
  engineering colleagues under the dev-branch protection rule.
effective: >-
  Binding on merge for `read_open_descriptors`, `hash_open_descriptor`, `read_mapped_files`,
  `hash_mapped_file` and for any code that lists what a process has open or has mapped as code, or hashes
  a file behind one of those rows, on any OS. Narrowed by the
  scope note of 2027-01-02 in D3 (#11169).
scope: >-
  agent-core: what one listing of a process's open descriptors reports, the one identity check that
  decides whether its rows are returned, what the snapshot does not prove, the outcomes and caps,
  which OS answers what, the rights the listing and the hash of one descriptor's file use, and the same
  for the files a process has mapped as code
builds-on: >-
  ADR-3008 (bounded OS calls in agent-core)
related: ["3008-bounded-os-calls-in-agent-core", "3009-cap-sys-ptrace-on-the-packaged-linux-agent"]
context-refs: ["agents/core/include/yuzu/agent/open_descriptor_read.hpp", "agents/core/src/open_descriptor_read.cpp", "agents/shared/open_descriptors.hpp", "agents/shared/proc_net_sockets.hpp", "tests/test_open_descriptors_lexical.py", "tests/unit/test_open_descriptors_linux.cpp", "tests/unit/test_open_descriptors_macos.cpp", "tests/unit/test_open_descriptor_read.cpp", "agents/core/src/open_descriptor_read_win.cpp", "agents/core/src/open_descriptor_probe_lane.hpp", "agents/shared/open_descriptors_win.hpp", "tests/unit/test_open_descriptors_win.cpp", "tests/unit/test_open_descriptor_probe_lane.cpp", "agents/core/include/yuzu/agent/open_descriptor_hash.hpp", "agents/core/src/open_descriptor_hash.cpp", "agents/core/src/open_descriptor_reopen_win.hpp", "agents/shared/open_descriptors_hash.hpp", "tests/unit/test_open_descriptor_hash.cpp", "tests/unit/test_open_descriptors_hash.cpp", "agents/plugins/processes/src/processes_plugin.cpp", "agents/shared/win_tcp_state.hpp", "agents/core/include/yuzu/agent/mapped_file_read.hpp", "agents/core/src/mapped_file_read.cpp", "agents/core/src/mapped_file_read_win.cpp", "agents/core/src/mapped_file_hash.cpp", "agents/shared/mapped_files.hpp", "agents/shared/mapped_files_linux.hpp", "agents/shared/mapped_files_macos.hpp", "agents/shared/mapped_files_win.hpp", "tests/test_mapped_files_lexical.py", "tests/unit/test_mapped_file_read.cpp", "tests/unit/test_mapped_file_hash.cpp", "tests/unit/test_mapped_files.cpp"]
---

# ADR-3012: the open descriptors of a process

## Context

Agent-core counts a process's descriptors (`read_process_details`, ADR-3008) and describes none of
them. A later action that answers "which process holds this file" or "which process listens on this
port" needs each descriptor's number, kind, name and, for a socket, its endpoints, for one process or
for every process, in one bounded call. This decision is that primitive for Linux, macOS and Windows.

The first caller of the reader and the hash of D1 is the `processes` plugin's `open_files` action
(`agents/plugins/processes/src/processes_plugin.cpp`), the only file the lexical gate allows to name either. That
change decides which securable guards a listing of file names and socket endpoints: `Inventory`, the securable of
the plugin's other process listings, with no execute gate.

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

A Linux kernel without `statx`, or a seccomp profile that blocks it, fails the `statx` of every descriptor: the
descriptor gets no row, each process ends `partial_enumeration_error` with the errno recorded, and the listing
describes nothing on that host. A `readlinkat` or `statx` that answers `EINTR` is asked again up to three more times,
and a fourth `EINTR` is the failure above. `statx` is asked with `AT_NO_AUTOMOUNT`, so an entry that names an
automount point is described and never mounted.

The hash of what a descriptor names is a separate function, `hash_open_descriptor` (`open_descriptor_hash.hpp`,
ADR-3008 D6), with its own slot: it takes the process, the listing's start stamp and the descriptor number, and answers
the SHA-256 of the regular file's default data stream or the one cause it has none. It makes a new open of its own, so the
target's file position and descriptor flags are untouched, and it never opens a device, a FIFO or a socket. The reader
does not open what a descriptor names; the hash does, and only a regular file on a filesystem whose stamp is trusted
(ADR-3008 D6). The two are never one call, and on Windows the reader's translation unit makes the one attribute-only
reopen the hash needs (D8) and asks no data right. A listing and a hash can run together, since each has its slot; two
listings never overlap, so a parked probe belongs to an earlier listing's lane.

### D2. A row

A row holds the descriptor's `number`, its `kind` (`file`, `directory`, `pipe`, `socket`, `device`,
`other`), its `name`, an `object_id` (inode on Linux, vnode inode on macOS, pipe handle or socket id
where the OS gives one, and on Windows the file index of a disk file), a `link_state` (`linked`, `unlinked`, `unknown`), and for a socket an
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
identity. On Windows the file index is asked of the duplicate with `NtQueryInformationFile`
(`FileInternalInformation`, eight bytes) right after the name, and only for a File handle that names a disk
file: a handle of another kind, and an answer that is not exactly eight bytes, leave `object_id` 0.

**A mapped row.** `yuzu::agent::read_mapped_files(pid, deadline)` (`mapped_file_read.hpp`) is a second listing, on its
own slot: the files a process has mapped as code, in the same row model with kind `mapped`. `read_open_descriptors`
returns no such row. There is one row per distinct file (device, id and name) per process, never an address: a `name`, an
`object_id` with its device, a `link_state`, no number and no endpoint. A region gives a row on Linux when its
`/proc/<pid>/maps` line is executable, has an inode and names a path that starts with `/`; on macOS when the region is
executable, has an inode and has a path; on Windows when it is part of an image mapping (`MEM_IMAGE`), named by
`GetMappedFileNameW` in NT form. The listing reads no memory of the process. D3 applies: the rows are returned only when
the closing identity read shows the same live process.

**The Windows identity of a mapped row.** A mapping has no file handle and no file id, only the kernel's name for it.
These four rules bind:

1. An identity (file index and volume serial) must be recorded only between two equal reads of the mapping's kernel name
   around an attribute-only open of that name.
2. Only a name on a local disk volume (`\Device\HarddiskVolume<digits>\`) is opened.
3. A row without an identity keeps its name and is never hashed.
4. An identity is never carried between mappings or processes.

The rules rest on `GetMappedFileNameW` reporting the current name of the mapped file after that file is renamed;
`tests/unit/test_mapped_file_read.cpp` renames a mapped image, puts another file at the old name and checks the row.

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
  returned only when all three show the same creation time and neither shows the process exited. An exit is
  decided by `GetExitCodeProcess` alone: `STILL_ACTIVE` is running, whatever `GetProcessTimes` wrote, and any
  other code is an exit, only then is the exit time taken from `GetProcessTimes`; a process that exited with code
  259 reads as running. No handle is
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
| No descriptor at all | `changed_during_read` only when the process held memory at the opening stat and holds none, or an unreadable amount, at the closing stat (an exit releases the memory before the descriptors). A daemon that closed every descriptor keeps its memory and reads `complete` with zero rows; a kernel thread reads `complete` and empty | not applicable |
| The OS refused | `refused` | `refused` |
| Any other failed read | `unreadable`, the errno recorded | `unreadable`, the errno recorded |

| Windows event | Answer |
|---|---|
| W1: the pid is gone before it is opened | `exited` |
| W2: the creation time is not the process snapshot's | `exited`, nothing duplicated |
| W3: the first sample shows an exit code other than `STILL_ACTIVE` | `exited`, nothing duplicated |
| W4: the open is refused | `refused`, counted |
| W5: a handle closes before it is duplicated | no row, counted in `vanished` |
| W6: its value is reused for an object that is not a File | no row, counted in `vanished` |
| W7: its value is reused for another File | a row for what the value names when it is described, all from one duplicate |
| W8: the duplicate is refused or fails | no row, the code recorded (a refusal counted in `refused`), `partial_enumeration_error` |
| W9: a query does not answer in its stall wait | a row of kind `other`, counted in `stalled`, `partial_enumeration_error` |
| W10: the process exits or changes before the closing sample | `changed_during_read`, no rows |
| W11: a handle opens after the handle snapshot | not listed |
| W12: the pid is not in the process snapshot | `exited` |

**Scope note (2027-01-02, #11169).** This narrows the `effective` text. D3 continues to bind any code that
lists descriptors or hashes a file behind one. It does not bind code whose subject is a socket or a
connection, such as `processes.connections`. That code may return a row whose process was not confirmed, if
a declared field says so. The row may carry the reported PID and the traced name, but no path, hash, owner
or start token. For `processes.connections`, confirmed means the same PID, start stamp and name in both
listings and no program change seen; a process that has exited but is not yet reaped can still be confirmed.
`netstat.attribution` predates this note and is not decided here. Like the rest of this ADR, the note is
ratified by PR approval.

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

  **Decision, 2026-12-22: the limit stays.** A UNIX-domain socket reads `not_in_tables` with no path and no peer, and
  the socket family is still not proved by the reader. Two ways to lift it were weighed and not taken:
  - *Read `/proc/net/unix`.* The table is one text row per UNIX-domain socket on the host, in the agent's own
    mount namespace, with no row count to bound it by and no way to tell a complete read from a cut one. Its
    path column is untrusted text (it may hold any byte but NUL, including newlines and `|`), and its cut
    would have to read as partial in every consumer. That is the unbounded text read the four IP tables are
    kept clear of.
  - *Ask the kernel through a netlink socket diagnostic (`sock_diag`).* It names the family and the path of one
    socket by inode, but it is a new socket the agent opens, a dump whose size the kernel chooses, and a
    syscall surface no other part of this primitive uses. It adds a second way to learn a socket's
    identity beside the descriptor the reader already holds.

  What would reopen it: a consumer that needs the path to answer its question (the planned `unix_sockets`
  plugin, #972, is the one named), together with a fixed-size, kernel-bounded read that reports its own
  completeness. Until then a UNIX-domain socket is a socket row with no endpoint.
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
  object open, so the object's last close can then happen in the agent. A probe is named by the handle's
  own process id, creation time and value, and the reader reads no kernel object address at all. A new
  duplicate is compared with every parked one, on the probe thread and before any query, with
  `CompareObjectHandles` (resolved by name beside the NT entry points): a duplicate of the same object a
  parked probe holds is not queried and reads `stalled`, and it is closed on that probe thread, so a close
  that blocks holds that thread and counts against the cap, never the listing's worker. A probe that was
  retired before its thread started asks nothing.
- **Windows: the reader's own duplicates.** A duplicate is a handle of the agent process, so a
  listing that reads that process meets it. The probe job holds the name of its duplicate, the agent's pid
  and the handle value, before the duplicate is made, and the name ends before the close starts. An entry that names one,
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
  it there. The list still reads `listed`. The cap counts the parked threads and the asks in flight
  together, taken from the registry before a job exists, so the listing's lane and the hash's reopen
  lane, which share the registry, cannot park past it.
- **Windows: what a parked duplicate holds for its owner.** A parked duplicate did not block the owner's
  delete or rename of the file, except where the owner had opened the file with `FILE_SHARE_NONE`, where it
  held them until the duplicate was released (measured 2026-12-18 on one Windows host, OS build 26300, NTFS,
  an elevated administrator token; LocalSystem and a service account were not measured). An attribute-only
  handle of the agent's own never blocks another holder.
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
  snapshot. They name a pid, not a handle. An AF_UNIX socket is a socket row and is in none of them. A table
  is sized by one call and filled in at most two attempts, since it can grow between them; a table that
  grew past its size on both attempts, or past `kWinEndpointTableCap`, reads as unread and makes every
  socket row `unavailable`. An IPv6 endpoint carries its zone (`%<scope>`) when its scope id is not zero, so a
  link-local endpoint on one interface differs from the one on another.
- **Windows: what `complete` covers.** A handle that closed, or whose value was reused for an object that is not a
  File, before it was duplicated has no row and is counted in `vanished`; neither makes the entry partial. A refused
  duplicate has no row, is counted in `refused` and makes the entry `partial_enumeration_error`; a name or type
  query the OS refused keeps its row with the cause named, is counted in `refused` and does not change the
  outcome. A process that changed during the walk has no rows and carries no `refused` count. `complete` is
  therefore not "every handle was read": a consumer reads `vanished` and `refused` beside the outcome.
- **macOS: the descriptor kinds measured.** EBADF and ENOTSUP from `proc_pidfdinfo` are read as a descriptor that
  closed, and the row is dropped. A lab program that is not committed holds one live descriptor of each
  kind that needs no private interface and lists the process twice, then sweeps every process twice. On one Mac
  host, as a normal user (789 pids, 582 listed on both passes, 204 refused with `EPERM`): vnode 5,855, socket 803
  and pipe 300 live asks, and none answered EBADF or ENOTSUP on either pass (64 vnode asks answered `EPERM`,
  which the reader keeps as a named row); pshm, psem, kqueue, netpolicy, channel and nexus descriptors were listed
  with no ask made. Not covered: the `atalk` and `fsevents` kinds (no fixture; fsevents is counted in the sweep
  as root only) and a run as root. The root run is not measured. No descriptor answered either error on two passes, so the reader keeps its rule: both errors drop the row
  as a descriptor that closed.

**The mapped listing.** A mapping made or removed during the walk can be listed or missed. On top of that:

- **An `exec` during the walk** reads `changed_during_read` where the closing read sees it: on macOS a different image
  UUID, on Linux a difference in the start-code, end-code or start-stack address of `stat`. Not seen: on macOS a process
  that runs the same image again, on Linux a process whose three addresses do not move (address randomisation off). A
  Windows process keeps its image.
- **Windows: the two name reads are not one atomic read.** A local actor who can rename files in the image's folder, and
  alternates two files between the reads, can make one listing identify the other file.

  **Decision, 2026-12-28: the gap stays.** Closing it needs a data-right open that denies delete sharing while the agent
  holds it, which would fail other programs' renames and start on-access scans, against the D8 rule that the agent's
  handle neither reads nor delays another holder.
- **macOS: the dyld shared cache.** On the measured host (macOS 27.3.1) a process listing held its executable and the
  libraries loaded from their own files, and no row for a system library served from the shared cache.
- **Linux: the text of a path.** The kernel marks a deleted file with ` (deleted)` and writes a newline as `\012`, so a
  file whose own name ends in the one reads `unlinked`, and a name that holds the other reads with a newline there.
- **The digest is of a file on disk**, never of pages in memory. The path is resolved as the agent sees it: a file
  reachable only in another mount namespace is `path_unavailable`, as is one whose `maps` device differs from its
  `stat` device (btrfs subvolumes); an overlay file is `unverifiable_filesystem`.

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
and 22 distinct objects did not answer for the administrator token and 22 for LocalSystem. A healthy
query slower than the wait reads `stalled`. The reopen of the hash has its own stall wait,
`kDescriptorReopenStall` (1000 ms), held under the hash's base deadline by a `static_assert`; it has not yet
been measured alone (ADR-3008 D6).

A process cut more than one way reports the first cut the read met; a name cut is reported only when
nothing else cut it. A cut is never reported as `complete`.

The list has its own outcome: `listed`; `cut_process_cap` (more than 16,384 processes, the rest not
listed); `cut_list_cap` and `cut_time_budget` (the list stopped, `not_read` counts the processes not
reached and the entries read are kept; a limit of the whole list ends the list at the process that
reached it, whichever cut that process reports for itself); `failed` (the process enumeration did not finish or held no
process, or on Windows the handle snapshot could not be read or is malformed; `list_error` set, no
entries). A listing that is not `listed` is never
reported as one, and a call that did not complete (`TimedOut`, `Busy`, `Abandoned`, `Rejected`)
returns an empty list with outcome `failed` and `list_error` 0.

A mapped listing ends each process in the same outcomes and has the same list outcomes. `partial_descriptor_cap` covers
more than 4,096 distinct files, more than 1,048,576 regions and, on Linux, a `maps` file over 16 MiB, which gives that
process no row; `partial_enumeration_error` covers a region query or a mapping name that did not answer and a `maps` line
that does not parse, counted in the entry's `unlisted`; `partial_name_cap` covers a name of 4,096 bytes or more.

The hash of a mapped row (`hash_mapped_file`) answers `path_unavailable` for a row with no identity (nothing is opened),
for a path that is gone or goes through a link and for a file of another identity. On Windows a name off the local disks
is `unverifiable_filesystem` with nothing opened (the name is judged before the identity, which a listing does not
record for such a name), and a refused attribute open is `permission_denied`. Its other causes
are those of `hash_open_descriptor` over a regular file.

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
wait with the rows it has. ADR-3008 D6 needs the constant to be at least four times the worst healthy
listing: 7,500 ms is that mark, and the worst first listing measured was 5,859 ms (as LocalSystem, with a 250 ms
stall wait), so a host that measures a healthy listing over 7,500 ms raises the constant. The listing's cut is
`time_budget_spent` (`bounded_wait.hpp`); the hash does not use it and stops at its own stop time, checked inside the
bounded stream hash.

On Windows the stall waits come out of the same budget: the reader checks before every handle and
counts one stall wait as already spent, so it takes no further handle once less than a stall wait
remains before the three-quarters point.
`kWinEndpointTableCap` is 8 MiB for one owner-pid table; a table that could not be read makes every
socket row `unavailable`. The process and handle snapshots are each capped at 64 MiB; a handle snapshot
that is not a list makes the listing `failed`.

A mapped listing holds `kMaxMappedFilesPerProcess` 4,096 distinct files of one process, reads `kMapsReadCap` 16 MiB of one
`maps` file and asks about `kMaxRegionSteps` 1,048,576 regions of one process, inside the same row, name-byte and name
caps over the whole list. `kMappedFilesDeadline` is 30,000 ms, and the walk takes no new process or region after three
quarters of it (ADR-3008 D6 has the measurement). `hash_mapped_file` has the byte and deadline clamps of
`hash_open_descriptor` and shares its slot and its one-action digest cache.

### D7. Support by OS

| | Linux | macOS | Windows |
|---|---|---|---|
| Answer | listing | listing | listing of File handles |
| Names | the link text; a deleted file's text ends in ` (deleted)`; a pipe is `pipe:[N]`, a socket `socket:[N]` | the vnode path; a pipe or socket has an empty name; kinds without a vnode (kqueue, shared memory and the like) are `other` and named by a closed label | the NT object name (`\Device\...`); an anonymous pipe, and a pipe client whose server closed, have an empty name |
| `object_id` | inode | vnode inode, pipe handle, socket id | the file index of a disk file; 0 for every other kind: the kernel object address is never reported |
| `link_state` | from the link count when the answer carries it, else `unknown` | from the vnode's link count; `unknown` for a pipe or socket | a file or directory: `unlinked` when delete-pending or with no link, else `linked`; other kinds `unknown` |
| Socket endpoints | joined by inode to the agent's own `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` | taken from the same libproc answer as the socket id | per process, in `pid_endpoints`, for the processes whose rows are returned; a row is `pid_only`, `not_in_tables` or `unavailable` |
| UNIX-domain sockets | `not_in_tables`, no path | `not_ip`, no path | a socket row in no owner-pid table: `pid_only` when its process has other endpoints, else `not_in_tables` |

On Windows the state name of a TCP endpoint comes from `agents/shared/win_tcp_state.hpp`
(`win_tcp_state_name`), the one table of the names `CLOSED`, `LISTEN`, `SYN_SENT`, `SYN_RECV`, `ESTABLISHED`,
`FIN_WAIT1`, `FIN_WAIT2`, `CLOSE_WAIT`, `CLOSING`, `LAST_ACK`, `TIME_WAIT` and `DELETE_TCB` that the `netstat` and `echo`
plugins read as well, so a consumer of the listing, the `processes` plugin's `open_files` action among them,
shows one spelling of a state wherever it comes from.

The Windows kind comes from the device type and the standard information, never from the name: a socket
is the named-pipe device type whose standard query answers "not implemented", and a disk object that
refuses that query is a volume or raw disk (`device`). What the two cannot separate is `other`. The
socket rule is not a proof: any named-pipe-device object answering "not implemented" reads `socket`
(on the measured host all 179 such handles were `\Device\Afd`).

The mapped listing and its hash:

| | Linux | macOS | Windows |
|---|---|---|---|
| Source | `/proc/<pid>/maps` | `proc_pidinfo(PROC_PIDREGIONPATHINFO)`, one region at a time | `VirtualQueryEx` and `GetMappedFileNameW` |
| Name | the path; a deleted file's text ends in ` (deleted)` | the vnode path | the NT object name |
| `object_id` | the line's inode and device | the region's vnode inode and device | the file index and volume serial, under the D2 rules; else 0 |
| `link_state` | from the ` (deleted)` text | from the vnode's link count | `unknown` |
| Digest | yes | yes | yes, for a row with an identity on NTFS |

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
  the queries are `NtQueryVolumeInformationFile`, `NtQueryInformationFile` (the standard information and, for a disk file, the
  file index) and `NtQueryObject`. The
  duplicate right is strong (its holder can duplicate the target's own process handle and so gain full
  access to the process), so one translation unit takes it and the source gate holds it there. A
  process the account may not open is `refused`: on the measured host, 15 to 19 processes for the
  administrator token with the debug privilege, 152 to 159 for a restricted, medium-integrity token of
  the same account, and 17 for LocalSystem (7 more answered error 87, which `OpenProcess` gives for a pid
  that is not running; that they had exited is inferred, not shown). LocalSystem holds the debug privilege,
  so a process's access list does not limit the open; those refusals are the remaining limit.

The hash (`hash_open_descriptor`) adds no grant on any OS and asks of another process nothing the listing does not:

- **Linux:** the agent's own. It holds `/proc/<pid>` and its `fd` directory, pins the descriptor with an `O_PATH`
  `openat` (no right to read it), judges the pin, and opens the object once for reading through
  `/proc/self/fd/<pin>`. Another account's `fd` directory needs the ptrace access check of ADR-3009; a process the
  agent may not inspect is `permission_denied`.
- **macOS:** `proc_pidinfo` and `proc_pidfdinfo` for the descriptor's vnode record, then one open of the record's
  path by the checked opener, which follows no link and judges the opened file's filesystem. No task port is taken.
- **Windows:** the same two process rights as the listing and no privilege. The one translation unit that holds
  `PROCESS_DUP_HANDLE` makes one duplicate (no access, not inheritable) and one `ReOpenFile` of it asking
  `FILE_READ_ATTRIBUTES` and `SYNCHRONIZE` with full sharing, closes the duplicate on its probe thread, and asks no
  data right: that handle can neither read nor delay another holder of the file. The data right,
  `FILE_READ_DATA`, `FILE_READ_ATTRIBUTES` and `SYNCHRONIZE` with full sharing, is asked by a second `ReOpenFile` made from the agent's own
  attribute handle, in agent-core's held-file hash body, and the hash is made from that handle only. A request
  carries the identity the listing gave: the file index and the volume serial on Windows, the inode and the device
  on Linux and macOS. It is compared before the object's type is judged, so another object under the same number,
  of whatever type, is `descriptor_reused`; on Linux and macOS a value that is 0 is not compared. On Windows the
  compare is made on the agent's own handle (`GetFileInformationByHandle`) before the data reopen, and a request
  that carries 0 as the file index or as the volume serial is refused as `descriptor_reused`. That refusal is made on
  the agent's own handle, so what the reopen answers comes first: ADR-3008 lists those exceptions with the
  refusals made before the first byte is read. The descriptor hash
  opens nothing by id or by path: `OpenFileById` would open the main stream when the handle names a named one. A file
  the owner opened with `FILE_SHARE_NONE` refuses the data reopen with `ERROR_SHARING_VIOLATION`, and the answer is
  `sharing_violation`. Measured 2026-12-18 on one Windows host (OS build 26300, NTFS, an elevated administrator
  token); LocalSystem and the virtual service account were not measured.

The mapped listing and `hash_mapped_file` add one right, on Windows:

- **Linux:** the agent's own. It opens `/proc` and `/proc/<pid>` without following a link and reads `stat` and `maps`;
  reading another account's `maps` needs the ptrace access check of ADR-3009, and a process the agent may not inspect is
  `refused`.
- **macOS:** `proc_listallpids`, `proc_pid_rusage` (V2) and `proc_pidinfo(PROC_PIDREGIONPATHINFO)`. No task port is taken.
- **Windows:** one `OpenProcess` per process with `PROCESS_QUERY_LIMITED_INFORMATION` and nothing else, not inheritable,
  the limited query right of the other listings. Microsoft's page for `VirtualQueryEx` names the wider
  `PROCESS_QUERY_INFORMATION`; the narrower right is relied on as measured on a Windows host. A refused open reads
  `refused`, and a refused region query ends the entry `partial_enumeration_error` with the failure counted in
  `unlisted`, never an unmarked shorter list. An endpoint-security product can log the open. No memory is read or
  written, no handle is duplicated and no privilege is enabled. A file is opened by its kernel name for `FILE_READ_ATTRIBUTES` and `SYNCHRONIZE` only, with full sharing and
  no reparse point followed.

`hash_mapped_file` takes no process: nothing of the process is read after the listing. It opens the listed path and hashes
only a file of the listed identity: on Linux and macOS through the checked opener, which follows no link and judges the
opened file's filesystem; on Windows by an attribute-only open of the NT name, then the descriptor hash's own-handle
checks and data reopen. `tests/test_mapped_files_lexical.py` holds the calls of these units in source text.

## Consequences

- A consumer treats a row set as meaningful only for the outcomes that keep rows, and reads
  `not_read`, `refused` and `endpoint_tables_complete` before it says anything about what is absent
  from a listing. It also reads each entry's own outcome (every `partial_*` outcome says part of what the process
  holds was not read or not named, and on Windows `partial_enumeration_error` is also what a refused duplicate or a handle that reads `stalled`
  leaves), the entry's `stalled` count and, on Windows, its `vanished` count: none of them is a row, and none
  is shown by the list's own outcome `listed`.
- A consumer that hashes a row's file passes the listing's start stamp and descriptor, reads the answer's cause
  before it reads a digest, and shows a cause through `descriptor_hash_field`. A digest is never half of an
  answer, and a refusal is not "the file has no hash".
- A consumer that hashes a mapped row passes the row's name as read with its `object_id` and device. An entry's `unlisted`
  count says that mappings are missing from its rows.
- On Windows the first listing of a host with stuck objects waits one stall for each (measured: 5.7 s
  for the whole host as administrator and 5.9 s as LocalSystem, then 104 to 439 ms for later listings
  by the administrator's process while those probes stayed parked). A parked probe thread and its duplicate stay until the OS answers or the agent exits.
