---
status: accepted
date: 2026-11-29
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision; rulings on #8072, 2026-11-27 and
  2026-11-28). Ratified by PR approval from the engineering colleagues under the dev-branch
  protection rule (at least one non-author approval).
effective: >-
  Binding on merge for the packaged Linux agent unit (`deploy/systemd/yuzu-agent.service`): the
  two capabilities, the system call block and the settings D3 lists. No further capability is
  added to that unit without a security review recorded in an ADR.
scope: >-
  agent, Linux packaging: what the packaged agent unit grants the agent process, what it blocks,
  what a process the agent starts can hold, and how an operator opts out
builds-on: >-
  ADR-3007 (OS-activated read helpers; the narrower pattern considered here)
related: ["3007-os-activated-read-helpers", "3002-acquisition-ladder"]
context-refs: ["deploy/systemd/yuzu-agent.service", "scripts/test/agent-unit-capcheck.sh", "tests/test_firewall_read_wiring_lexical.py", "agents/core/src/main.cpp", "agents/shared/proc_access.hpp", "agents/shared/local_path_policy.hpp", "agents/plugins/files/src/filesystem_reserved_paths.hpp", "docs/agent-privilege-model.md", "docs/user-manual/upgrading.md"]
---

# ADR-3009: `CAP_SYS_PTRACE` on the packaged Linux agent

This is the security review record and the risk acceptance for the grant.

> **Amended by [ADR-0083](0083-cap-perfmon-on-the-packaged-linux-agent.md) (2026-12-31).** The
> packaged unit holds a third capability, `CAP_PERFMON`. That changes `effective` (now three
> capabilities), D1 (the capability list and
> mask, now `0000004000080004`), D4 (the opt-outs, now five; dropping `CAP_SYS_PTRACE` also drops
> `CAP_PERFMON`) and the mask that the capability check in Verification asserts. The text below is the
> original record of the two-capability unit. Everything else in it stands.

## Context

The packaged Linux agent runs as `yuzu-agent` and held one capability, `CAP_DAC_READ_SEARCH`.
Reading another account's `/proc/<pid>/exe`, `fd`, `environ`, `maps` or `mem` needs a ptrace
access check that this capability does not pass. So `processes.list_hashed` and `list_tree`,
`procfetch.fetch` and `netstat` attribution answered `CONSTRAINED`/`PARTIAL` as their steady state
(`agents/shared/proc_access.hpp`), a `/proc` mounted with `hidepid=2` hid other accounts' processes
from the agent, and #8068 could not proceed.

## Decision

### D1. The grant

The unit sets `AmbientCapabilities=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE` and
`CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE` (mask `0000000000080004`). It is on by
default. The `.deb` and `.rpm` copy the unit file verbatim, so there is no packaging code.

### D2. The block

The unit sets `SystemCallFilter=~ptrace process_vm_writev pidfd_getfd` with
`SystemCallErrorNumber=EPERM`: the three calls answer `EPERM` for the agent and for every process
it starts. `pidfd_open`, which the agent's subprocess runner calls, is not blocked. The block
removes three system calls. It does not make the grant read-only (see "What the block stops").

### D3. What stays, and what a process the agent starts can hold

- `NoNewPrivileges=true`.
- `clear_child_capabilities()` (`agents/core/src/main.cpp`): the agent clears its inheritable and
  ambient sets before any thread exists, and refuses to start if it cannot.
- No file capability on the agent binary.

Measured on the host below, from a parent in the agent's own state (both capabilities permitted
and effective, inheritable and ambient cleared):

- **An ordinary child** (a binary with no file capability) held nothing: `CapInh`, `CapPrm`,
  `CapEff` and `CapAmb` all zero, `CapBnd` `0000000000080004`, `NoNewPrivs` 1, `Seccomp` 2,
  `readlink /proc/1/exe` refused (`EACCES`), and `ptrace` of its own child `EPERM`.
- **A host binary that carries a file capability inside the bounding set** can hold it, depending
  on how it is run and on whether the file system it is on is mounted `nosuid` for the unit. The
  scratch binaries carried `cap_sys_ptrace+ep`, and `cap_dac_read_search,cap_sys_ptrace+ep`. "Run
  directly" is a fork and exec by the process in the agent's state; "from a child" is an exec by
  the ordinary child above.

| Unit settings measured | File system as the unit sees it | Run directly by the agent | Run from an ordinary child |
|---|---|---|---|
| As shipped | `nosuid` | nothing (`CapPrm` = `CapEff` = 0) | nothing |
| Drop-in `ProtectSystem=false`, `PrivateTmp=false` (no mount namespace), `NoNewPrivileges=true` kept | not `nosuid` | **holds the file's capabilities** (`0000000000080000`; `0000000000080004` for the two-capability file) | nothing |
| Drop-in `NoNewPrivileges=false` | not `nosuid` | holds the file's capabilities | holds the file's capabilities |
| Both drop-ins | not `nosuid` | holds the file's capabilities | holds the file's capabilities |

  In every row `CapInh` and `CapAmb` were zero, `CapBnd` was `0000000000080004` and the system call
  block was inherited (`Seccomp` 2, `ptrace` `EPERM`). `systemd.exec(5)` on that host says that
  with `NoNewPrivileges=`, when the service runs in a new mount namespace and SELinux is disabled,
  all file systems are mounted `MS_NOSUID`. On that host the `nosuid` mount is what left a
  directly run file-capability binary with nothing. `NoNewPrivileges=true` by itself did not: on a
  file system that is not `nosuid` for the unit, a binary the agent runs directly held what its
  file grants, up to both capabilities.

### D4. Opting out

Four drop-ins, given verbatim in `docs/user-manual/upgrading.md`: drop `CAP_SYS_PTRACE` alone;
remove the system call block alone; drop both capabilities; drop both capabilities and the
hardware table copy.

## Considered and rejected

- **A root read helper on the ADR-3007 pattern.** The narrower option: the agent would hold no
  ptrace access and a helper would return fixed data. ADR-3007's contract covers a helper with no
  input; a helper that takes a parameter (a pid) is outside it and would need its own contract.
- **No capability, keep the typed refusal.** Nothing new is exposed. Other accounts' processes
  stay partial or hidden, and #8068 stays blocked.

## Exposure

**With both capabilities every plugin in the agent process can read any file and any process's
memory, environment and descriptors.** That is root-equivalent for reading, and it includes
credentials other processes hold in memory. `capabilities(7)` also lists `get_robust_list(2)` and
`kcmp(2)` under `CAP_SYS_PTRACE`; neither was measured.

What each reader of caller-named paths or per-process `/proc` entries returns about another
account's process after the grant. The gate column is the action's definition (`auto` = permission
only, no approval; `role-gated` = approval gate).

| Reader | Gate | Of another account's process |
|---|---|---|
| `files` `read`, `search_content`, `exists`, `list_dir`, `search_dir`, `get_acl`, `get_signature`, `get_version_info`, on a `/proc/<pid>/` path | `auto` | `environ`, `mem`, `maps`, `smaps`, `smaps_rollup`, `numa_maps`, `cmdline`, `fd`, `fdinfo`, `map_files`, `auxv`, `stack`, `syscall`, `mountinfo`, `cwd`, `root`, `exe`, `stat`, `io`, `personality`, `wchan`, `pagemap` are refused when the caller's spelling or the resolved path has that name (`is_proc_secret_spelling`, `is_proc_secret_path`). `stat`, `io`, `personality`, `wchan` and `pagemap` are on the list because the kernel fills or serves them only after a ptrace access check (read from the kernel source at v6.12; the gate itself was not measured), so the grant would otherwise open them for other accounts. Measured 2026-11-29 on one host (kernel 6.18.58.1, WSL2), as a non-root service account under the packaged unit's sandbox (`NoNewPrivileges`, ambient `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`, the `SystemCallFilter` block), against pid 1 (root) and a process of a different account: a raw kernel open and read of `/proc/<pid>/stat`, `io`, `personality`, `wchan` and `pagemap` all succeeded (64, 64, 9, 1 to 17 and 64 bytes), so the refusal withholds data the kernel does serve to that account. That probe called the predicate (`is_proc_secret_path`) directly; it did not run the `files` plugin's actions. They are refused for every pid, including pids whose `stat` and `wchan` the kernel would serve. `mountstats` and `attr/*` are not on the list because, by the same source read (v6.12, not measured), neither is gated on that check: `mountstats` is protected by its owner-only file mode, and a read of `attr/*` is the security module's decision (the not-gated claim is read from source, not measured). The same 2026-11-29 probe found the kernel serves both to that account (`mountstats` 64 bytes, `attr/current` 7 bytes) and the predicate does not refuse them, so their omission is a ruling, not a gap. The list is enumerated, not closed: a `/proc/<pid>/` name that is not on it is served. |
| The same actions, on `exe`, `cwd`, `root`, `fd/<n>` or `map_files/<range>` of any pid, in any spelling (literal, relative, with `..` or `//`), or a path beneath one | `auto` | Refused **for every pid** before the path is resolved: the caller's spelling is made absolute and judged with `..` kept and with `..` folded. Measured before this check: another account's `exe`, `cwd`, `root` and `fd/<n>` stat and resolved to their targets for the agent with the grant (a descriptor target's type, size and content, a directory's entries), and `map_files/<range>` answered `EPERM` to `stat` and open, so the plugin never returned it. Pids that resolved before this change (same-account processes, any process on a root or dev agent) are refused now. The pure decision has unit rows |
| The same actions, on a route that spells no `/proc` name (a symlink elsewhere to one of those links) | `auto` | Refused by one `openat2(O_PATH, RESOLVE_NO_MAGICLINKS)` call, only on `ELOOP` (`crosses_procfs_magic_link`), after the existing existence check. **Measured on one host (kernel 6.18.58.1, WSL2), as root, outside the unit:** `ELOOP` for `exe`, `cwd`, `root` and `fd/<n>` of the process itself, its parent and pid 1, for a symlink elsewhere to `exe` and to `fd/<n>`, for a path beneath `cwd` or `root`, for `ns/pid` and for `/etc/../proc/self/exe`; success for `/etc/hostname`, `/tmp`, `/proc/self/status` and `/proc/1/status`. Another account's link under the unit's account was not run. It needs Linux 5.6 and no seccomp refusal of `openat2`; where either is missing this route is not refused and only the spelling check holds |
| `files` `file_hash` | `auto` | Reads the file in the agent process, through agent-core's bounded chunk read (`read_file_content_chunk`, ADR-3008), under the unit's capability set: it hashes any regular file of at most 10 GiB that `CAP_DAC_READ_SEARCH` lets the agent open, and answers with the SHA-256 and the byte count, never contents. The `/proc/<pid>/` name, link and symlink-route refusals of the three rows above apply to it, and so do the agent's reserved paths. Owner ruling 2026-12-17: the hash stays in the agent process under this grant |
| `files` `find_by_hash`, `replace` (`dry_run`), `search`, `package_files`; `content_dist` `upload_file` | `role-gated` | Whatever the caller-named path resolves to |
| `ioc` `check` | `auto` | A path whose spelling (both forms above) or resolved target is under `/proc`, `/sys` or `/dev` is refused (`pseudo_filesystem`); a symlink elsewhere to a `/proc` link is refused by the same probe, after the mount judge (the probe is measured, see the row above) |
| `processes` `list`, `query` | `auto` | Name, or the command line where `argv[0]` is an absolute path. World-readable before and after on a default `/proc`; **new** for other accounts where `hidepid` hid them (the `echo` process source reads the same command lines) |
| `processes` `list_hashed`, `list_tree`; `procfetch` `fetch` | `auto` | **New:** executable path and the hash of the running image (the intent of the grant) |
| `netstat` `netstat_list`, `attribution` | `auto` | **New:** which process owns a socket, and for `attribution` its executable path. Descriptor targets are read to match sockets and are not returned |
| `echo` process and network collectors | `auto` (queries) | **New:** socket owners; an executable path where a process runs from removable media |
| `process_introspect` `inspect` | `role-gated` | Numbers, masks and fixed tokens; **new** only where `hidepid` hid the process |

## What the block stops, and what it does not

Measured 2026-11-28 on one host: Ubuntu 26.04.1 LTS under WSL2, kernel
6.18.58.1-microsoft-standard-WSL2 x86_64, systemd 259 (259.9), libseccomp 2.6.0, Yama
`ptrace_scope` 1, no SELinux. The probe ran as `yuzu-agent` in a test unit carrying the shipped
unit's hardening (paths replaced, `Wants=`/`After=` removed), against scratch processes without
capabilities owned by another account (`nobody`) and by `yuzu-agent`. "Block removed" is the
`SystemCallFilter=` drop-in.

| From the agent process | Shipped unit | Block removed |
|---|---|---|
| `ptrace` with an invalid request on pid 0 | `EPERM` | `ESRCH` |
| `PTRACE_ATTACH` and `PTRACE_SEIZE`, either account, x86-64 entry and i386 entry (`int 0x80`) | `EPERM` | succeed |
| `process_vm_writev`, own pid, no iovecs, x86-64 and i386 entry | `EPERM` | returns 0 |
| `process_vm_writev`, one byte, either account | `EPERM` | writes |
| `pidfd_open`, either account, both entries | succeeds | succeeds |
| `pidfd_getfd`, either account, both entries | `EPERM` | returns a descriptor |
| `pidfd_getfd` on descriptor -1 | `EPERM` | `EBADF` |
| `/proc/<pid>/mem` opened for write, **other** account | `EACCES` (file mode) | `EACCES` |
| `/proc/<pid>/mem`, one byte written, **same** account | **writes** | writes |
| `process_vm_readv`; pid 1's `exe` link, `fd` list, `environ`, `maps`, `mem`; another account's `numa_maps` | read | read |
| Another account's `map_files`: list and `readlink` / open and `stat` of an entry | succeed / `EPERM` | the same |
| `/proc/<pid>/fd/<n>`, another account's mode `0600` file: open for read / write | **reads** / `EACCES` | the same |
| The same, an unsealed memfd (mode `0777`): open for write, then read | **writes** (the owner saw the change) | the same |
| The same, a pipe (mode `0600`): open for read / write | **reads, and the data is taken from its owner** / `EACCES` | the same |
| `/proc/<pid>/timerslack_ns`, another account: write | `EPERM` | `EPERM` |

So the descriptor route through `/proc/<pid>/fd` stays open: reading is possible in general, and
writing wherever the object's own mode allows it. `pidfd_getfd` being blocked does not close it.

With `CAP_SYS_PTRACE` dropped (the first opt-out), another account's `exe`, `cwd`, `root` and `fd`
links, `numa_maps`, `map_files`, `/proc/<pid>/fd` re-opens and `process_vm_readv` were refused, and
so was the same-account `mem` write (the target was not the writer's descendant, Yama 1). Under
`ProtectProc=invisible` the unit as shipped listed other accounts' processes; with
`CAP_SYS_PTRACE` dropped it listed none.

**Filter names.** On that host libseccomp resolved all three names, the unit loaded with no
warning, and `systemctl show -p SystemCallFilter` printed
`SystemCallFilter=~pidfd_getfd process_vm_writev ptrace`. systemd drops a name its libseccomp does
not know and still starts the unit: a made-up fourth name logged
`<unit file>:<line>: System call <name> is not known, ignoring.` (the same line from
`systemd-analyze verify`), and the unit ran with the other three. With the shipped unit alone an
operator checks with `systemctl show -p SystemCallFilter yuzu-agent` that the `~` list names all three. An
operator who applied the allow-list recipe (see Cost) sees an allow list with no `~` in which none of the
three appears.

**Not measured:** the `openat2` probe on another kernel, or for another account's link under the
unit's account; the `files` plugin's `read` and its other actions against another account's `/proc/<pid>` entry (the 2026-11-29 probe called `is_proc_secret_path` directly; the predicate's unit rows run as root against the test's own parent); another account's `stat`, `io`, `personality`, `wchan` and `pagemap` without the grant (no control run), and on any other host, kernel or account pair; `attr/*` other than `attr/current`, and `mountstats` on another host; a host with SELinux enforcing; systemd 239 (the oldest the unit names, itself
untested) and any other systemd or kernel version, including a kernel without `pidfd_getfd`;
aarch64; the x32 entry; an AppArmor profile; a `.deb` or `.rpm` install of the agent.

## Cost

- Every process the agent starts inherits the filter and none can lift it. Scripts and helpers run
  by the agent cannot use `strace`, `gdb` or any ptrace-based tool, cannot write another process's
  memory with `process_vm_writev`, and cannot take a copy of another process's descriptor with
  `pidfd_getfd`, a call sandbox and container supervisors use. A search of `agents/`, `scripts/` and
  `deploy/` finds no caller of the three outside the capability check; the one nearby call,
  `pidfd_open` in `agents/core/src/subprocess_runner.cpp`, is not blocked. The `SystemCallFilter=`
  drop-in removes the block.
- An operator drop-in that sets an allow list merges with the shipped deny list. Measured: with
  `SystemCallFilter=@system-service` alone, the unit's filter became `~pidfd_getfd ptrace`, so
  `process_vm_writev` was no longer blocked and the allow list was not applied. A drop-in that first
  resets (`SystemCallFilter=`), then sets the allow list, then repeats
  `SystemCallFilter=~ptrace process_vm_writev pidfd_getfd`, kept all three blocked.
- `processes.list_hashed` and `list_tree` now open and hash every account's process image.

## Risk acceptance

The rulings of the product owner on #8072, with their dates:

- 2026-11-27: grant `CAP_SYS_PTRACE` to the packaged agent, on by default, after the root-equivalence
  consequence and the helper alternative were stated.
- 2026-11-27: block `ptrace` and `process_vm_writev`. 2026-11-28: block `pidfd_getfd` as well.
- 2026-11-28, given after the measurements above, in the owner's words:
  - "Accept and record" for the same-account `/proc/<pid>/mem` write, the file-capability exception
    of D3, and the host families not measured (systemd 239 and SELinux enforcing are
    named; aarch64 was not put to the owner and stays under Not measured).
  - "Accept" for other accounts' command lines in `processes.list`, `processes.query` and the `echo`
    process capture on a host that hides other accounts' processes.
  - "Add a check" for an operator's `SystemCallFilter=` drop-in merging with the shipped list (see
    Verification).

- 2026-11-28, in the owner's words: "Accept and record" for the descriptor route (another account's
  open descriptors re-opened through `/proc/<pid>/fd`: a pipe read takes the data from its owner, an
  unsealed memfd is writable), as measured above.
- 2026-11-28, in the owner's words: "Accept" for the filesystem and `ioc.check` refusal of the
  `/proc/<pid>/{exe,cwd,root,fd/<n>,map_files}` spellings for every pid, including pids where they
  resolved before this change.

- 2026-11-29, in the owner's words: "Confirm the refusal" for the five names `stat`, `io`,
  `personality`, `wchan` and `pagemap` in the `files` and `ioc` reads, for every pid,
  including pids whose `stat` and `wchan` the kernel would serve.

The acceptance goes no further than those answers.

## Verification

- `scripts/test/agent-unit-capcheck.sh` (CI) asserts, on a live unit, the two-capability mask,
  `NoNewPrivs`, `Seccomp` 2, a cross-account `readlink`, `EPERM` from each of the three calls, the
  agent process's sets, and each opt-out as the upgrading guide prints it. The per-call probes are
  what catch a dropped filter name. It also applies two operator drop-ins that set an allow list
  and prints one `WARN` per call that no longer answers `EPERM` for the first (an allow list that
  merges with the shipped list is the host's systemd to define, so it is not a failure), and asserts
  `Seccomp` 2 and `EPERM` from all three calls for the second, the reset recipe printed in the
  upgrading guide.
- `tests/test_firewall_read_wiring_lexical.py` pins the two capability lines, the filter line, the
  errno line and `NoNewPrivileges=true`. Its `systemd-analyze verify` case matches systemd 259's
  wording for a name the unit's libseccomp does not know, `System call <name> is not known,
  ignoring.`, and so flags a host that drops one of the three names, by the unit's file name,
  before any agent is built. The wording of other systemd versions was not measured.
- `tests/test_files_reserved_wiring_lexical.py` pins the `/proc` spelling test and the
  `openat2` probe at their call sites in the `files` and `ioc` plugins, and
  `tests/unit/test_files_reserved_paths.cpp` and `tests/unit/test_local_path_policy.cpp` hold
  the pure rows and the Linux-only rows for them.
- The file-capability rows in D3 and the tables above are a recorded measurement, not a CI
  assertion.
