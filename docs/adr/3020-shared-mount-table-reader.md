---
status: accepted
status-note: >-
  Ratified by the non-author approval of the pull request that added this ADR, as the `deciders` clause
  provides. Implementation is partial: the code listed under Migration debt does not yet meet the decision
  its row names.
date: 2026-12-22
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision). Ratified by PR approval from the engineering
  colleagues under the dev-branch protection rule (at least one non-author approval).
effective: >-
  Binding on merge for every change that reads the host's mount table or judges a path against it.
  Nothing in the product changes on merge beyond what the pull request states; the code under
  Migration debt is as it is until the work that moves it lands.
scope: >-
  agent: how the mount table is read, what a consumer may do with it, how a path is judged against it,
  and what a reader that cannot have the table answers.
builds-on: >-
  ADR-3008 (bounded OS calls in agent core), ADR-3012 (open descriptors of a process), ADR-3013 (shared
  walker framework)
related: ["3013-shared-walker-framework", "3012-open-descriptors-of-a-process", "3010-on-demand-certificate-discovery"]
context-refs: ["agents/shared/mount_table_read.hpp", "agents/shared/network_fstype.hpp", "agents/shared/proc_visibility.hpp", "agents/shared/macos_network_mounts.hpp", "agents/shared/local_path_policy.hpp", "tests/test_mount_guard_sibling_pin_lexical.py"]
---

# ADR-3020: One shared reader for the host's mount table

## Context

Several plugins and agent-core functions decide, from the host's mount table, whether a path may be
opened or what a volume is. A reader with its own file open, byte bound, rule for a line it cannot parse
and rule for two entries at one mount point gives a different answer from its neighbour on the same
host, and one that takes an unreadable table as "no network mounts" opens a path it should refuse.

ADR-3013 named one bounded reader, `read_mount_table` in `agents/shared/mount_table_read.hpp`, and the
consumers that already used it. This decision states what that reader owns, which consumers must use
it, how a path is judged against what it returns, and how the remaining direct readers are held to a
list that only shrinks.

## Decision

### D1. One reader, in three forms

`agents/shared/mount_table_read.hpp` owns every read of the host's mount table on Linux and macOS:

- **The table** (`read_mount_table(keep, max_kept)`): the entries a consumer keeps, each with its mount
  point, filesystem type and source; an overlay's entry also keeps its super options (the layers it rests
  on): the root overlay's always, any other overlay's while the table's overlay options total at most
  `kMaxOverlayOptionBytes` (8 MiB), and past that bound an overlay is kept without options, so a layer on it is
  unjudged, never local.
- **The strict network form** (`read_strict_network_mounts(max_total)`): the network mounts, or no answer
  at all. It is the form for a consumer that refuses on doubt.
- **The visibility form** (`read_proc_visibility(proc_fd, max_total)`): whether `/proc` hides other
  accounts' processes, judged from the super options of the `/proc` entry through `hidepid_visibility`
  (`proc_visibility.hpp`), the one judge of those options.

macOS has one call, `read_macos_network_mounts` (`macos_network_mounts.hpp`): one
`getmntinfo_r_np(MNT_NOWAIT)` and no other mount-table call.

### D2. The OS call is an injected boundary

Every form is a pure function over a `ReadChunk` (bytes, zero at the end, or -1 with `errno`). The
Linux shell opens `/proc` once, the agent's own numeric process directory and `mountinfo` in turn, none
followed, and hands the chunk reader to the pure form. A unit test feeds fixture bytes and opens
nothing. `own_proc_visibility` in agent core opens the `/proc` directory it already holds and passes the
descriptor in.

### D3. Bounds

The table is read up to `kMaxMountTable` (256 MiB) and keeps at most `kMaxKeptMounts` (16,384) distinct
mount points. A line over the line bound, a read error, a table over either bound and a table with no
entry are each a failed read. A consumer may pass a smaller total (the strict form for the certificates
plugin takes 16 MiB).

### D4. What a failed read is

A table that cannot be had in full (a failed read, a bound passed, no entry at all) is a failed read: the
table form answers no table, the strict form answers no mounts, and the visibility form answers `unknown`.
A line the parser refuses (an unterminated last line included) is handled by form: the strict and visibility
forms abandon the read, and the table form returns the entries it parsed together with a count of refused
lines (`MountTable::malformed`), which the consumer acts on when it is not zero. No form turns a failed read
into an empty list. A consumer answers its own refusal: the certificates shells refuse the path,
`privacy_permissions` on macOS reads no source and answers a failure row, the runtimes, middleware and
similar inventories answer a token and `CONSTRAINED`, `disk_actions` on Linux answers `UNAVAILABLE`. On a
non-zero count the certificates walk builds no volume plan, the `files` search and `package_files` answer
`failed` with `mount_table_unreadable`, `components` plans no roots, and `disk_actions` reports
`mountinfo_unread` where the action needs the mounts; the network-list consumers take the count through
`whole_mounts` and refuse. `imprint` is the one table consumer that uses the parsed entries: it plans from
them, marks the plan partial, and so reports no stored volume detached.

### D5. The last entry at a mount point holds it

When the table lists a mount point twice, the later entry replaces the earlier one (`keep_mounts`). A
device whose mount point a later mount covers is not listed as mounted there.

### D6. One matcher

A path is judged against the network mounts by `under_network_mount` and `touches_network_mount`
(`network_fstype.hpp`): a component-boundary test, in which a mount at `/` covers every path. The plugins
in the Consumers table that name this matcher call it, and the virtualization plugin's data-root test and
its socket-bind test are among them. Two tests sit outside it and are listed under Migration debt:
`local_path::posix_under_mount` (`local_path_policy.hpp`), the guard's test of a resolved path against its
refused mounts, with its callers, and the `components` plugin's own `within` in `plan_targets`.

### D7. A checked open judges the run-start mounts again

`LocalPathGuard` (`local_path_policy.hpp`) reads the table once at the start of a run and hands out its
refused mounts (`refused_mounts()`). The `ioc` and `procfetch` plugins build their `fs_walk::PosixFs`
from that set, so the checked open refuses a path on or under one of them with `ReadStatus::mount_refused`
before it opens anything, and `ioc` answers that refusal as `network_or_device`.

### D8. The direct readers are counted

`tests/test_mount_guard_sibling_pin_lexical.py` scans `agents/` outside `agents/shared`, `server/`,
`sdk/` and `common/` for a direct mount-table read (`/proc/mounts`, `/proc/self/mounts`,
`/proc/self/mountinfo`, `getmntinfo`, `getmntinfo_r_np`, `getmntinfo64`, `getfsstat`, `setmntent`, `getmntent`, `/etc/mtab`, and a bare
`mountinfo` open argument). A file with such a read must be on
a frozen list with the exact count per token. A count above the frozen one fails, and so does a count
below it, so the list only shrinks. The scan is lexical: a path assembled at run time is not seen.

## Consumers

| Consumer | Form | A failed read |
|---|---|---|
| `certificates` discover, scan, protocols (Linux and macOS shells) | strict network | path refused |
| `certificates` walk | table | no volume plan is built |
| `imprint` volumes (agent core's `read_walk_mounts`) | table | no volume plan is built; a refused line leaves a partial plan and no volume is reported detached |
| `files` search, `components` | table or network list; the path test is not D6's (Migration debt) | no candidate opened; token and `CONSTRAINED` where the plugin answers one |
| `runtimes` (Linux), `middleware`, `remote_access_audit` | network list, matcher of D6 (`remote_access_audit` takes the macOS call on macOS) | no candidate opened; token and `CONSTRAINED` where the plugin answers one |
| `runtimes` (macOS) | `read_macos_network_mounts`, matcher of D6 | token and `CONSTRAINED`; the walk runs (Migration debt) |
| `pkg_inventory` (macOS) | `read_macos_network_mounts`, matcher of D6 | no home is opened; token and `CONSTRAINED` |
| `virtualization` runtime posture | network list, matcher of D6 | the plugin's own refusal row |
| `disk_actions` volumes (Linux) | table, bounded as D3 | `UNAVAILABLE` |
| `privacy_permissions` (macOS) | `read_macos_network_mounts` | the `mounts:getmntinfo_failed` failure row beside the location `unsupported` row; no source is read |
| `own_proc_visibility` (agent core) | visibility form | `unknown` |
| `ioc`, `procfetch` | `LocalPathGuard::refused_mounts()` into `PosixFs` | guard refuses at start |
| `antivirus` products (Linux) | visibility form, `hidepid` 1 and `noaccess` counted as hidden | `unknown`: `CONSTRAINED`, `antivirus:processes_hidden` |

## What a network refusal does not cover

A path made reachable by a mount made after the run-start read; a network filesystem reached through a
stacked filesystem such as ecryptfs or a loop device over a network mount; a network filesystem type
the list in `network_fstype.hpp` does not name (a non-FUSE type). These stay open and are said so in
the plugin READMEs that rely on the refusal.

## Standing invariants

1. No code outside `agents/shared` reads the host's mount table unless it is on the frozen list of D8.
2. A table that cannot be had whole is a refusal or `unknown`, never an empty list. A refused line leaves the
   strict and visibility forms with no answer; the table form carries its count, and a consumer acts on it.
3. A mount point is held by its last entry.
4. A path is judged against network mounts by one matcher in every plugin the Consumers table names for it;
   the two exceptions are the rows of Migration debt under D6.
5. A checked open that was given the run-start mounts refuses a path on one of them before it opens.

## Trace

| Clause | Code | Test |
|---|---|---|
| D1, D2 | `agents/shared/mount_table_read.hpp` (`stream_mount_tables`, `read_proc_visibility_stream`), `agents/core/src/open_descriptor_read.cpp` (`own_proc_visibility`) | `tests/unit/test_mount_table_read.cpp`, `tests/test_open_descriptors_lexical.py` |
| D3, D4 | `mount_table_read.hpp` (`kMaxMountTable`, `kMaxKeptMounts`, `whole_mounts`) | `tests/unit/test_mount_table_read.cpp`, `tests/unit/test_disk_actions_linux_parsers.cpp` |
| D4 (privacy_permissions) | `privacy_permissions_macos.cpp` (`snapshot_mounts`, `run_collection`) | `tests/unit/test_privacy_permissions_macos_internals.cpp` |
| D5 | `mount_table_read.hpp` (`keep_mounts`) | `tests/unit/test_mount_table_read.cpp`, `tests/unit/test_disk_actions_linux_parsers.cpp` |
| D6 | `network_fstype.hpp`, `virtualization_legs.hpp`, `virtualization_runtime_parsers.hpp` | `tests/unit/test_virtualization_runtime_legs.cpp` |
| D7 | `local_path_policy.hpp` (`refused_mounts`), `ioc_plugin.cpp`, `ioc_examined.hpp`, `procfetch_plugin.cpp` | `tests/unit/test_local_path_policy.cpp` |
| D8 | `tests/test_mount_guard_sibling_pin_lexical.py` | the same file's mutation self-tests |

## Migration debt

Shipped behaviour that does not meet a decision above. A change that removes a row deletes it; a row is
never added for new code.

| Decision | Shipped behaviour that does not meet it | Where |
|---|---|---|
| D1, D8 | A direct read of `/proc/mounts`, `/proc/self/mountinfo`, `getmntinfo_r_np` or `getfsstat` with its own bounds and parse. | `agents/core/src/dex_linux_collector.cpp`, `agents/plugins/echo/src/echo_mapdrive_collector.cpp`, `echo_removable_collector.cpp`, `echo_removable_diskarb.mm`, `agents/plugins/files/src/files_actions.cpp`, `agents/plugins/filesystem_posture/src/filesystem_posture_linux.cpp`, `agents/plugins/process_introspect/src/process_introspect_linux.cpp`, `agents/plugins/vuln_scan/src/config_checks.hpp` |
| D4, invariant 2 | A walk that opens candidate paths when the mount table cannot be read. | `agents/plugins/runtimes/src/runtimes_macos_parsers.hpp` |
| D6, invariant 4 | A path judged against the mounts by a matcher other than the one of D6. | `agents/shared/local_path_policy.hpp`, `agents/shared/fs_walk_posix.hpp`, `agents/core/src/file_content_write.cpp`, `agents/plugins/files/src/files_actions.cpp`, `agents/plugins/files/src/file_search_request.hpp` |
| D6, invariant 4 | A path judged against the mounts by a matcher of the plugin's own. | `agents/plugins/components/src/component_fs_posix.cpp` |
| D7 | A default-constructed `PosixFs` with no run-start mounts. | `agents/plugins/processes/src/processes_plugin.cpp`, `agents/core/src/open_descriptor_hash.cpp` |
