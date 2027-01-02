---
status: accepted
date: 2026-11-26
owner: "@Doomgoose (Alex Young)"
deciders: >-
  @Doomgoose (author and product owner for this decision). Ratified by PR approval from the
  engineering colleagues under the dev-branch protection rule (at least one non-author
  approval).
effective: >-
  Binding on merge for new agent plugin code that makes a blocking OS call with no timeout of its
  own. The plugin-local bounded sites that exist at merge are frozen, not converted.
scope: >-
  agent: where a blocking OS call is time-limited, what owns its resources, how an unanswered or
  cut-short read is reported, and what a plugin may include
builds-on: >-
  ADR-3002 (acquisition ladder; the in-process native calls these reads make)
related: ["3002-acquisition-ladder", "0016-agent-daily-sync-framework"]
context-refs: ["agents/core/include/yuzu/agent/bounded_single_flight.hpp", "agents/core/include/yuzu/agent/bounded_status.hpp", "agents/core/src/bounded_run.hpp", "agents/shared/bounded_wait.hpp", "tests/test_bounded_os_call_lexical.py", "docs/cpp-conventions.md"]
---

# ADR-3008: bounded OS calls live in agent-core

## Context

A plugin's `execute()` runs on a worker of the agent's bounded dispatch pool, with no deadline. An
OS call that never returns keeps that worker; enough of them and the agent rejects every command
(#3925). `yuzu::shared::bounded_call` (`agents/shared/bounded_wait.hpp`) bounds the wait, not the
call: it abandons a detached thread. If that thread's code is in a plugin, the agent can unload the
plugin under it.

## Decision

### D1. One exported agent-core function per blocking call

- A blocking OS call with no timeout of its own is bounded in agent-core, which is never unloaded:
  one exported function per call.
- It is never bounded in plugin text: a detached thread in an unloadable plugin is a
  use-after-unload.
- The macOS file tag attribute calls (`fgetxattr` and `fsetxattr` on the descriptor the walk holds, ADR-3019 D10)
  have no exported function of their own: `read_walk_stamp` and `hash_walk_file` are the exported functions that
  bound them, so each call runs on the worker that opened the descriptor, under the volume's slot and the outer
  wait of those two functions (D6). `mac_file_tag.hpp` is internal to agent core, `walk_read.cpp` is its one
  includer under `agents/`, and no other file there spells either call
  (`tests/test_bounded_os_call_lexical.py`, item (w)).

Considered and rejected:

- **Pin the plugin module** (as the Echo offline-hive mount does). The module then stays loaded
  until process exit, and the abandoned thread still runs plugin code against plugin state, so
  every call site has to argue its own shutdown safety.
- **A timeout around `execute()` in dispatch.** A thread blocked in an OS call cannot be cancelled,
  so the agent could only abandon a thread that is running plugin code and holds the command
  context: the same unload hazard, for every plugin at once.

### D2. One shared driver

`bounded_single_flight.hpp` is the driver. Each function has its own process-wide slot, except the walk's
page, stamp and hash reads and the two journal reads (`read_usn_journal_position`, `read_usn_journal`), which
have one per volume (D6), and `hash_mapped_file`, which shares the slot of
`hash_open_descriptor` (ADR-3012). The deadline covers the wait for the slot and the
call together.

| Status | Meaning |
|---|---|
| `Completed` | The call returned within the deadline. It may still report an OS error. |
| `TimedOut` | No answer: the deadline passed, the call threw, or the budget was already spent. |
| `Busy` | A healthy call holds the slot; this caller started none. |
| `Abandoned` | An earlier call passed its deadline and its worker is still blocked; none started. |
| `Rejected` | The worker never ran: the outstanding-call ceiling refused, or setup failed. |

- At most one thread per function is ever abandoned.
- Recovery is automatic: the worker releases the slot when the OS call returns.
- Update (2026-12-15): a worker that returns after its caller gave up writes one line. `release()` reports whether
  the slot was abandoned, read under the slot's own mutex so it cannot race a caller timing out, and the driver
  takes an optional late-return callable that it calls once on the worker when it was. The shared bounded read
  (`run_bounded_read`) supplies one that logs `<read>: the abandoned read returned after <n> ms`: the read's name and
  the elapsed time, owned by value because the worker outlives the caller's frame, and never a path, a handle or an
  id. An operator can tell a read that stayed blocked from one that recovered. The line is written at information
  level; a callable that throws does not compile.
- The agent-core reads in D6 wait behind a healthy call, inside their own deadline. Several callers
  can want the same read (operator dispatch, Echo, daily sync), and an immediate `Busy` would turn
  a healthy overlap into a degraded answer on an unchanged host.
- A caller that waited runs its call on what is left of its deadline, and marks the slot abandoned
  when that runs out; later callers then answer `abandoned_call_pending` until the call returns.
  This is kept because a real hang started by a queued caller must be marked.
- `read_proc_snapshot_bounded` (macOS, its own slot, `kProcSnapshotDeadline` 5000 ms) keeps the
  immediate `Busy`: its documented `call_in_progress` answer does not change.
- Update (2026-11-28, #8071): the same function also serves the Windows leg (one process handle),
  with the same slot, the same constant and the same immediate `Busy`.
- Update (2026-12-13): `hash_file_handle_bounded` answers `Busy` at once and does not wait, like
  `read_proc_snapshot_bounded`. One hash can run for minutes on a deadline sized for its own file, so a
  wait behind another file's hash would spend the caller's budget and mark a healthy slot abandoned.
  Reversal: switch the call to `SlotWait::within_deadline`.
- Update (2026-12-15): a setup that fails on the calling thread (an allocation that throws, or ops that
  cannot be built) is `Rejected` in `hash_file_handle_bounded`, in `read_tag_ea_bounded` and
  `write_tag_ea_bounded`, and in `write_file_content`: no worker starts, and a handle call's duplicate closes
  on the calling thread. The tag attribute calls wait behind a healthy call inside their own deadline
  (`SlotWait::within_deadline`); `write_file_content` answers `Busy` at once, since one write runs for as long
  as its bytes need.
- Update (2026-12-16, ADR-3012): `read_open_descriptors` on Windows also uses a probe lane, one thread
  per listing that runs the queries on each duplicated handle. A query that does not answer inside its
  stall wait parks that thread and the listing starts another; at most 32 threads are parked across
  listings, each counted until its duplicate is closed. A parked thread is never joined, holds only its
  own state and its duplicate, ends when the OS answers, and nothing waits for it at process exit. A
  handle is duplicated only once a probe thread can take it, and that thread, not the slot's worker,
  closes the duplicate (D3): closing one can block for as long as the operation that holds the object
  (a pipe or a socket with a read pending, a file another process locked), which the agent cannot bound.
  That was measured on duplicates of a probe program's own handles, with the longest wait ending when the
  owning process ended; on a duplicate the reader made, a pipe end with a read pending kept exactly one parked probe through four listings of the process in a row: the first listing parked it, and the next three started no second probe (Measurement for `hash_open_descriptor`). The listing's worker
  releases the slot as usual. This is an exception to "at most one thread per function is ever
  abandoned" for this function only.
- Update (2026-12-18, ADR-3012): `hash_open_descriptor` on Windows runs one more kind of job on that
  lane, the reopen of a handle: one duplicate of another process's File handle, one attribute-only
  `ReOpenFile` of it (`FILE_READ_ATTRIBUTES` and `SYNCHRONIZE`, no data right), then the duplicate is closed
  on the probe thread. The lane's registry is the listing's, so the cap of 32 parked threads and the
  same-object comparison cover both, and an ask takes its place from the registry before any job exists:
  the parked threads and the asks in flight are counted together under the registry's lock, so two lanes
  cannot park past the cap. The stall wait `kDescriptorReopenStall` is 1000 ms and is held under
  `kDescriptorHashBaseDeadline` by a `static_assert`, so a reopen that does not answer reads `stalled`, not a
  driver timeout; the reopen is bounded by the measurement below (D6). A handle with the same process id, creation stamp and
  value as one a parked probe holds is not duplicated again and reads `stalled`; another value of the same object
  is duplicated, compared with the parked probes' duplicates on the probe thread and closed there, and reads
  `stalled` when a stuck probe holds that object. The exception above covers this function too.

### D3. The worker owns every resource

- The worker allocates and frees every OS buffer, COM pointer, COM apartment and handle on its own
  thread. Its arguments are its own copies.
- The caller receives copied plain data, so after a deadline there is nothing for it to release.
- A caller-held handle is duplicated on the calling thread, the only thread on which the source is known to
  be open. The duplicate is the worker's own copy: the worker closes it and the data handle on its own
  thread, inside its body, before it frees the slot. A call that is never admitted (`Busy`, `Abandoned`,
  `Rejected`, a spent budget) closes its unused duplicate on the calling thread.
- This covers COM (the VSS walk). It applies unchanged to a future `DeviceIoControl`, `ioctl` or
  IOKit call, each of which gets its own core function.
- Update (2026-12-16, ADR-3012): the duplicates `read_open_descriptors` makes of another process's
  handles on Windows are owned by the probe thread that queries each, never by the slot's worker or the
  caller: every duplicate is closed on a probe thread, so a close that blocks holds that thread, counted
  against the cap of D2, and not the slot.
- Update (2026-12-18, ADR-3012): the duplicate `hash_open_descriptor` makes of another process's handle
  on Windows is owned by the probe thread of the reopen and closed there before the answer is posted. What
  the answer carries is the agent's own file object, opened with attribute rights only: the worker owns it
  from then on, every later handle of the hash (the data reopen made from it) is the worker's, and each is
  closed on the worker's thread inside its body before the slot is freed. A reopen whose answer comes too
  late is closed where it was made. No handle of another process is held once the reopen has answered.

### D4. Reporting

- One cause vocabulary, `bounded_cause()`: `deadline_exceeded` (`TimedOut` and `Rejected`),
  `call_in_progress` (`Busy`), `abandoned_call_pending` (`Abandoned`).
- A read that did not complete is `CONSTRAINED` + `PARTIAL` and is never an empty success.
  `forward_bounded_failure()` writes `<prefix>:<cause>`; `shares` and `filesystem_posture` carry the
  same cause token through their own status writers.
- Echo skips the tick on a user or mapped-drive read that did not complete, and keeps its baseline.
- The `device_ci` daily-sync source skips the cycle on a section action whose answer's provenance, a
  comma-separated list, has a token ending in one of these causes (`carries_bounded_cause()`) or a
  token `subprocess_runner:deadline`, and on the required `memory` action whose answer's provenance
  has a token ending in one, and the stored record stands (ADR-0016).
- The `CONSTRAINED` rule above covers reporting actions. A dispatched Echo collect reports the
  events it recorded and sets no status; the skip shows in `echo.status` health and in `snapshot`.
- The return code follows each plugin's existing convention: an unanswered read returns 1 in
  `users`, `network_config` and `device_identity` `domain` and `ou`, and 0 in `shares`,
  `filesystem_posture` and `device_identity.site`.
- Completeness is separate from the deadline. An agent-core read that stopped at an entry cap or a
  page bound is `Completed` with `truncated` or `no_progress` set, and it is partial: reporting
  actions write the rows and mark them `CONSTRAINED` + `PARTIAL`, and Echo skips the tick and keeps
  its baseline.
- A multi-chunk content read (`yuzu::shared::fs_read::read_bounded`) that ends at its byte budget, its
  deadline or its stop hook before end of file answers `partial`, keeping its bytes and its resume offset;
  only a read that reached end of file answers `ok`. A consumer that needs the whole file takes `ok`, never
  the absence of a failure.
- `local_admins` and `group_members` write no member rows when a NetAPI call failed.
- `shares.list` pages inside the plugin (`read_share_page` answers one page and carries neither
  flag). Its paging rule predates this decision and is unchanged: the row cap keeps the rows; a
  listing that stops advancing, or has an unanswered page, writes no share rows and still reports
  `CONSTRAINED` + `PARTIAL`.
- `read_file_names_by_id` reports a partial batch per id, not with a flag: when it is `Completed`
  there is one entry per input id, an id it did not attempt carries 1460 (time budget) or 234
  (result size cap), and `processed` is the number attempted, so a caller resumes from
  `ids[processed]`. The first id is always attempted, so a `Completed` answer to a non-empty batch
  has `processed` of at least 1 unless `win_error` is set. `read_usn_enum_page` answers one page and
  carries neither flag.
- Every call re-opens its volume by name, so `read_usn_enum_page` and `read_file_names_by_id` each
  return `volume_serial`, read with `FSCTL_GET_NTFS_VOLUME_DATA` from the handle their data came
  from (a serial that cannot be read fails the call). The two journal reads carry no serial: a batch is asked for by
  journal id, and a journal with another id ends `id_mismatch`. A caller joins pages and names batches only
  while every `volume_serial` equals the first; otherwise the listing is incomplete. Two volumes
  cloned from one image share a serial.
- How a plugin reports an OS error that a call answered with is not decided here.

### D5. The plugin boundary

- Of the headers this decision adds, a plugin includes `bounded_status.hpp`, `binary_version_read.hpp`,
  `process_detail_read.hpp`, `account_name_read.hpp`, `open_descriptor_read.hpp`, `macos_firmlinks_read.hpp` and `path_stat_read.hpp` (each of which itself includes only `bounded_status.hpp` of this decision's headers),
  `file_content_read.hpp`, `file_content_write.hpp`, `efi_variable_read.hpp`, `walk_read.hpp`, `action_slot.hpp`,
  `luks_scan_read.hpp`, `pkgdb_changes_read.hpp`, `pkgdb_files_read.hpp`, `connection_evidence.hpp` and the `win_*.hpp` headers only (among them
  `win_profile_list_read.hpp`, read by the certificates `discover` and `scan` Windows shells), and
  `mapped_file_read.hpp`, which itself includes `open_descriptor_read.hpp` and `open_descriptor_hash.hpp`. It does not include
  `bounded_single_flight.hpp`. `action_slot.hpp` is not a bounded read: it keeps one process-wide slot per certificates
  action, held for a whole call by a guard whose destructor is the only release, with the slot built on the driver's
  single-flight slot and never destroyed, so it outlives every plugin image that touches it. Its two exported
  functions take no default argument and no `std::function`, and an id that names no action is not admitted.
- The Windows ProfileList and the `HKEY_USERS` subkey names are one read, `read_profile_list`: the walk of the list
  and a checked listing of the hive names, whose error is empty exactly when two consecutive walks listed the same
  names. The certificates plugin calls nothing else for them (`tests/test_bounded_os_call_lexical.py` refuses the
  unbounded helpers there). The plugins that still reach them through `enumerate_profile_list`,
  `enumerate_hku_subkeys_checked` or `with_user_hive` are `autoruns`, `echo`, `file_search`, `installed_apps`,
  `license_scan`, `msi_packages`, `privacy_permissions`, `registry`, `virtualization` and `vuln_scan`: each moves to
  the bounded read in its own change.
- One transitive exception: `process_introspect` includes `proc_snapshot_read.hpp` for its status
  type, and that header includes the driver. Instantiating the driver there does not compile
  (`YUZU_AGENT_CORE_CONSUMER`).
- Production functions take no default argument and no `std::function`. The `_for_test` seams are
  for test binaries.
- `read_hklm_values` is a generic read-only `HKEY_LOCAL_MACHINE` reader, not an allow-list. Its key
  and value names are compile-time constants in the caller, never operator input. There is one exception, the
  certificates `protocols` SQL Server source: it builds `<constant root>\<instance>\<constant tail>` from a child
  name it listed under the constant root with this reader, in both registry views. That name is admitted only
  through a closed validator in the caller (`valid_sql_instance_key`: letters, digits, `_`, `.` and `$`, 1 to 64
  bytes, no `..`, no leading or trailing dot), a test pins the validator, and the name is never operator input. A
  second consumer of a host-listed child name is a new decision, not a use of this exception.
- `bounded_wait.hpp` is superseded for plugin use. Agent-core and test binaries remain valid
  callers. Existing plugin-local sites are frozen by `tests/test_bounded_os_call_lexical.py` until
  each moves. The gate also refuses the listed direct Windows calls (`OpenFileById` among them), any
  spelling of `FSCTL_ENUM_USN_DATA`, `FSCTL_QUERY_USN_JOURNAL`, `FSCTL_READ_USN_JOURNAL`,
  `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL`, `FSCTL_GET_NTFS_VOLUME_DATA` or
  `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`, a
  direct include of the driver, a `_for_test` seam in plugin sources and any spelling of
  `read_file_content_chunk` in a plugin (its allow-list names three files of the certificates plugin:
  `certificates_file_leg.hpp`, the POSIX leg the `discover` and `scan` shells share, and
  `certificates_file_leg_win.cpp`, the Windows leg both shells share (ADR-3010, the first consumers), and `protocols_reader.cpp`, which reads the protocol configuration files and types a
  directory by one byte; and three files of the `files` plugin: `files_actions.cpp`, and
  `file_search_posix.cpp` and `file_search_win.cpp`, the two OS shells that take a matched file's digest; a
  plugin that reads a file's content adds its file to the gate, on purpose).
- `write_file_content` (`file_content_write.hpp`) is the one write of a file's content. The gate allow-lists one
  plugin file for it, `files/src/files_actions.cpp`, and refuses in that file a direct write of its own
  (`ofstream`, `write_file_atomic`, a `std::filesystem` rename, remove, create-directory or copy): gate rule (o).
- The gate allow-lists no plugin for `hash_file_handle_bounded`, `read_tag_ea_bounded` or
  `write_tag_ea_bounded`: the file that first names one adds itself to the gate, on purpose, in the change
  that adds the consumer. The one caller of the two tag calls is `walk_read.cpp`, the walk's own translation unit,
  and the gate holds that: the write passes the stamp the walk's hash returned and the walk's stop flag. Over `win_file_ea.hpp` and `win_file_ea.cpp` the gate also refuses a privilege or
  backup spelling, any `CreateFile`, `spdlog`, a second `NtSetEaFile` call, `NtQueryEaFile` call or
  `FILE_WRITE_EA` spelling, a `std::function` or a default argument on the two functions, a second owner made
  from another owner's `get()`, and a `run` call that does not hand `os_ops` a moved handle. It refuses every
  access right it names other than the unit's own four (`FILE_READ_EA`, `FILE_WRITE_EA`,
  `FILE_READ_ATTRIBUTES`, `SYNCHRONIZE`): `GENERIC_*`, `FILE_GENERIC_*`, `STANDARD_RIGHTS_*`,
  `SPECIFIC_RIGHTS_ALL`, `FILE_WRITE_DATA`, `FILE_APPEND_DATA`, `FILE_READ_DATA`, `FILE_WRITE_ATTRIBUTES`,
  `FILE_LIST_DIRECTORY`, `FILE_ADD_FILE`, `FILE_ADD_SUBDIRECTORY`, `FILE_EXECUTE`, `FILE_TRAVERSE`,
  `FILE_DELETE_CHILD`, `FILE_CREATE_PIPE_INSTANCE`, `WRITE_DAC`, `WRITE_OWNER`, `READ_CONTROL`,
  `ACCESS_SYSTEM_SECURITY`, `DELETE`, `MAXIMUM_ALLOWED` and `FILE_ALL_ACCESS`, and refuses the same access-right
  and open spellings in `win_held_file.hpp`, which makes the duplicate and opens nothing of its own. The gate is
  a best-effort lexical pin on the spellings it lists, read after the compiler's line splice: a numeric mask, or
  a right reached through a macro or a variable, is not seen, nor is an open, write or security call under a
  spelling the list does not name (it names the `Nt` and `Zw` forms of `CreateFile`, `OpenFile`, `WriteFile` and
  `SetInformationFile`, `SetFileSecurity*` and `SetSecurityInfo`), nor a call made through a pointer.
- The gate allow-lists one file for `hash_open_descriptor` and `new_descriptor_hash_action_token`, the
  `processes` plugin's `processes_plugin.cpp`, the first caller, which added itself to the gate on purpose in the
  change that added the consumer; every later file that names either does the same. A plugin that spells one of its test seams
  (`open_descriptor_hash_seam.hpp`, `hash_open_descriptor_for_test`, `hash_pinned_source_for_test`) is refused,
  and over `open_descriptor_hash.hpp` and `open_descriptor_hash.cpp` the gate refuses a default argument or a
  `std::function` on the exported function and on `hash_held_file_on_worker`, the body it shares with
  `hash_file_handle_bounded`. Over
  `open_descriptor_hash.cpp` it also pins the calls the POSIX legs make (one `open`, one `openat`, one
  `O_PATH`, one `O_RDONLY`, the two reads on the data descriptor and no other read, write, seek, map, lock or
  control call) and the text order of the Windows leg's steps (volume, trusted volume, name, stream, file index,
  reopen, own handle, refusal, hash, with the cache passed only for a non-zero action token). The checks of the
  agent's own handle are written ahead of the function that runs them, so the text order is not the run order,
  which is the reopen, the judgment of its answer, those checks in the order named, then the hash.
- The gate allow-lists the same one plugin file, `processes_plugin.cpp`, for `read_mapped_files` and
  `hash_mapped_file` (ADR-3012). A plugin that includes `open_descriptor_hash_internal.hpp` or spells a seam of
  `mapped_file_read_seam.hpp` is refused, and neither exported function takes a default argument or a
  `std::function`. `tests/test_mapped_files_lexical.py` pins the calls of the three mapped-file units in source text.

### D6. Deadline sizing

- Each call has a named constant.
- The constant must be at least 4x the worst healthy time measured on a real host; one that is not
  is raised. The pull request that sets or changes a constant reports the measurement.

| Function (`yuzu::agent::win`) | Header | Constant | Deadline | Slot | One deadline covers |
|---|---|---|---|---|---|
| `read_local_users` | `win_account_enum.hpp` | `kLocalUsersDeadline` | 10000 ms | `g_users_slot` | all pages, up to 16,384 accounts |
| `read_local_group_members` | `win_account_enum.hpp` | `kGroupMembersDeadline` | 5000 ms | `g_members_slot` | all pages, up to 16,384 members |
| `read_adapters` | `win_adapter_list.hpp` | `kAdapterListDeadline` | 5000 ms | `g_adapter_slot` | the adapter list |
| `read_join_info` | `win_join_info.hpp` | `kJoinInfoDeadline` | 5000 ms | `g_join_slot` | one call |
| `read_computer_dn` | `win_directory_read.hpp` | `kComputerDnDeadline` | 5000 ms | `g_dn_slot` | the size probe and the fill of one `GetComputerObjectNameW` read, up to 4,096 characters |
| `read_directory_site` | `win_directory_read.hpp` | `kDirectorySiteDeadline` | 5000 ms | `g_site_slot` | one `DsGetSiteNameW` call |
| `read_etw_sessions` | `win_etw_sessions.hpp` | `kEtwSessionsDeadline` | 5000 ms | `g_etw_slot` | the caller-token check, the logger-limit query and one session query (up to 256 sessions) |
| `read_ntfs_volume` | `win_ntfs_enum.hpp` | `kNtfsVolumeDeadline` | 5000 ms | `g_volume_slot` | the volume open and the four control calls of one volume's facts |
| `read_usn_enum_page` | `win_ntfs_enum.hpp` | `kUsnEnumDeadline` | 60000 ms | `g_usn_slot` | one `FSCTL_GET_NTFS_VOLUME_DATA` call for the serial and one `FSCTL_ENUM_USN_DATA` call into a 1 MiB buffer; one such page spanning 2,894,239 MFT record slots, with 6,292 records, ran past 5000 ms twice (the figures are at the constant in the header) |
| `read_usn_journal_position` | `win_ntfs_enum.hpp` | `kUsnJournalDeadline` | 5000 ms | one per volume | the volume open and one journal query; worst 4.2 ms, measured 2026-12-30 on one Windows 11 host with one SSD, a debug build, elevated, on the system drive and on a virtual-disk test volume, idle and with four writers running; a rotating disk, the first read after a restart and a release build are not measured |
| `read_usn_journal` | `win_ntfs_enum.hpp` | `kUsnJournalDeadline` | 5000 ms | one per volume | the volume open, one journal query and one journal read of at most 64 KiB, which waits for no record; worst 5.5 ms for pages of 579 to 743 records, measured 2026-12-30 on one Windows 11 host with one SSD, a debug build, elevated, on the system drive and on a virtual-disk test volume, idle and with four writers running; a rotating disk, the first read after a restart and a release build are not measured |
| `read_file_names_by_id` | `win_ntfs_enum.hpp` | `kFileNamesDeadline` | 5000 ms | `g_names_slot` | up to 1,024 ids and all their names, and the volume serial; the first id is always attempted, then the worker stops taking ids at three quarters of it and answers each remaining id as unattempted (1460, or 234 past the 8 MiB result cap) |
| `read_physical_drives` | `win_physical_drives.hpp` | `kPhysicalDrivesDeadline` | 5000 ms | `g_drives_slot` | all drives asked for, up to 64 |
| `read_volumes` | `win_volumes.hpp` | `kVolumesDeadline` | 15000 ms | `g_volumes_slot` | the whole walk: the volume names (up to 256) and, for each volume, its mount points, filesystem and backing-drive extents (up to 32) |
| `read_volume_names` | `win_volumes.hpp` | `kVolumeNamesDeadline` | 5000 ms | `g_names_slot` (in `win_volumes.cpp`, apart from `g_volumes_slot`) | the listing of up to 256 volume names, their mount points and each one's NT device name (`QueryDosDeviceW`, which asks the object manager); it opens no volume, so a dead volume cannot hold it |
| `read_hklm_values` | `win_registry_read.hpp` | `kRegistryReadDeadline` | 5000 ms | `g_registry_slot` | one request |
| `read_profile_list` | `win_profile_list_read.hpp` | `kProfileListDeadline` | 10000 ms | `g_profile_list_slot` | the ProfileList walk up to its record cap and the two walks of the `HKEY_USERS` names |
| `read_smb_sessions` | `win_session_enum.hpp` | `kSmbSessionsDeadline` | 5000 ms | `g_smb_slot` | all pages at one level |
| `read_share_page` | `win_share_enum.hpp` | `kShareEnumDeadline` | 5000 ms | `g_share_slot` | one page |
| `read_vss_snapshots` | `win_vss_snapshots.hpp` | `kVssDeadline` | 15000 ms | `g_vss_slot` | the whole walk, up to 1,024 entries |
| `read_update_history` | `win_update_history.hpp` | `kUpdateHistoryDeadline` | 20000 ms | `g_history_slot` (the seam has its own, `g_history_test_slot`) | the whole walk: the update session, the searcher, the count of history entries and one `QueryHistory` for the newest up to 2,000, each entry copied out (title, update id, date, operation, result); the first call can start the update service. A caller deadline longer than the constant is cut to it |
| `read_wts_sessions` | `win_wts_sessions.hpp` | `kWtsSessionsDeadline` | 5000 ms | `g_wts_slot` | the list and its queries, up to 4,096 sessions |
| `read_account_sids` | `win_account_sid.hpp` | `kAccountSidDeadline` | 5000 ms | `g_account_sid_slot` | one lookup call for up to 64 account names |
| `run_session_task` | `win_session_task.hpp` (agent-core `src/`, not in the include directory a plugin sees) | `kSessionTaskRunDeadline` | 10000 ms | `g_run_slot` | one start of the helper task in one session |
| `register_session_task`, `unregister_session_task` | `win_session_task.hpp` (same) | `kSessionTaskRegisterDeadline` | 30000 ms | `g_register_slot` | one registration or one removal of the task |
| `read_cert_store_names` | `win_cert_store_read.hpp` | `kCertStoreNamesDeadline` | 5000 ms | `g_cert_names_slot` | one `CertEnumSystemStore` of one location, up to 1,024 names |
| `read_cert_store_page` | `win_cert_store_read.hpp` | `kCertStorePageDeadline` | 15000 ms | `g_cert_page_slot` | the open of one system store (read-only, existing-only) and both enumeration passes of one page: every identity into the page selector, then the bytes and the properties of the selected contexts, up to 256 items |
| `read_cert_store_item_by_sha1` | `win_cert_store_read.hpp` | `kCertStoreFindDeadline` | 5000 ms | `g_cert_find_slot` | the read-only, existing-only open of one system store and one find by SHA-1 thumbprint; only the SHA-256 identity of the certificate found comes back (the protocols action's binding resolver, ADR-3010 D11). The store name is host data (the HTTP.sys `SslCertStoreName` value, an IIS store name), so a name that is not `valid_cert_store_name` (valid UTF-8 of 1 to 255 UTF-16 units, the length of a registry key name, with no backslash (so no computer prefix and no path), no control byte below 0x20, no DEL, no NUL and not a name made only of dots) is refused before the worker starts, on every OS, as `open_error` 123. The open and the find keep their own errors (`open_error`, `find_error`): not found is only no such store (2) or `CRYPT_E_NOT_FOUND` from the find, and any other failure of either is a read that could not find out |
| `delete_cert_store_item` | `win_cert_store_delete.hpp` | `kCertStoreDeleteDeadline` | 15000 ms | `g_cert_delete_slot` | the existing-only open of one LocalMachine system store, one walk over its certificates (the SHA-256 object id of each) and at most one delete, of the first certificate whose id equals the requested one; a `store_name` that is not `valid_cert_store_name` and any location but LocalMachine are refused before the worker starts, on every OS. A call that timed out or whose worker was abandoned does not say whether the certificate is gone: the plugin answers `delete_unverified` |
| `hash_file_handle_bounded` | `win_file_hash.hpp` | `kHandleHashBaseDeadline`, `kHandleHashFloorBytesPerSecond`, `kHandleHashDeadlineCeiling`, through `handle_hash_deadline(size)` | 2000 ms plus the file size at 4 MiB/s, at most 1,800,000 ms | `g_hash_slot` | one SHA-256 of a file the caller holds open: the duplicate of the handle (made on the calling thread, then the worker's own), one re-open with the data right (a separate file object, so the caller's position and the file's bytes do not move), the stamp before and after, and the reads of up to `max_bytes` in 64 KiB chunks. A second call while one is in flight answers `Busy` at once and does not wait: one hash runs as long as its own file needs, so a wait behind another file's hash would spend the caller's deadline. The worker takes its own stop point before the driver does and checks it, and the caller's cancel flag, before the data-right open and between two chunks (the flag also before the first query); a cancel after the last chunk does not discard a finished digest. The worker closes the duplicate and the data handle on its own thread, inside its body, before it frees the slot, however late the OS returns; a call whose worker never runs (`Busy`, `Abandoned`, `Rejected`, a spent budget) closes its unused duplicate on the calling thread. A directory, a device, a placeholder and a link are refused on the held handle before any data-right open, and a data handle that is not the same file, a stamp that moved or a file that ended short is `changed`, never a digest. The call enables no privilege and logs nothing per failure |
| `read_tag_ea_bounded`, `write_tag_ea_bounded` | `win_file_ea.hpp` | `kFileEaDeadline` | 5000 ms | `g_file_ea_slot` | one read or one write of the one extended attribute `YUZU.IMPRINT` (at most 128 bytes) of a file the caller holds open: the duplicate of the handle (made on the calling thread, then the worker's own), one re-open with `ReOpenFile` asking read EA, read attributes and synchronize (a write adds write EA; no data right, no backup semantics, no privilege), the stamp on the held handle and on the attribute handle, one `NtQueryEaFile` into a fixed, zeroed buffer of 512 bytes that decodes only the bytes the OS reports it returned (a record that does not fit, or a value over the cap, is `truncated` with no bytes returned), and the stamp again after it. A write is one `NtSetEaFile` of one record, made only when the stamp the caller's hash returned still matches on the held handle, on the attribute handle and after the comparison read, and only when the stored bytes differ (equal bytes are `unchanged`, with no set); a full attribute space is `ea_limit` and nothing is removed to make room, and an empty value is refused with no OS call, because a zero-length set deletes the attribute. A read and a write share one slot and wait behind a healthy call inside their own deadline. The worker checks its own stop point before the re-open and before the set, and closes both handles on its own thread, inside its body, before it frees the slot, however late the OS returns; a call whose worker never runs closes its unused duplicate on the calling thread, and a setup that fails is `Rejected`. A write that answers `TimedOut` can still land: it moves the change time, so the retry with the same stamp is `changed`, the file is hashed again, and the write that follows finds the stored bytes equal and sets nothing; a write that did not land is written by the retry. The caller's handle is on the file's default data stream: a handle on a named stream is a precondition on the caller and the call does not check it. The Windows test pins what the read answers through such a handle (`query_failed`, NTSTATUS `0xC000000D`, no value), that the write sets nothing and that every stream is left as it was. Before the attribute-right open the held handle is judged: a directory, a device, a handle that is not a disk file, a link, and an offline or recall-marked file are refused there, and the same judgment is made again on the attribute handle before its first query. One slot serves the whole process, so a call blocked on one volume answers `Abandoned` to the tag calls on every volume until the OS returns. The calls log nothing: `status`, `outcome`, `os_error` and `nt_status` are the whole record of a call, so a caller that drops them leaves no trace of it. The one caller of either is the walk (`walk_read.cpp`): the write takes the walk's stop flag, which it reads immediately before its one set (a flag already raised answers `cancelled` with nothing written, and a set already issued to the OS completes), and the walk's stamp reads wait for the read, and its hash for the write and the second hash, inside their own deadlines (below). No plugin names either function |
| `read_wlan_networks` | `win_wlan.hpp` | `kWlanDeadline` | 5000 ms | `g_wlan_networks_slot` | the load of `wlanapi.dll`, the open of the WLAN client, one interface enumeration and one network list per interface (up to 64 interfaces and 1,024 networks each). Measured for one idle adapter with no network joined, where the network list answered a failure (the measurement paragraph below); a list of visible networks is not measured |
| `read_wlan_connections` | `win_wlan.hpp` | `kWlanDeadline` | 5000 ms | `g_wlan_connections_slot` | the load, the open, one interface enumeration and, for each connected interface (up to 64 interfaces), the connection query and the channel query. Measured for one idle adapter with no network joined, where neither query runs; both queries are not measured |

Three macOS reads of the certificates `discover` action (`yuzu::agent`, `keychain_read.hpp`, ADR-3010) run on the same driver, each on its own slot, beside the older `read_keychain_bounded`, which stays on `bounded_call_ex` and is not touched:

| Function (`yuzu::agent`) | Constant | Deadline | Slot | One deadline covers |
|---|---|---|---|---|
| `read_keychain_page_bounded` | `kKeychainPageDeadline` | 15000 ms | `g_keychain_page_slot` | the open and status of one keychain, the certificate query with attributes, the attributes-only query of its private keys (a public key hash each, no key read), and the copy of one page, up to 20,000 certificates looked at |
| `read_keychain_search_list_bounded` | `kKeychainListDeadline` | 5000 ms | `g_keychain_list_slot` | the system and common domain search lists, up to 64 keychains |
| `read_trust_settings_page_bounded` | `kTrustSettingsDeadline` | 15000 ms | `g_trust_settings_slot` | the certificates with trust settings in one domain and the settings of one page, up to 20,000 certificates looked at |

Two Linux reads of the package databases (`yuzu::agent`) run on the driver, each on its own slot:

| Function (`yuzu::agent`) | Header | Constant | Deadline | Slot | One deadline covers |
|---|---|---|---|---|---|
| `read_package_files_bounded` | `pkgdb_files_read.hpp` | `kPackageFilesDeadline` | 9500 ms | `g_package_files_slot` | the wait for the slot and the file lists of one package name from the dpkg and rpm databases |
| `read_package_changes_bounded` | `pkgdb_changes_read.hpp` | `kPackageChangesDeadline` | 20000 ms | `g_changes_slot` (the seam has its own, `g_changes_test_slot`) | the wait for the slot, the roster of every installed package from the dpkg status files and the rpm database, and for dpkg one no-follow `fstatat` of each package's list file, then the update-journal check and a second roster stamp, so a dpkg run in between refuses the read; the reader polls the deadline every 256 packages. A caller deadline longer than the constant is cut to it |

One Linux scan of the block devices (`yuzu::agent`, the `bitlocker` plugin) runs on the driver on its own slot:

| Function (`yuzu::agent`) | Header | Constant | Deadline | Slot | One deadline covers |
|---|---|---|---|---|---|
| `read_luks_devices_bounded` | `luks_scan_read.hpp` | `kLuksScanDeadline` | 9500 ms | `g_luks_scan_slot` | the wait for the slot, the listing of `/sys/class/block` and, per listed device, a read-only open, the check of the node's device number and the reads of the LUKS header on that descriptor (offset 0, then the LUKS2 second header positions where there is no header there, or, where there is a valid one, one read of the first 2 MiB, up to 4 MiB for the largest LUKS2 header area, and one of the last 2 MiB), then, for a device with a LUKS signature, the sysfs listing of its holders and partitions; the scan checks the deadline between two devices |

`kLuksScanDeadline` is the value of `kPackageFilesDeadline`, the nearest bounded read of a Linux database. Measured 2026-12-29 on a local WSL Linux host (kernel 6.18, a privileged container, 29 listed block devices: virtual disks, loop, RAM and device-mapper devices, one of them an open LUKS volume; a debug build; the whole `bitlocker` capture run as an account with the two capabilities of the packaged unit; ten runs each): at most 58 ms with the page cache warm and 153 ms with it dropped before each run, so the deadline is more than 60 times the worst of these. A host with slow, failing or many more block devices was not measured. The 58 ms and 153 ms figures are of the listing and the offset 0 reads. A device with no header there costs up to nine more 512-byte reads; with them, a Linux container on a local Mac host (arm64, 43 listed block devices, six of them loop images made for the run) took at most 7 ms (ten runs warm, ten with caches dropped). A device with a valid header costs that one larger read; a container on the same host (44 listed block devices, six of them LUKS loop images) took at most 17 ms over them (ten runs, caches dropped before each). Those runs did not make the read of the last 2 MiB, whose cost is not measured.

One macOS read of the file search (`yuzu::agent`, `macos_firmlinks_read.hpp`, the all-volumes root and the root `/`) runs on the driver on its own slot:

| Function (`yuzu::agent`) | Header | Constant | Deadline | Slot | One deadline covers |
|---|---|---|---|---|---|
| `read_macos_firmlinks` | `macos_firmlinks_read.hpp` | `kFirmlinksReadDeadline` | 2000 ms | `g_firmlinks_slot` | one no-follow read of `/usr/share/firmlinks` and an open of both sides of each probeable pair as directories, with no link at any hop |
| `read_path_stat` | `path_stat_read.hpp` | `kPathStatDeadline` | 2000 ms | `g_path_stat_slot` | one `stat()` of one path, links followed; a second call waits behind a healthy one inside its own deadline, and a stat that never returns makes every later path read answer `Abandoned` until it does |

Measurement for `read_macos_firmlinks` (2026-12-14, one macOS 27.2.1 arm64 host under a build load, a debug build of agent-core, a list of 19 pairs of which 18 verified; a throwaway program with the same call, not committed): 96 calls in eight processes, the first call of each included, every one answered `Completed` with a verified list. The calls took 0.111 ms at the fastest, about 0.12 ms at the median and 1.742 ms at the slowest, the first call of one process. `kFirmlinksReadDeadline` holds only if the worst healthy time is 500 ms or less (4x, D6): it is, by a factor of about 290, so the constant stays at 2000 ms. Not covered: a host whose root volume is slow or network-backed, and a cold boot.

Measurement for `read_path_stat` (2026-12-29, one macOS 27.3.1 arm64 host under load, a debug build of agent-core; a throwaway program with the same call, not committed): 288 calls in three processes over the XProtect bundle plist and three vendor install paths, every one `Completed`, 0.017 ms at the fastest, about 0.03 ms at the median and 2.6 ms at the slowest. `kPathStatDeadline` holds while the worst healthy time is 500 ms or less (4x, D6). Linux has not been measured.

One macOS call of the user-session bridge, `read_gui_sessions` (`yuzu::agent`, internal to agent-core, not in the include directory a plugin sees), runs on the driver on its own slot, `g_gui_sessions_slot`. Its two neighbours are not driver calls. `kick_session_helper` holds no slot: each `launchctl` run is bounded and reaped by the subprocess runner's own deadline (`run_bounded_subprocess`, ADR-3002), and all the runs of one start fit inside `kSessionKickDeadline`. The three runs of a start that finds no job loaded (a kickstart that answers not loaded, the bootstrap, the kickstart) took 67 to 69 ms in total over five runs of a stand-in job on one Mac (unprivileged, macOS 27.2.1, arm64); four times that is far inside the 5000 ms bound. The channel's connect wait (`kMacConnectBound`) is a wait on a condition.

| Function (`yuzu::agent`) | Header | Constant | Deadline | Slot | One deadline covers |
|---|---|---|---|---|---|
| `read_gui_sessions` | `mac_gui_sessions.hpp` | `kGuiSessionsDeadline` | 5000 ms | `g_gui_sessions_slot` | one copy of the SystemConfiguration value `State:/Users/ConsoleUser` and its `SessionInfo` array, up to 256 rows; the worker creates the store and releases every Core Foundation value it took | <!-- personal-data-ok: a SystemConfiguration key name, not a home path -->
| `kick_session_helper` | `mac_session_trigger.hpp` | `kSessionKickDeadline` | 5000 ms | none (the subprocess runner's deadline) | at most three `launchctl` runs of one start (the kickstart, one bootstrap when the job is not loaded, the kickstart again), each given the time left |
| the helper's first message (`MacSessionBackend::start_helper`) | `session_bridge_mac_rules.hpp` | `kMacConnectBound` | 10000 ms | one wait slot per uid (`PeerWaiters`), a condition wait | the wait for the helper to dial in after launchd was told to start it |

The measured worst healthy times, all stand-in measurements on one Mac (macOS 27.2.1, arm64): `read_gui_sessions` 70 microseconds on a fresh store and 18 on a reused one over 100 reads; a `kickstart` of a job that is not running returned in 4.2 ms with the helper's first message after 27.5 ms (20 runs); a `kickstart -k` that replaces a running instance took 1.04 s to the first message with `ThrottleInterval` 1 (10 runs; 10.03 s with launchd's default interval, which is why the plist sets 1). `kSessionKickDeadline` is about five times the replacing `kickstart` and `kMacConnectBound` about ten times it; `kGuiSessionsDeadline` is far above its figure. The reading with the shipped helper on a real host is recorded in the pull request.

Dated 2026-12-21: the macOS console-user watch (`MacSessionWatch`, `mac_session_watch.hpp`) is not a driver call. It is set up on its own serial dispatch queue; no agent thread waits on it, one watch exists per process, and a notification only pokes the user-session bridge, so the 300 s relist is the backstop when a notification is missed.

One Linux call of the user-session bridge, `read_login_sessions` (`yuzu::agent`, internal to agent-core, not in the include directory a plugin sees), runs on the driver on its own slot, `g_login_sessions_slot`. Its worker owns every sd-login string and passwd buffer and the caller receives copied rows only; a read that did not complete, or that stopped at its caps, is never an empty list (a build without libsystemd answers Rejected). The two waits beside it are not driver calls: the rendezvous wait is a `poll` on the listening descriptor that ends at the call's deadline or at `kLinuxConnectBound`, whichever is first, and wakes every `kLinuxRepublishEvery` to publish the socket's name again; and the helper's dial is a blocking `connect` whose send timeout (`SO_SNDTIMEO`) is `kLinuxHelperConnectBound`, which also bounds a full queue, tried again for `kLinuxHelperDialSettle` while the name is not there. The daemon runs no subprocess to start the helper.

| Function (`yuzu::agent`) | Header | Constant | Deadline | Slot | One deadline covers |
|---|---|---|---|---|---|
| `read_login_sessions` | `linux_login_sessions.hpp` | `kLoginSessionsDeadline` | 5000 ms | `g_login_sessions_slot` | one `sd_get_sessions` read (up to 4,096 ids), the per-session reads of the class `user` graphical sessions (up to 256 rows), `sd_uid_get_display` for each user and one passwd lookup for each account name |
| the helper's connection (`LinuxSessionBackend::start_helper`, `rendezvous_accept`) | `session_bridge_linux_rules.hpp` | `kLinuxConnectBound` | 10000 ms, or the call's time left when that is less | one place per uid (`StartGuard`), a `poll` on the listener | the wait for a helper to dial the socket the daemon published, and every peer check made while it waits |
| the helper's dial (`dial_rendezvous`) | `session_bridge_linux_rules.hpp` | `kLinuxHelperConnectBound` | 5000 ms | none | a `connect` to the daemon's socket, retried for up to 50 ms while the name is absent, in the helper process |

The measured times are stand-in measurements (containers in a Docker VM on a local Mac host, kernel 7.0; a Python program in place of the daemon and of the helper, with the real unit files, user managers and logind; one run per row unless a count is given): one `sd_get_sessions` enumeration with the per-session reads took a median 0.058 ms over 100 runs with two sessions on systemd 255.4 under the packaged unit's sandbox (0.053 minimum, 0.075 maximum); on systemd 255.4, 249.11, 247.3, 245.4 and 239, an idle start connected in a median 25 to 29 ms (280 ms on 245.4, 20 runs each) and a start asked for while a helper was leaving, with the one second hold of the user unit (`ExecStopPost=/bin/sleep 1`) and the daemon's re-publish of the socket, connected 1,043 to 1,237 ms after that helper exited. `kLinuxConnectBound` is about eight times the worst of these, and a `static_assert` in `session_bridge_linux_rules.hpp` keeps it at least four times the sum of the hold, the re-publish period, its gap and 250 ms; `kLoginSessionsDeadline` is far above its figure. A kernel below 6.5 was not measured. The reading with the shipped helper on a real host is recorded in the pull request.

The measured worst healthy time that sets each constant is reported in the pull request that adds the function, as D6 requires; each constant is to be at least four times it.

`read_binary_version` (`yuzu::agent`, `binary_version_read.hpp`, constant `kBinaryVersionDeadline`, 2000 ms, slot `g_slot`) is a portable read: a Linux, macOS and Windows worker that re-opens one file and reads its executable header, one file per call, and waits behind a healthy call inside the same deadline. Its worker owns every descriptor and handle (D3) and sets its own thread environment. The measured worst healthy time that sets the constant is reported in the pull request that adds the function, as D6 requires.

`yuzu::connections::collect` (`agents/core/include/yuzu/agent/connection_evidence.hpp`, `kConnectionDeadline`
30000 ms, slot `slot` in `connection_evidence.cpp`) is the socket collection of the `processes` plugin's
`connections` action on every OS. One deadline covers the TCP event window the caller asked for (at most
5000 ms, a fixed wait and not a slow call), the socket walk and the image paths and hashes. The worker owns
every descriptor, mapping, trace session and nstat client; the caller gets copied rows. Measured on
2027-01-02 on one Rocky Linux 9 virtual machine (16 CPUs, kernel 5.14, a debug build, the packaged unit's
three capabilities, no PID named), for the whole plugin action: 24 calls took at most 0.32 s with no window
and 0.35 s beyond a 1000 ms window. The hashes have their own limit of 1500 ms when no PID is named. macOS
and Windows were not timed. The limit is more than four times the worst
measured time, with a full 5000 ms window included. A request that names a PID was not timed.

`yuzu::agent::read_device_load` (`agents/core/src/device_load_read.hpp`, `kDeviceLoadDeadline` 1000 ms,
`g_load_slot`) bounds one device load reading on every OS.

`yuzu::agent::read_file_content_chunk` (`agents/core/include/yuzu/agent/file_content_read.hpp`,
`kFileContentDeadline` 5000 ms, `g_content_slot`) bounds one chunk of a file's content, at most 1 MiB, on every
OS. One deadline covers the path acquisition, the open or opens, the two stamps and the one read; the worker
opens the file again through the shared walker legs on every call and returns copied bytes. A multi-chunk read
(`yuzu::shared::fs_read::read_bounded`) checks its own deadline between calls and does not pass the remainder
down, so a read can end one chunk call past its deadline: a caller that needs a hard bound sets its deadline one
chunk deadline early. What one call reads is confined: a regular file only, with no link or reparse point
followed, none on a refused mount or on a network, FUSE or pseudo filesystem, none the OS marks as a cloud
placeholder or offline file at the open (a file that becomes one between that check and the read is read: the
residual is stated in the `file_content_read.hpp` banner), and on macOS only with dataless materialisation switched off, else the call is
refused. The refused-mount list is a test of spelling (on macOS folded by the NFC-plus-case-fold name rule, each
entry judged in both its Data-volume spellings), so the reader keeps the D7 residual for a mount nobody listed and
for a spelling that fold does not equate: a hang on a mount nothing refused abandons the worker and holds
`g_content_slot` until the OS returns, and every call in between answers `Abandoned`.

`yuzu::agent::write_file_content` (`agents/core/include/yuzu/agent/file_content_write.hpp`, `g_write_slot`) is
the one bounded write of a file's content, on every OS: replace, exclusive create, append, or a new temporary file
or directory. Its deadline is `file_write_deadline(bytes)`: `kFileWriteBaseDeadline` (5000 ms) plus the bytes at
`kFileWriteFloorBytesPerSecond` (4 MiB/s). One deadline covers the open of the parent directory (no link or
reparse point followed at any component; no refused mount on Linux and macOS, a fixed local volume on Windows),
the stamp checks, the writes, the flush and the rename. A second write while one is in flight answers `Busy` at
once. The worker starts no chunk and no rename at or after its stop point, three quarters of the deadline. Two
operations read the stop point once instead: an append before its first byte, so its later chunks can be written
after the caller stopped waiting, and a temporary entry before its create. After `TimedOut`, a replaced target
holds either the complete old content or the complete new content, and which is not known. A newly created target
is written at its own name: part of it can be there while the worker is blocked, and it is absent or complete once
the worker ends. An append may have added some or all of the bytes or may still add them, and a temporary entry
may remain. `Busy`, `Abandoned` and `Rejected` started no write. The caller's content caps bound the bytes.

`yuzu::agent::read_efi_variable` (`agents/core/include/yuzu/agent/efi_variable_read.hpp`, `kEfiVariableDeadline` 5000 ms,
`g_efi_slot`) bounds one read of one UEFI firmware variable of a closed set of six (`PK`, `KEK`, `db`, `dbx`,
`MokListRT` and `MokListXRT`), on Linux only: macOS and Windows answer `unsupported` before any worker starts, with no
OS call and no privilege change. One deadline covers the wait for the slot, the open of the variable's fixed file
under `/sys/firmware/efi/efivars` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`), the descriptor checks (the filesystem must be
`efivarfs` and the file a regular file) and one whole-variable read of at most 1 MiB of data after the four attribute
octets, returned as a copy; a larger variable is `too_large`, never a truncated read. The worker owns the descriptor and
closes it on its own thread (D3). The call answers two things apart: `status` is the driver's own `BoundedStatus`
(`TimedOut`, `Busy`, `Abandoned` and `Rejected` stay four causes, D4) and `variable` is the variable's own status
(`ok`, `absent`, `permission_denied`, `surface_unavailable`, `too_large`, `failed` or `unsupported`), meaningful only
when `status` is `Completed`. A failed open is classified by one pure function from the open's errno and three probes
(whether `/sys/firmware/efi` exists, whether `efivars` is an `efivarfs` mount, and whether `/sys/firmware` is sysfs):
`ENOENT` with `efivars` not mounted is `surface_unavailable`, never `absent`, and `ENOENT` with no `efi` directory is
`absent` only under a sysfs `/sys/firmware` (another filesystem there, or a failed examination, is `surface_unavailable`). A caller names the variable by enum and passes no path and no name. The lexical
gate refuses any spelling of `read_efi_variable` in a plugin except `certificates_discover_linux.cpp` (the first
consumer, ADR-3010) and polices its `_for_test` seams. `O_NONBLOCK` keeps a FIFO at a variable's path from blocking the
open. A hang inside an open that the filesystem itself blocks abandons the worker and holds `g_efi_slot` until the OS
returns, and every call in between answers `Abandoned`.

`yuzu::agent::read_process_details` (`agents/core/include/yuzu/agent/process_detail_read.hpp`,
`kProcessDetailDeadline` 10000 ms, `g_process_detail_slot`) bounds one listing of every process on every OS, up to
16,384 rows. One deadline covers the wait for the slot and, on Linux, the `/proc` walk and for each process the
directory open, the two `stat` reads, `status`, `io` and the descriptor count (taken through a thread that still runs
where the first thread is a zombie); on macOS, the one pid listing and for each process the bracketing resource-usage
reads, the task info, the descriptor list, the architecture and the session id (`getsid`), and the BSD info record
(`PROC_PIDTBSDINFO`) where the task read or the first resource-usage read is refused or finds no process, with one
`sysctlbyname("sysctl.proc_translated")` that makes CPU time `unsupported` in a translated agent; on Windows, the one
system snapshot and for each process one limited open, its times, its token queries and its machine query. The worker
takes no new process after three quarters of the deadline, so a listing the budget cut is `Completed` with
`cut_time_budget` and the rows read before the cut. A listing that stops at the row cap is `Completed` with `truncated`
set and its rows. A listing whose OS enumeration did not finish, or held no process, is `Completed` with `listed`
false, no rows and a `fault` that says why (`os_error` with its code, `empty`, `malformed`, `over_ceiling` or
`exception`). One plugin file may name the function, the `processes` plugin's for its `detail` action; that, the
`getsid` call and the one `sysctl` name are pinned by `tests/test_process_detail_read_lexical.py`. The `pid` is
optional: a named pid lists that one process, and the same file's `open_files` action reads descriptors through
`read_open_descriptors` and not through this function.

`yuzu::agent::read_process_image_path` (the same header, `kProcessImagePathDeadline` 5000 ms,
`g_process_image_path_slot` in `process_image_path_read.cpp`) bounds one `proc_pidpath` call for one pid, on macOS;
on Linux and Windows the worker makes no OS call and the path is empty. It returns the path as copied text, empty when
the OS gave none. Measurement (2026-12-26, one macOS 27.3.1 arm64 host, a debug build, load average about 2, an
ordinary user; a throwaway program with the same call, not committed): three runs of 20 passes over 843 processes,
16,860 calls a run, median 0.9 microseconds, the slowest call of all 663 microseconds.

`yuzu::agent::read_account_names` bounds the lookups of the account names behind process owner ids: `getpwuid_r` and
`LookupAccountSidW` can reach a directory service and have no timeout of their own.

| Function (`yuzu::agent`) | Header | Constant | Deadline | Slot | One deadline covers |
|---|---|---|---|---|---|
| `read_account_names` | `account_name_read.hpp` | `kAccountNameDeadline` | 5000 ms | `g_account_name_slot` | the wait for the slot and one batch of up to 1,024 ids, one OS lookup per id: a decimal uid on Linux and macOS, an `S-1-...` SID on Windows |

The worker takes no new id after three quarters of the deadline: an id it did not reach, and an id past the cap, is
`not_attempted`, and `cut_time_budget` says that the budget stopped it. Only `not_found` says that no account has the
id: a failed lookup is `lookup_failed` with its OS code and a name over 256 bytes is `oversized`. Text that is not an id
of this OS is `invalid_id` and reaches no OS call. A call that did not complete returns no names; a lookup that never
returns holds the slot until it does, and the calls in between answer `Abandoned`. Its test seam is declared in
`agents/core/src/account_name_read_seam.hpp`. The `processes` plugin's `detail` action is its consumer;
`tests/test_account_name_read_lexical.py` fails on an account lookup or a seam name in that plugin and on a new
lookup by id in agent-core outside the files it lists.

Measurement for `read_process_details` and `read_account_names` (2026-12-17, one macOS 27.2.1 arm64 host, a debug
build of agent-core, a non-root account, 932 processes; a throwaway program with the same calls, not committed): 40
pairs of calls, each `Completed` with no time-budget cut. A listing took 3.7 ms at the fastest, 4.1 ms at the median
and 9.1 ms at the slowest, so `kProcessDetailDeadline` is about 1,100 times the slowest. The name read for the owner
ids of each listing took 0.020 ms at the fastest, 0.029 ms at the median and 1.6 ms at the slowest, the first call, so
`kAccountNameDeadline` is about 3,000 times the slowest; one distinct owner id was readable by that account, so this is
the time of one local lookup.

Further figures for the name lookup (2026-12-17, local accounts only):

- Windows, a debug build with an elevated token on a host that was not idle: 40 calls of `read_account_names` over 9
  distinct owner ids, each `Completed`; the first took 1.083 ms, which was also the slowest, and the median was
  0.475 ms.
- Linux, an Ubuntu 26.04 VM at euid 0 with `files systemd` as its name service, `getpwuid_r` called from a throwaway
  program: the first call in a process took at most 0.119 ms for a uid that exists and 0.623 ms for a uid that no
  account has (100 processes each), and a warm pass over 29 local uids at most 0.285 ms. The whole `detail` action on
  that VM, process start included, took at most 53 ms over 30 runs of 13 rows.
- macOS 27.2.1 arm64, a non-root account, `getpwuid_r` called from a throwaway program: the first call took 1.737 ms
  for the account's own uid, 0.590 ms for uid 0 and 1.162 ms for a uid that no account has. A whole unfiltered `detail`
  answer, process start included, took 183 to 285 ms.

Not measured: a directory service or a directory-joined host, root on macOS and a Windows service account. A host that
measures a healthy listing over 2,500 ms or a healthy batch over 1,250 ms raises the constant.

`yuzu::agent::read_open_descriptors` (`agents/core/include/yuzu/agent/open_descriptor_read.hpp`,
`kOpenDescriptorsDeadline` 30000 ms, `g_open_descriptor_slot`) bounds one listing of what one process, or every
process up to 16,384, has open, on Linux, macOS and Windows. One deadline covers the wait for the slot and, on Linux, the `/proc` walk, the agent's own four network
tables once, for a named pid whose directory is absent one read of this process's own mount table (1 MiB at most),
and for each process the two directory opens, two `stat` reads and, for each descriptor, one
`readlinkat` and one `statx`; on macOS, the one pid listing and for each process the two resource-usage reads, the
descriptor list and one libproc record per descriptor; on Windows, the one process snapshot, the four owner-pid
tables, the one handle snapshot, for each process one open and two time samples, and for each File handle one
duplicate and its queries on the probe lane (D2 update). The worker takes no new process or descriptor after three
quarters of the deadline (on Windows one stall wait earlier), so a listing the budget cut returns `Completed` with `cut_time_budget` and the rows it
has, while a call that did not complete returns an empty list with outcome `failed`. Its test seam is declared in
`agents/core/src/open_descriptor_read_seam.hpp`; no plugin may name the seam, only the `processes` plugin's
`processes_plugin.cpp` may name the reader (its `open_files` action), and
`tests/test_open_descriptors_lexical.py` fails on any other plugin text that names either. The deadline the
action passes is the smaller of the reader's own constant and the time left in the action's budget, so the reader's
clamp to its constant stands whatever the action passes. The measured worst healthy
time is reported in the pull request. What a listing proves, and what it does not, is ADR-3012.

Measurement for the Windows leg of `read_open_descriptors` (2026-12-16, one Windows 11 x64 host, about 101,000
handles of which 4,500 to 4,700 were File handles, an optimised MSVC build of a throwaway program that makes the
same calls, not committed and not the shipped reader, the host not guaranteed idle and shared with another build for
the LocalSystem runs): with a 250 ms stall wait the first listing of the whole host took 5,711 ms as an
administrator with the debug privilege and 5,859 ms as LocalSystem, of which 5,591 and 5,620 ms were stall waits on
22 stuck objects, and later listings by the administrator's process took 104 to 439 ms. The 30,000 ms deadline is
5.1 times the worst first listing at that wait. With a 1,000 ms stall wait the first listing took 21,318 and
22,358 ms. A host that measures a healthy listing over 7,500 ms raises the constant.

`yuzu::agent::hash_open_descriptor` (`agents/core/include/yuzu/agent/open_descriptor_hash.hpp`, ADR-3012) is the
SHA-256 of the regular file behind one descriptor of another process, on Linux, macOS and Windows. It has a slot
of its own and runs under D1 to D4.

| Function (`yuzu::agent`) | Header | Constants | Deadline | Slot | One deadline covers |
|---|---|---|---|---|---|
| `hash_open_descriptor` | `open_descriptor_hash.hpp` | `kDescriptorHashBaseDeadline`, `kDescriptorHashFloorBytesPerSecond`, `kDescriptorHashDeadlineCeiling`, `kDescriptorHashByteCeiling`, through `descriptor_hash_deadline(size)` | 2000 ms plus the file size at 4 MiB/s, at most 130,000 ms; a request's byte limit is clamped to 512 MiB | `g_descriptor_hash_slot` | the wait for the slot and the whole hash of one file (below) |

The deadline is read before the driver is asked, so a call queued behind another hash spends its own deadline, and it
is clamped to the ceiling before it becomes a time point; a zero or negative one starts no body and answers
`TimedOut`. The byte ceiling is the image-hash cap already in use (512 MiB), and a `static_assert` ties the longest
deadline to it at the floor rate (2000 ms plus 128,000 ms is within 130,000 ms), so one hash holds the slot for at most the
longest deadline. A caller that knows the file's size passes `descriptor_hash_deadline(size)`. The first caller,
the `processes` plugin's `open_files` action, passes only `descriptor_hash_deadline` of the byte limit it sets for
the call, bounded by the time left in its own action budget, and carries no figure of its own. It takes the cache
token for each action once from `yuzu::agent::new_descriptor_hash_action_token()` and gives every hash of that action
the same token; `tests/test_open_descriptors_lexical.py` pins that one allocator call and that no other value is
assigned to a request's token.

One deadline covers, on Linux, the held `/proc/<pid>` directory, the start stamp of the process, the `O_PATH` pin of
the descriptor (which grants no right to read it) with its `fstat`, `fstatfs` and link text, the one data open of
`/proc/self/fd/<pin>` (`O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC`, a new open file description, so the target's file
position and flags are untouched), the cache lookup and the 64 KiB reads with a stat before and one after; on macOS, the
start stamp, the one libproc vnode record of the descriptor, the one data open of the record's path by the checked
opener (`PosixFs::open_checked_detail`: no link followed at any hop, the opened file's filesystem judged on the descriptor)
and the same reads and stats, with dataless materialisation switched off for the worker's thread from before the first
libproc call to after the last read (a switch that fails is `failed` before anything is asked); on Windows, the system
handle snapshot, the process binding, the one duplicate and the one attribute-only reopen on a probe thread (D2 update),
the checks of the agent's own handle (a request with no file index or no volume serial is refused; the handle's file
index and volume serial are the request's; the name is the file's default data stream; the volume is NTFS), then the held-file
hash body, which makes its own data reopen from that handle (`FILE_READ_DATA`, full sharing), takes the stamp, asks the
cache, reads in 64 KiB chunks and takes the stamp again.

The worker owns every descriptor and handle it opens (D3) and the caller gets copied values: an outcome, the digest, the
bytes read, the stamp of the file as it was hashed and whether the digest came from the cache. A call that did not
complete is never an empty success.

What is refused before the first byte is read, in this order: a process that is not the one listed (`pid_reused`; the
start stamp is checked first, and nothing else is asked), a descriptor that is not open (`descriptor_closed`), a descriptor
that names another object than the listing saw (`descriptor_reused`, from the listing's `object_id` and `object_dev`:
an inode and its device, or on Windows the file index of a disk file and its volume serial; it is judged on the pinned descriptor before its type, so a file replaced by anonymous
memory, a pipe or a directory is another object, not a miss; a request that carries 0 as the file index or as the volume serial
is refused as `descriptor_reused` on Windows, and a 0 is not checked on macOS and Linux; one exception on Windows, where the reopen judges what the duplicate names
before the agent holds a handle to compare: a file on a remote device is `unverifiable_filesystem` whatever the
identity or stream name, and a pipe, a socket, a mailslot, another device (a volume or raw disk included) or a
directory is `not_regular` when the request carries 0 as the file index; a reopen or device query that itself fails
answers that failure, whatever the identity), anonymous memory (`memfd`), a named stream or a named fork of a file
(`named_stream`: on Windows the agent's own handle's name carries a `:stream` part, and on macOS the path carries a
named-fork component), anything that is not a regular file (`not_regular`: a directory, pipe, socket or device is never
opened for its data), a filesystem whose stamp is not trusted (`unverifiable_filesystem`), a file over the request's limit
(`too_large`) and a stamp too fresh to be believed (`changed`; the whole-second rule below). A
cloud placeholder is `placeholder` and is never read, and on Windows a file another holder opened without read sharing is
`sharing_violation`, refused at the data reopen with `ERROR_SHARING_VIOLATION` and no digest. The data open's stat must equal
the pin's: a swap between the two is `changed`. After the read the stat is taken again, and a digest is given only when it
equals the stat before and the bytes read are the size the file had; otherwise the answer is `changed` and no digest.

The filesystems whose stamp is trusted to move with every write, and the basis of each:

| OS | Trusted | Basis |
|---|---|---|
| Linux | ext2, ext3 and ext4 (statfs magic `0xEF53`), xfs, btrfs, f2fs, zfs | the filesystem's documented sub-second inode times; ext2, ext3 and an ext4 with small inodes keep whole seconds, which the whole-second rule covers |
| macOS | `apfs` (the filesystem type name) | APFS keeps nanosecond times |
| Windows | `NTFS` (the volume's own file system name) | NTFS keeps 100 ns times; a same-size write through the owner's handle was seen to move both times (Residuals) |

Overlayfs, tmpfs, FAT, ReFS, HFS+ and every network and FUSE filesystem are off the list and read
`unverifiable_filesystem`: none has been measured, and one is added only when a measurement shows that its stamp moves with
every write. A hash of a file on an excluded filesystem is the refusal, never a digest of unproven stability. The whole-second
rule: a stamp whose modification and change times both have no sub-second part is believed only when its change time is at
least `kWholeSecondSettle` (2 s) behind the wall clock; a fresher stamp, or one dated after the clock, is `changed` with no
read, because a second write inside the same second would leave an equal stamp. Once the change time is two seconds old, every
later write is stamped in a later second and the check after the read sees it.

The cache is keyed on the identity of the file the data open returned (device, id, size, modification and change time),
never on a descriptor number or a path, and belongs to one action: a request carries an action token, a different token empties
it before it is asked, and a request with token 0 neither reads nor writes it. It is asked at one point only, after every
refusal above and the data open's own checks and before the first read, so a hit never skips an answer a read would have
given; a hit is `ok` with no byte read and `from_cache` set. It stores only `ok`. On Windows it is asked inside the held-file
hash body, after the admission and the data reopen.

Residuals, stated as they are:

- A same-size rewrite that lands inside one timestamp tick of the volume, between the stamp before the read and the stamp
  after it, leaves an equal stamp and is not seen. The owner accepts this residual. The tick is the stamp resolution of the
  filesystem (D6 measurement below). A digest taken inside that window stays in the cache under the unchanged stamp and is
  served for the life of the action token.
- A write through a shared mapping of the file need not move its times until the pages are flushed, so a mapped writer can
  change bytes the hash reads without moving the stamp.
- On Windows a holder with the right to write attributes can set the file's times, the change time included, back to an
  earlier value, and the stamp then equals the earlier one.
- A same-size in-place write through the owner's own open handle moved both the last-write time and the change time at
  once on the Windows host measured (2026-12-18, one Windows host, OS build 26300, NTFS, an elevated administrator
  token). The measurement says nothing of a host or a filesystem it did not cover, and LocalSystem was not measured.
- The data open and the reads can move the file's access time where the filesystem records it; they never move the
  modification or change time.
- On Windows a parked duplicate of the owner's handle did not block the owner's delete or rename of the file, except where
  the owner had opened the file with `FILE_SHARE_NONE`, where it held them until the duplicate was released (measured on the
  same host and token; ADR-3012 D4). The attribute-only reopen of the agent's own handle asks no data right, so it does not
  block another holder.
- One slot serves the whole process: a hash blocked on one volume answers `Abandoned` to every other hash until the OS
  returns.

Measurement for `hash_open_descriptor`: a lab program that is not committed calls the function on a regular file of 1 MiB,
64 MiB and 512 MiB (five calls each, warm, then with the page cache dropped, then under a 100 MB/s and 150 IOPS throttle),
checks each digest against `sha256sum`, rewrites a one-byte file 200,000 times to count the distinct change times, and
hashes a file straight after a write on a whole-second filesystem. On Windows it also times the reopen alone. The figures
are filled in from one lab run per OS and stay marked until it is made.

Linux (one host: Ubuntu 26.04 under WSL2, kernel 6.18, debug build with `-g1`, ext4 on a virtual disk, run as root, the host
otherwise idle): the worst healthy call took 13.2 ms for 1 MiB, 892 ms for 64 MiB and 6,771 ms for 512 MiB across the warm,
cold and throttled runs, about 80 MiB/s, and every digest matched `sha256sum`. Against the deadlines the function gives
those sizes (2,250 ms, 18 s and 130 s) every D6 ratio holds, the tightest being about 19 times (512 MiB), and the
4 MiB/s floor is about a twentieth of the measured rate. Stamp resolution on ext4: 200,000 same-size rewrites gave 200,000
distinct change times. Whole-second rule on a loop-mounted ext3 image: a 1 MiB file hashed straight after it was written
read `changed` three times out of three.

macOS (Apple M4, 10 cores, 32 GiB, macOS 27.2.1, unoptimised debug build, run unprivileged, file warm in the page cache, 10 calls per size on a quiet host): worst healthy call 14.1 ms for 1 MiB, 907.5 ms for 64 MiB and 7141 ms for 512 MiB (about 72 MB/s); each deadline is at least 18 times the worst.
Windows (2026-12-24, one Windows 11 host, OS build 26300.10251, an NTFS volume on an NVMe SSD, MSVC debug build, idle, the files written just before the call so the pages were cached, a fresh file and no action token for every call, `descriptor_hash_deadline(size)` as the deadline; a throwaway case not committed, run under three tokens: an elevated administrator, LocalSystem and the virtual service account `NT SERVICE\YuzuAgent`): a 1 KiB file (the whole call: hand-off, duplicate, reopen, one block) took at most 17.1, 22.0 and 17.1 ms; a 1 MiB file took at most 29.9, 29.9 and 33.3 ms; a 64 MiB file at most 926.0, 1060.3 and 967.4 ms; a 512 MiB file at most 8697.5, 8017.6 and 7371.7 ms (15, 15, 5 and 3 calls per size and token; every call answered `ok`). The worst 512 MiB call is about 59 MiB/s. Against the worst of the three tokens the four ratios are: base deadline 2000 ms over the slowest 1 MiB call, 60 times; the 18 s deadline of 64 MiB over its slowest call, 17 times; the 130 s ceiling over the slowest 512 MiB call, 14.9 times; the floor rate of 4 MiB/s is 6.8 percent of the slowest measured rate; `kDescriptorReopenStall` (1000 ms) over the slowest whole 1 KiB call, which holds the reopen, 45 times. Each is past the margin D6 asks for, so no constant changes. The reopen alone is not timed apart from the call, so the last ratio is a lower bound on the stall's margin. A cold file, a spinning disk and a loaded volume are not covered. The kind of handle was a pipe end with a read pending on another thread in the same process: the first listing took 278 to 285 ms and parked one probe, and three further listings took 20 to 25 ms each, reported that handle as an unreadable `other` row and left the parked count at one, so a listing that finds a handle already parked starts no second probe, under all three tokens.
Stamp resolution on APFS: 20,000 same-size rewrites gave 20,000 distinct modification times and 20,000 distinct change times, the smallest step 1166 ns. On NTFS it is not measured.

D6 needs `kDescriptorHashBaseDeadline` to be at least four times the slowest healthy 1 MiB call, the floor rate at most a
quarter of the slowest healthy rate, the longest deadline at least four times the slowest healthy 512 MiB call and
`kDescriptorReopenStall` at least four times the slowest healthy reopen; a constant under that margin is raised in its own
commit. Not covered by any figure: a cold file on a spinning disk, a loaded volume, a network or FUSE filesystem (refused),
and on Windows a non-administrator service account.

`yuzu::agent::read_mapped_files` and `yuzu::agent::hash_mapped_file` (`agents/core/include/yuzu/agent/mapped_file_read.hpp`,
ADR-3012) are the files a process has mapped as code and the SHA-256 of one of them, on Linux, macOS and Windows. Both
run under D1 to D4.

| Function (`yuzu::agent`) | Header | Constants | Deadline | Slot | One deadline covers |
|---|---|---|---|---|---|
| `read_mapped_files` | `mapped_file_read.hpp` | `kMappedFilesDeadline` | 30000 ms | `g_mapped_files_slot` | the wait for the slot and one listing of one process, or of every process up to 16,384. Linux: the `/proc` walk and, for each process, the directory open, two `stat` reads and one read of `maps` (16 MiB at most), and for a named pid whose directory is absent one read of this process's own mount table. macOS: the one pid listing and for each process two resource-usage reads and one `PROC_PIDREGIONPATHINFO` call per region (1,048,576 at most). Windows: the one process snapshot, for each process one open, two time samples and one `VirtualQueryEx` call per region (1,048,576 at most), and for each image mapping one kernel name read and, for a name on a local disk, one attribute open of that name and a second name read |
| `hash_mapped_file` | `mapped_file_read.hpp` | those of `hash_open_descriptor`, through `descriptor_hash_deadline(size)` | 2000 ms plus the file size at 4 MiB/s, at most 130,000 ms; a request's byte limit is clamped to 512 MiB | `g_descriptor_hash_slot`, shared with `hash_open_descriptor` | the wait for the slot and the whole hash of one file: on Linux and macOS one open of the listed path by the checked opener, the identity and filesystem checks and the reads; on Windows one attribute open of the listed NT name, then the own-handle checks, the data reopen and the reads |

The listing's worker takes no new process or region after three quarters of the deadline, so a listing the budget cut is
`Completed` with the rows it has; the time is checked before every 64th region and, on Windows, again before each
attribute open. An open, a name read or a region query that does not return abandons the worker, which holds the slot
until it does. Neither function runs a probe thread. A zero or negative deadline starts nothing and answers `TimedOut`.

Measurement for `read_mapped_files` and `hash_mapped_file` on macOS (2026-12-28, one Apple M4 host, 10 cores, macOS
27.3.1, a debug build of agent-core, an ordinary user, load average between 2 and 5; a throwaway program with the same
calls, not committed): 20 listings of the whole host (874 processes, 333 of them refused, 1,213 rows) took 407 ms at the
fastest, 413 ms at the median and 426 ms at the slowest, so `kMappedFilesDeadline` is about 70 times the slowest; 100
listings of one process took 0.7 ms at the median and 1.4 ms at the slowest. Five hashes per size of a file warm in the
page cache took at most 13.7 ms for 1 MiB, 861 ms for 64 MiB and 6,927 ms for 512 MiB, each digest equal to
`shasum -a 256`; the tightest deadline ratio is about 19 times (512 MiB). Not measured: the Windows attribute open and two
name reads per image mapping timed alone (about 85 microseconds per row with everything included), a Linux host with more
processes, root on macOS, and a cold file. A host that measures a healthy listing over 7,500 ms raises the constant.

Measurement for `read_mapped_files` and `hash_mapped_file` on Linux (2026-12-29, one x86_64 virtual machine with Ubuntu
26.04.1, a debug build with `-g1`, a private PID namespace of 13 processes and 314 rows, run as root and as uid 990 with
`CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`; a throwaway program with the same calls, not committed): the slowest of 50
listings of the whole namespace took 5.9 ms as root and 5.0 ms as uid 990, so `kMappedFilesDeadline` is over 5,000 times
the slowest, and the slowest of 100 listings of one process took 0.38 ms. The slowest hash of a 512 MiB file took
6,861 ms against its 130,000 ms deadline (19 times); every other hashed file was at least 35 times under its deadline.

Measurement for `read_mapped_files` and `hash_mapped_file` on Windows (2026-12-29, one Windows 11 host, an MSVC debug
build, other builds may have been running, under an elevated administrator, LocalSystem and a virtual service account;
a throwaway case not committed), each process opened with `PROCESS_QUERY_INFORMATION`: 20 listings of the whole host per
account (223 processes and 10,720 rows as administrator, 218 and 10,573 as LocalSystem, 250 rows as the virtual account,
which was refused 210 of 217 processes) took 1,423 ms at the slowest, so `kMappedFilesDeadline` is about 21 times the
slowest; 100 listings of one process per account took 10.7 ms at the slowest. Every distinct mapped file was hashed once
(1,431 files), the slowest in 5,412 ms, and five hashes of the largest, 385.9 MB, took at most 5,464 ms; every hash
answered `ok`.

The time of `read_usn_enum_page` grows with the unused records one call passes, not with its buffer,
so its constant covers a limited gap only: the header states how large, and a caller that must cover
more passes a longer deadline.

Measurement for `read_physical_drives` (PR #8939, 2026-11-28, one bare-metal Windows 11 host with one NVMe drive, MSVC debug build, measured while another build was running): five runs of the whole `hardware.disks` action, which includes two WMI queries and the process start of the capture tool, took 73 to 80 ms. The 5000 ms deadline is about 60 times the worst of them.

The three measurements for `read_file_content_chunk` below come from throwaway programs that are not committed. The Windows run was made before the file's change time was added to the stamp (one more `GetFileInformationByHandleEx` call per stamp), so it does not include that call.

Measurement for `read_file_content_chunk` (2026-12-03, the macOS development host: Apple M4, macOS 27.2, debug build, idle, a 3 MiB file in the page cache): 400 sequential calls per size, each including the worker hand-off and the open through the legs. A 262,144-byte chunk took p50 0.13 ms, p95 0.15 ms, worst 1.49 ms; a 1,048,576-byte chunk took p50 0.15 ms, p95 0.17 ms, worst 0.21 ms. The 5000 ms deadline is more than 3,000 times the worst of them.

Measurement for `read_file_content_chunk` on Windows (2026-12-03, one Windows 11 Pro host, OS build 10.0.26200, an NTFS volume, MSVC debug build, a 3 MiB file in the page cache on a Defender-excluded path, not idle: a Linux build ran on the same box; a throwaway program with the same loop, not committed): two runs of 400 sequential calls per size. A 262,144-byte chunk took p50 0.403 and 0.503 ms, p95 0.532 and 0.645 ms, worst 0.643 and 0.806 ms; a 1,048,576-byte chunk took p50 0.825 and 0.839 ms, p95 1.041 and 1.127 ms, worst 3.002 and 2.608 ms. The 5000 ms deadline is more than 1,600 times the worst of them.

Measurement for `read_file_content_chunk` on Linux (2026-12-03, the kingsley WSL lane host: kernel 6.18.58.1-microsoft-standard-WSL2, an ext4 volume, debug build, a 3 MiB file in the page cache, not guaranteed idle: a throwaway program with the same loop, not committed): 400 sequential calls per size, every call completed. A 262,144-byte chunk took p50 0.113 ms, p95 0.153 ms, worst 0.244 ms; a 1,048,576-byte chunk took p50 0.141 ms, p95 0.175 ms, worst 0.294 ms. The 5000 ms deadline is more than 17,000 times the worst of them. The macOS figures above come from the run made at the build commit and were not repeated at the final commit.

Measurement for `read_efi_variable` (2026-12-10, one arm64 UEFI virtual machine: Ubuntu 24.04.5, kernel 6.8.0-139-generic, efivarfs and sysfs mounted, Secure Boot disabled and the platform in Setup Mode; virtual firmware, not bare metal; a throwaway program with the same loop, not committed): 400 sequential calls of `read_efi_variable(var, kEfiVariableDeadline)` per variable, run as root, cold (a fresh process after the page cache was dropped) and warm, and every call completed. Only `MokListRT` (1124 B) and `MokListXRT` (76 B) exist on that machine; `PK`, `KEK`, `db` and `dbx` are absent, and those absent opens were timed too. The worst single call of any variable, in any run, took 0.497 ms. `kEfiVariableDeadline` holds only if the worst healthy time is 1,250 ms or less (4x, D6): the worst time is far under that bar, and the 5000 ms deadline is about 10,000 times the worst healthy read, so `kEfiVariableDeadline` stays at 5000 ms. Not covered: a large `db` or `dbx` (tens of KB) on bare metal, and a non-root uid, which was not tested; a host that measures more than 1,250 ms raises the constant.

A cold file, and a network or spinning disk, are not covered by these figures; D6 needs the deadline at least four times the worst healthy read on a real host, so a host that measures a chunk over 1,250 ms raises the constant.

Measurement for `read_volumes` (2026-12-10, one Windows 11 host, an elevated administrator token, MSVC debug build, idle, three fixed volumes, one with a drive letter, none removable, none on a network and none unreadable; a throwaway test case in a scratch tree, not committed): ten consecutive calls each answered Completed with all three volumes. The calls took 0.274 ms at the fastest, 0.286 ms at the median and 0.834 ms at the slowest, the slowest being the first (cold) call. `kVolumesDeadline` is 15,000 ms, about 17,985 times the slowest, so D6's four-times rule holds with a wide margin. The three `volume` rows of the device record were 96, 91 and 92 bytes against the server's 144-byte row budget. The figures cover a healthy host with three volumes only: a host with many volumes, a removable or network volume, a slow disk, a non-administrator service account (where a volume open can be refused) and a wedged device are not measured, and a host whose healthy walk exceeds 3,750 ms raises the constant.

Measurement for `read_volume_names` (2026-12-14, one Windows 11 host, an MSVC debug build, three fixed volumes of which one has a drive letter, none removable, none on a network; a throwaway program with the same call, not committed): nine consecutive calls of `read_volume_names(kVolumeNamesDeadline)` alone, the cold first call included, each answered `Completed` with all three volumes. The calls took 0.16 ms at the fastest, 0.18 ms at the median and 0.68 ms at the slowest, the first. `kVolumeNamesDeadline` holds only if the worst healthy time is 1,250 ms or less (4x, D6): it is, by a factor of about 1,800, so the constant stays at 5000 ms. Not covered: a host with many volumes, a volume that is slow to list, and a non-administrator service account.

Measurement for `hash_file_handle_bounded` (2026-12-13, one Windows host, native MSVC debug build, idle apart from the run, a solid-state disk; the hidden case `[win_file_hash_measure]` in `tests/unit/test_win_file_hash.cpp`, run as a user token and again as LocalSystem, both I/O modes, two passes each, on files the case had just written, in a directory inside the antivirus exclusion, so their pages were warm): the 1 MiB file took 0.014 to 0.021 s per call, the 64 MiB file 0.903 to 0.915 s (69.9 to 70.9 MiB/s), the 1 GiB file 14.55 to 20.05 s (51.1 to 70.4 MiB/s) and the 4 GiB file 58.46 to 64.35 s (63.7 to 70.1 MiB/s); every call answered `Completed` with outcome `ok`. The hash is CPU-bound at about 70 MiB/s in a debug build. `kHandleHashBaseDeadline` holds only if it is at least four times the slowest healthy 1 MiB call (4 x 0.021 s = 84 ms; 2000 ms is about 95 times), `kHandleHashFloorBytesPerSecond` only if it is at most a quarter of the slowest healthy large-file rate (51.1 / 4 = 12.8 MiB/s; 4 MiB/s is about 12 times below), and `kHandleHashDeadlineCeiling` only if a 4 GiB file at the floor rate fits under it (1024 s plus the base is 17.1 minutes against the 30-minute ceiling; the slowest measured 4 GiB call took 64.35 s), so the three constants stay. The caller sizes its deadline with `handle_hash_deadline(size)` and the call clamps it to the ceiling. `ReOpenFile` with the open-reparse-point flag added the data right to a handle opened with attribute-read and synchronize only, under both tokens. Not covered by these figures: a release build, a spinning disk, a network share and ReFS. The hidden case writes each file with no cache, so its first pass is cold, and takes its directory from `YUZU_TEST_FILE_HASH_RATE_DIR`: run on a directory outside the exclusion, idle and under a saturating load, it measures a cold file, a path outside the exclusion and a loaded disk. A host that measures a healthy rate under 16 MiB/s or a healthy 1 MiB call over 500 ms raises the constant. A disk that stalls in the middle of a file is not a healthy rate: the call returns `TimedOut` at the deadline and the worker stays abandoned until the OS returns.

Measurement for `hash_file_handle_bounded`, cold and loaded (2026-12-14, the same Windows host and build, on a renamed copy of the test binary and a data directory that Defender's `Get-MpPreference` does not exclude; no exclusion setting was changed). Idle host, cold and warm passes, both I/O modes: the slowest 1 MiB call took 0.023 s (the base deadline is 87 times that), the slowest healthy rate was 34.3 MiB/s on a cold 4 GiB read (the floor of 4 MiB/s has an 8.6x margin) and the slowest 4 GiB call took 119 s (four times that is 8 minutes, under the 30-minute ceiling), so all three constants hold at the D6 margin on an idle host. Known limit: under a saturating load made by another process on the same volume, a cold 1 GiB read took about 910 s (1.13 MiB/s), which is below the floor, and four times that exceeds the ceiling, so a saturated disk times out. The call answers a retryable `TimedOut` at its deadline and never a wrong digest. The loaded figure comes from a run cut short and reconstructed from a two-second sampler; it is not repeated on a release build, a spinning disk, a network share, ReFS or a milder load. Owner ruling 2026-12-14: the idle result is the healthy time the constants are set from, and the loaded limit stays recorded here.

Measurement for `read_tag_ea_bounded` and `write_tag_ea_bounded` (2026-12-15, one Windows 11 host, MSVC debug build, a local NTFS volume with volume flags `0x3e72eff`, an elevated administrator token; the hidden case `[win_file_ea_measure]` in `tests/unit/test_win_file_ea.cpp`, run by hand once, on a file the case had just made): 200 sequential reads and 200 sequential writes of the 50-byte tag on a held handle, every write a different value so every write set; every call answered `Completed` and every write `ok`. A read took 0.148 ms at the fastest, 0.162 ms at the median, 0.218 ms at the 99th percentile and 0.647 ms at the slowest; a write took 0.169, 0.184, 0.283 and 0.309 ms. `kFileEaDeadline` holds only if the worst healthy time is 1,250 ms or less (4x, D6): the slowest call is under a thousandth of that bar, and the 5000 ms deadline is more than 7,700 times the slowest read and more than 16,000 times the slowest write, so the constant stays at 5000 ms. Not measured: a pass under load, ReFS, a network share, a release build and a standard-user token (no standard account exists on the host); a host that measures a healthy call over 1,250 ms raises the constant. `[win_file_ea_volume]` reports each answer on one volume named by `YUZU_TEST_FILE_EA_DIR`: a volume that keeps no extended attributes answers `unsupported`, and a saturated volume times out and is a recorded limit, as for the handle hash.

Measurement for `open_walk_tag_key` (2026-12-22, one Windows 11 host, MSVC debug build, a local NTFS volume with real-time antivirus protection on, an elevated administrator token): 40 consecutive opens through `open_walk_tag_key`, deadline 10,000 ms, each create in a fresh directory, then the reopen of the key it made. Idle, a create took a median of 27 ms, 76 ms at the 95th percentile and 93 ms at the slowest; under load (six spinning threads and a 128 MiB write and read loop on the same volume) a create took a median of 60 ms, 138 ms at the 95th percentile and 147 ms at the slowest. A reopen took 1.3 ms at the slowest idle and 1.7 ms at the slowest under load. Every open answered ready. `kWalkTagKeyDeadline` holds only if the worst healthy time is 2,500 ms or less (4x, D6): 4 x 147 ms is 588 ms, and the 10,000 ms deadline is about 68 times the slowest healthy create, so the constant stays at 10,000 ms. Not measured: a release build, the agent's service account, a rotating disk and ReFS; a host that measures a healthy open over 2,500 ms raises the constant.

Measurement for `read_wlan_networks` and `read_wlan_connections` (2026-12-24, one Windows 11 host, an MSVC debug build, the WLAN service running, one Wi-Fi adapter present with the radio on and no network joined; the `plugin-capture` program driving the `wifi` plugin's `list_networks` and `connected` actions, an elevated administrator token and the LocalSystem account): 25 runs of each action under each identity, every run answered. The adapter scan answered a typed failure (`list_networks`, the scan-failed row) and `connected` answered not connected, so the calls that ran are the open of the WLAN client and the enumeration of one idle adapter. Whole-process wall time, process start included, took 27 ms at the fastest, 28 ms at the median and 32 ms at the slowest for `list_networks`, and 23, 24 and 26 ms for `connected`; the LocalSystem runs were 31 and 25 ms at the slowest. `kWlanDeadline` is 5000 ms, about 156 times the slowest whole-process run, so D6's four-times rule (1,250 ms) holds for the path that ran, and the constant stays at 5000 ms. Not measured: a host with an associated adapter, a scan that returns visible networks, several adapters, a host that has no WLAN service, and the first call after the radio is switched on; a host that measures a healthy call over 1,250 ms raises the constant.

Measurement for the macOS tag attribute calls and `open_walk_tag_key` (2026-12-23, one Mac, macOS 27.3.1, arm64, 10 cores, debug build, an ordinary user (not root), a local APFS volume, a warm cache, a load average of about 8 on the 10 cores from other builds; a throwaway program built at `-O0` over the unit's own header, not committed): three runs, each of 200 sequential reads and 200 sequential writes of the 50-byte tag on a held descriptor through the descriptor calls, timed as the walk makes them (the descriptor's volume facts, `fstat`, `fstatfs` and `fgetattrlist`, included), every write a different value so every write set; every write answered `written` and every read `value`. A read (the volume facts, one `fgetxattr` and the stamp) took 0.008 ms at the fastest and at the median in each run, 0.009 to 0.022 ms at the 99th percentile and 0.009 to 0.034 ms at the slowest; a write (the volume facts, the comparison read, two stamps, one `fsetxattr` and the stamp after it) took 0.016 to 0.035 ms at the fastest, 0.017 to 0.036 ms at the median, 0.020 to 0.053 ms at the 99th percentile and 0.031 to 0.069 ms at the slowest. `kWalkTagCallDeadline` holds only if the worst healthy time is 1,250 ms or less (4x, D6): the 5000 ms constant is more than 72,000 times the slowest call, so it stays. Forty opens through `open_walk_tag_key`, each create in a fresh directory and then the reopen of the key it made: a create took 3.4 ms at the fastest, a median of 4.3 ms and 24.5 ms at the slowest; a reopen took 0.088, 0.136 and 0.231 ms; every open answered ready. 4 x 24.5 ms is 98 ms and the 10,000 ms deadline is about 400 times the slowest healthy create, so `kWalkTagKeyDeadline` stays. Not measured: a network volume, a release build, HFS+, a cold cache, root, a read-only volume and a pass under a saturating load of this process's own making; a host that measures a healthy call over 1,250 ms, or a healthy create over 2,500 ms, raises the constant.

A tag set on macOS that lands late is a recorded limit: a set already entered completes and can land after the caller was told `TimedOut`. It moves the change time only (the walk's stamp holds the device, file id, size and modification time the hash read), so the next hash of that file reads the stored bytes, finds them equal and sets nothing, and a set that did not land is made then. Past the outer wait's end the worker starts no confirming hash, and its answer is a `timeout` that drops the digest.

Measurement for `read_directory_site` (2026-12-23, one Windows 11 host that is not joined to a domain, MSVC debug build, an elevated administrator token and the LocalSystem account): 25 consecutive runs of the plugin's `site` action per account, whole-process wall time including process start, with `device_name` as the baseline for the process cost; every run answered, `N/A`, the answer for a host in no site. As administrator, `site` took 22 ms at the fastest, 23 ms at the median and 36 ms at the slowest; as LocalSystem, 21, 22 and 25 ms; the baseline took 20, 23 and 73 ms as administrator and 19, 22 and 25 ms as LocalSystem. The read is not timed apart from the process. `kDirectorySiteDeadline` holds only if the worst healthy time is 1,250 ms or less (4x, D6): the slowest run is under 3% of that bar, and the 5000 ms deadline is about 140 times the slowest run, so the constant stays at 5000 ms. `read_computer_dn` is not measured: the `ou` action makes no directory call on a host that is not joined (it answers `N/A` after the join-status read), so its 25 runs timed that read and not the call to `GetComputerObjectNameW`, and the 5000 ms of `kComputerDnDeadline` is not shown against a worst healthy time. Not measured: a host joined to a domain, where each call reaches a domain controller, a slow or unreachable controller, a release build and a standard-user token; a host that measures a healthy call over 1,250 ms raises the constants.

Measurement for `read_update_history` (2026-12-24, one bare-metal Windows 11 Pro host, OS build 26300, MSVC debug build, quiet box, the LocalSystem token; a throwaway test case in a scratch tree, not committed): the history held 264 entries, and every call answered `Completed` with all 264 and `truncated` clear. With the update service stopped, the first call in a fresh process, which starts the service, took 269.7 ms and a second such call took 163.4 ms. With the service running, three fresh processes of ten calls each took 15.6 ms at the fastest and 20.4 ms at the slowest, the first call of a process being the slowest in each. `kUpdateHistoryDeadline` holds only if the worst healthy time is 5,000 ms or less (4x, D6): the slowest call, a cold start, took 269.7 ms, so the 20,000 ms deadline is about 74 times it and the constant stays at 20,000 ms. Not covered: a history near the 2,000-entry cap, an update service that is wedged or slow to start, a standard or service-account token other than LocalSystem, and a release build; a host that measures a healthy call over 5,000 ms raises the constant.

Measurement for `read_package_changes_bounded` (2026-12-24, one x86-64 Ubuntu 26.04.1 virtual machine, kernel 6.18.58.1 under a Windows host, a debug build, quiet box, run as root; a throwaway test case in a scratch tree, not committed): the dpkg database held 741 packages, and every one of 62 calls answered `Completed` with all 741 and no failure token. The first call after the page cache was dropped took 100.6 ms and a second such call 93.9 ms; three fresh processes of 20 calls each, with the cache warm, took 5.8 ms at the fastest and 8.6 ms at the slowest. `kPackageChangesDeadline` holds only if the worst healthy time is 5,000 ms or less (4x, D6): the slowest call, a cold read, took 100.6 ms, so the 20,000 ms deadline is about 199 times it and the constant stays at 20,000 ms. The rpm leg of the same constant (2026-12-28, the database of a `fedora:41` container, RPM 4.20.1, 1007 packages, 34 MB, copied into a fixture directory and read on one x86-64 Linux virtual machine, kernel 6.18.58.1 under a Windows host, a debug build, one-minute load average 2.0 at the start, run as root; a throwaway test case in a scratch tree, not committed): the first call of each of five processes answered `Completed` with all 1007 packages and no failure token. The first call after the page cache was dropped took 72.1 ms and a second such call 36.2 ms; three fresh processes of 20 calls each, with the cache warm, took 14.5 ms at the fastest and 18.2 ms at the slowest, so the deadline is about 277 times the slowest call and the constant stays. Not covered: the database of an installed rpm-based host, a host with several thousand packages, a spinning or network-backed disk, and a non-root uid; a host that measures a healthy read over 5,000 ms raises the constant.

The walk reads of the Imprint baseline (`yuzu::agent`, `walk_read.hpp`, ADR-3019) run on the same driver on
every OS. Each takes the caller's stop flag: once it is set, the wait ends within `kGiveUpGrace` (2000 ms) and
the call reads `TimedOut`. The page, stamp and hash reads below have one slot per volume each, keyed by the volume's walk root, so a call that never returns holds its own volume's slot only; past 384 distinct (read, root) pairs the later roots share one slot per read. Windows holds four slots for a root (page, stamp, hash and the handle hash inside it), so 96 roots fit before slots are shared; the other systems hold three, 128 roots.

| Function (`yuzu::agent`) | Constant | Deadline | Slot | One deadline covers |
|---|---|---|---|---|
| `read_walk_page` | `kWalkPageDeadline` | 60000 ms | one per volume | one directory acquired hop by hop (Windows: the volume root and each directory below it) and one page of at most the caller's cap of names |
| `read_walk_stamp` | `kWalkStampDeadline`, plus `kWalkTagCallDeadline` (the same 5000 ms as `kFileEaDeadline`) when the volume carries a key and reads tags (Windows, macOS) | 10000 ms, plus 5000 ms | one per volume | the no-follow open of one entry and its stamp; no byte of the file is read; with a key and tag reads, one tag attribute read on the held handle or descriptor after the stamp (Windows: `read_tag_ea_bounded`; macOS: the descriptor's volume facts (`fstat`, `fstatfs`, `fgetattrlist`), one `fgetxattr` and the stamp after it), and the tag's lead from it |
| `hash_walk_file` | the caller's deadline plus `kWalkStampDeadline`, plus `kWalkTagCallDeadline` and the caller's deadline again when the volume carries a key (Windows, macOS) | Imprint: `handle_hash_deadline(size)` times 100/50 (its duty percent), at most 3590000 ms, plus 10000 ms | one per volume | the open, the two stamps and the reads of one file; on Windows the reads are `hash_file_handle_bounded` under a second per-volume slot of its own, whose own ceiling applies; with a key, after a hash that answered `hashed` and unless the stop flag is set, one tag attribute write on the same handle or descriptor (Windows: `write_tag_ea_bounded`; macOS: the descriptor's volume facts, the comparison read (`fgetxattr`), the stamps and one `fsetxattr`), and, when that set a tag, the file is hashed once more on the same handle and the answer carries the second hash's digest and stamp; on macOS the second hash gets the caller's deadline or what is left of the outer wait, whichever is less, and none starts past the outer wait's end |
| `open_walk_tag_key` | `kWalkTagKeyDeadline` | 10000 ms | `g_tag_key_slot` | one `TagKey::open_or_create` of the agent's data directory on the worker: it opens the key file, creates it only when absent and, on Windows, wraps or unwraps it (macOS: owner and mode `0600`, no wrap); the answer carries the key in a control block made in agent core, so the last reference may be dropped on any thread; the measured worst healthy time is in the paragraphs "Measurement for `open_walk_tag_key`" and "Measurement for the macOS tag attribute calls" above and below the table |
| `read_walk_mounts` (Linux, macOS) | `kWalkMountsDeadline` | 10000 ms | `g_mounts_slot` | the whole mount table |
| `read_free_space` | `kWalkSpaceDeadline` | 5000 ms | `g_space_slot` | one free-space query of the volume holding one directory |
| `walk_thread_scope` | none | none | none | the calling thread's priority and cloud-file settings; no file or device is read |
| `walk_hash_kind_of` (Windows) | none | none | none | maps a finished hash's answer; no OS call |

Measurement for the walk reads (2026-12-15, one Mac, macOS 27.2.1, arm64, 10 cores, debug build, warm file
cache, not guaranteed idle; a temporary test case, not committed): `read_walk_page` of a directory of 50,000
files, worst of 10 calls, 211 ms; `read_walk_stamp`, worst of 50,000 calls, 3.4 ms; `read_walk_mounts`, worst of
100 calls, 1.2 ms; `hash_walk_file` at duty 50, a 1 GiB file, worst of 3 calls, 36.4 s, and a 1-byte file, worst
of 1,000 calls, 0.26 ms; `read_free_space` of the temporary directory, worst of 1,000 calls, 0.27 ms. A cold
file and a spinning disk are not measured there.

Measurement on Windows (2026-12-18, one Windows 11 host, native MSVC debug build, SYSTEM account, an NTFS
volume on a virtual disk, warm cache unless stated; probe programs, not committed; the stamp and hash figures
were taken at commit 1b3665a84b): `read_walk_page` of a directory of 50,000 names, 405 ms on the first read and about
366 ms warm (deadline 60,000 ms); `read_walk_stamp`, worst of 20 calls, 0.61 ms (deadline 10,000 ms); `hash_walk_file`
at duty 50, a 1 GiB file, 33.3 s and 33.6 s in two runs; a directory of 100,000 names, 1.17 s for its raw listing in
two pages of 50,000, and 604.7 s for the baseline's enumeration of the tree holding it (real boundary, duty-paced
with real naps, 103,609 entries over 260 steps). Store calls at the default 4 GiB budget, on a store filled to
10,700,000 files (a 3.5 GB file): `ImprintDb::open`, integrity check included, 362.8 s against the 515 s deadline
computed for that file size (a ratio of 1.42, below four times). Owner ruling 2026-12-19: the ratio stays recorded as
measured and the constant is unchanged; the integrity check alone was not timed. The slowest store call, `evict_coldest`
of a batch of 1,000, 4.93 s against its 30 s deadline.

Measurement on Linux (2026-12-18, one Linux host: WSL2, ext4 on a virtual disk, root, debug build, load average 0.4 at
the start and the Windows run above going on beside it; a probe program, not committed; "cold" is the guest's page
cache dropped, the Windows host's cache was not): `read_walk_page` of 50,000 names, worst of 10 calls, 178 ms warm and
228 ms cold; of a directory of 100,000 names, one page of 50,000 378 ms warm and 449 ms cold, and the whole directory
in three pages 584 ms warm and 616 ms cold; `read_walk_stamp`, worst of 50,000 calls, 13.3 ms warm and 2.1 ms cold;
`hash_walk_file` at duty 50, a 1 GiB file, worst of 3 calls, 27.4 s warm and 27.5 s cold. Under a cgroup `io.max`
limit of 100 MB/s and 150 IOPS on the disk (an emulation of a slow disk on a virtual one, not a rotating disk), the
page of 50,000 names took at worst 267 ms and the hash 27.3 s; the paced hash reads about 39 MiB/s, below that limit,
so the limit did not slow it.

Not measured: a physical rotating disk, a Windows cold cache, the length of a reconcile pass, a network
filesystem, a 4 GiB file, a saturating concurrent load, a release build, and a non-root uid.

The Imprint hash is paced: the pacer reads the device's load between reads and naps so that the file is read
for the duty percent of the time (Imprint passes 50), which is why the deadline above is the handle hash's
deadline stretched by 100/duty. The deadline and the stretch come from one pace limit, so a change to the duty
changes both. Owner ruling 2026-12-18: the walk and hash deadlines on a real rotating disk, and on a Windows
cold cache, stay unmeasured and are recorded as such; the D6 four-times rule is not shown for them.

**`device_ci` OS and posture reads (2026-12-29).** The `device_ci` daily-sync source reads `os_info`
`os_display_version`, `timezone`, `last_boot` and `install_date`, `device_identity` `site`,
`bitlocker` `state`, `mgmt_posture` `posture` and `virtualization` `host` as section actions under
`kDeviceCiSectionLimit` (60 s, `agents/core/src/sync_source_device_ci.hpp`), with no new constant and
no new slot; the bounds inside each plugin are as they are for a dispatch. Measurement (2026-12-30, debug
builds, each read five times through `tools/plugin-capture`, so process start and plugin load are
included and each time is an upper bound): the worst healthy call was 1.9 s on a macOS arm64 host
(the first call of one process; the others at most 0.33 s), 134 ms in an elevated Windows session and
133 ms in a Linux virtual machine as root. `kDeviceCiSectionLimit` holds only if the worst healthy
time is 15 s or less (4x, D6): it is, and the limit is at least 30 times the worst time. `device_identity` `site` answers
`unsupported_os` on macOS and Linux, and the Linux virtual machine has little for `bitlocker`,
`mgmt_posture` and `virtualization` to read. Not covered: a slow or network-backed disk, a cold boot,
a release build, a run as LocalSystem, a domain-joined or MDM-managed Windows host under load.

### D7. Not covered; stays in #3925

- File reads on dead network mounts (including a `read_file_content_chunk` of a path on a mount nothing
  refused).
- The reconnect thread-pool join.
- Three reads the certificates plugin makes on its action thread, under the action's cooperative deadline and
  never interrupted, so a call that blocks overshoots the deadline by its own duration: the mount table
  (`read_mount_table`, shared with the file search; the kernel's table, no path an operator named), the four
  known-folder lookups of the Windows scan (`SHGetKnownFolderPath` for ProgramData, Program Files, Program Files
  (x86) and the Windows directory: fixed local folders) and the walker's directory listings (a network mount is refused
  before a listing opens it, so only a dead filesystem of another kind can block one; the action's stop is asked between
  entries). ADR-3010 D7 states each.
- The busy-worker and queue-depth metric.
- The `disk_actions` `smart` action's `DeviceIoControl` reads.
- Blocking plugin calls not in the D6 table, for example the firewall plugin's own
  `GetAdaptersAddresses` and Echo's outbound mapped-drive (`WNet*`) enumeration.
- The account-name lookups of agent-core's process enumerator (`agents/core/src/process_enum.cpp`:
  `LookupAccountSidW` on Windows, `getpwuid_r` on Linux and macOS). `enumerate_processes()` runs them on its
  caller's thread with no deadline; `read_account_names` does not bound them.
- Reads of a fixed local path no operator or caller named, on the plugin's action thread with no deadline.
  The `os_info` plugin makes these: the `/etc/localtime` link read (Linux and macOS), and on Linux
  `/etc/os-release`, `/etc/timezone`, `/proc/version`, `/proc/uptime`, `/proc/stat` and the `statx` of `/` for
  the install date; on macOS the `/System/Library/CoreServices/SystemVersion.plist` read and the
  `/var/db/.AppleSetupDone` stat. They are files of the kernel or the base system, not network mounts, so the
  residual is the one #4875 tracks for a hang on a local filesystem. `os-release`, `timezone` and `proc/stat`
  go through the byte-capped shared readers (`read_file`, `read_file_no_follow`); the `proc/version`,
  `proc/uptime` and `SystemVersion.plist` reads are plain stream reads with no byte cap. The `hardware`
  plugin's reads of the attributes under `/sys/class/dmi/id` are of this kind: the directory is the
  kernel's, each attribute name is a literal, no path comes from a caller, and each is one no-follow read
  capped at 256 bytes (`read_file_no_follow_at`); `model_name` reads `sys_vendor`, `product_name` and
  `product_version` this way. The `antivirus` plugin's reads of `/proc/<pid>/status`, for each pid `pgrep`
  lists (the pid is digits only; capped at 64 KiB), are of this kind: each is one no-follow read
  (`read_file_no_follow`). A new fixed-path read of the same kind joins this entry only when the file
  belongs to the kernel or the base system and no path comes from a caller; any other path needs its own
  agent-core function (D1).
- The `device_identity` reads of `/etc/sssd/sssd.conf` on Linux, on the plugin's action thread with no
  deadline. `domain` reads it through `read_file_no_follow`, capped at 64 KiB, with links refused; `ou` reads
  it with a plain stream, with no byte cap and following links. The path is fixed and no caller names it, but
  the file is the sssd daemon's configuration, not a file of the kernel or the base system, so the fixed-path
  entry above does not cover it. The residual is the one #4875 tracks for a hang on a local filesystem. A
  further read of this file joins this entry only while the path stays fixed.
- Two blocking calls of the `wifi` plugin that agent-core does not bound: the macOS `connected` read of
  CoreWLAN (`wifi_corewlan.mm`: the interface, the association, the signal, the channel and
  `noiseMeasurement`), which runs in process on the plugin's action thread with no deadline, and the connect of
  its Linux D-Bus rung (`sd_bus_open_system`), which has libsystemd's own timeout and sits outside both the
  rung's own 5 second method-call budget and the action's 45 second budget. The plugin README states both. Its
  Windows WLAN calls are agent-core's `read_wlan_networks` and `read_wlan_connections`.
- The frozen plugin-local `bounded_call` sites (the gate's table; a wrapper definition counts):

| File under `agents/plugins/` | Sites |
|---|---|
| `disk_space/src/disk_space_plugin.cpp` | 1 |
| `discovery/src/discovery_plugin.cpp` | 1 |
| `echo/src/echo_mapdrive_collector.cpp` | 1 |
| `echo/src/echo_registry_source.cpp` | 2 |
| `files/src/file_search_shell.cpp` | 1 |
| `files/src/file_search_win.cpp` | 1 |
| `installed_apps/src/installed_apps_pkgdb_read.hpp` | 1 |
| `ioc/src/ioc_plugin.cpp` | 1 |
| `power_health/src/power_health_plugin.cpp` | 10 |
| `printing/src/printing_plugin.cpp` | 3 |
| `processes/src/processes_plugin.cpp` | 2 |
| `procfetch/src/procfetch_plugin.cpp` | 1 |
| `windows_updates/src/windows_updates_plugin.cpp` | 1 |

- The agent-core drivers that predate the shared one: `msi_database_read.cpp`, `bundle_id_read.hpp`
  and `dism_bounded_call.cpp`.

Other bounded sites in agent-core also call `bounded_wait.hpp` directly and not the shared driver.
They are valid callers:

- `keychain_read.hpp` (macOS keychain reads).
- `passwd_lookup.cpp` (account database lookups).
- `enrollment_token_file.hpp` (the enrollment token file read).
- `server_address_resolver.cpp` (server name resolution).
- `bounded_collectors.cpp` (the time limit on a plugin capture, for the installed-software and
  device_ci sources). Its worker runs plugin code, so teardown waits for it and hard-exits instead of
  unloading under it.

## The #3925 acceptance criteria

| Criterion | Answer |
|---|---|
| A recorded decision on bounding OS calls, covering COM, `DeviceIoControl`, `ioctl` and IOKit, and in-flight resources | D1 and D3. The `disk_actions` `volumes` reads are `read_volumes`; its `smart` reads are not converted (D7, #3925). |
| A shared primitive is safe against unload, and the `bounded_wait.hpp` limits are met or superseded | D1, D2 and D5. The worker runs agent-core code; at most one is abandoned per function (the probe lane of D2's 2026-12-16 update excepted); a refusal at the 64-call ceiling is `Rejected`, reported as `deadline_exceeded`; plugin use is superseded. |
| The `filesystem_posture` VSS read adopts the outcome and its hazard banner is removed or narrowed | It calls `read_vss_snapshots`; the banner is gone and the plugin README states the 15 s bound. |
| A test or documented manual procedure shows a wedged provider no longer exhausts the dispatch pool | Test: `tests/unit/test_bounded_single_flight.cpp`, `a stalled slot does not wedge the thread pool`: with the call still blocked, all twelve tasks on a four-thread pool finish (one `TimedOut`, the rest `Abandoned` or `Busy`) and a later plain task runs. Per reader, for example `tests/unit/test_win_vss_snapshots.cpp`: a never-returning reader times out, the next call is `Abandoned` without starting a reader, then the slot recovers. Manual procedure below. |

Manual procedure, on a disposable Windows machine:

1. Record the agent's dispatch worker count (the hardware thread count, clamped to 4 to 32).
   Suspend `VSSVC.exe` and dispatch at least twice that many concurrent
   `filesystem_posture.snapshots`. Each answers within 15 s plus 2 s with a constrained result. An
   `os_info.os_name` sent before the first of them times out answers within 15 s plus 2 s.
2. With the process still suspended, a later snapshot call answers at once with
   `abandoned_call_pending`, and an `os_info.os_name` sent after the first timeout answers in under
   1 s.
3. Resume the process. The next snapshot call completes.
4. Enable Windows Error Reporting local dumps for the agent first, so that an absent dump is
   evidence. Suspend the process again, let one snapshot call time out, and stop the agent service
   while the process is still suspended. It stops inside the service stop timeout, the old agent
   process is gone and no crash dump is written. Start it with the process still suspended: the
   first snapshot call answers within 15 s plus 2 s with `deadline_exceeded` (a new agent process
   has no abandoned call), and the next answers at once with `abandoned_call_pending`. Resume the
   process. The next snapshot call completes.

The other items raised in the #3925 comments (POSIX file reads, the reconnect join, the metric) are
the D7 list and stay there.

## Consequences

- A hung service costs one blocked agent-core thread per function instead of a dispatch worker per
  command (the probe lane of D2's 2026-12-16 update can hold up to its parked cap). The blocked thread
  stays until the OS call returns or the process exits.
- A new blocking call means a new core function, its own slot and constant, and a portable result
  type the plugin's decisions can be unit-tested on.
- Capped reads report a partial list where an uncapped read would have streamed everything.
