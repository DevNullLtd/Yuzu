# Resource Ledger: in-process dpkg and rpm package-database readers (SAM-45)

New or modified owned resources in `agents/shared/` (`pkgdb_budget.hpp`, `dpkg_status_parsers.hpp`,
`rpmdb_parsers.hpp`, `posix_secure_read.hpp`), in agent-core (`agents/core/include/yuzu/agent/pkgdb_read.hpp`, the
reader, shared with the file-list reads) and in `agents/plugins/installed_apps/src/`
(`installed_apps_pkgdb_read.hpp`, which now holds only `read_host_packages_bounded`; `installed_apps_plugin.cpp`,
`installed_apps_inventory.hpp`, `installed_apps_parsers.hpp`), plus the macOS receipt parser in agent-core
(`macos_receipt_plist.hpp`, its own section below). Entries name functions, types and members, never
line numbers, so a later edit to a header cannot leave one stale.
The whole `read_host_packages_bounded` read runs on one `bounded_call_ex` worker, and every handle of that read
is created and closed on that worker (the file-list and receipt-parser sections state their own threads). Where
a path is not covered, the entry says so.

## Resources

### Package database descriptor (rpm sqlite / ndb / bdb file)
- **Site:** `read_rpm_dir` (`yuzu/agent/pkgdb_read.hpp`); one per candidate file tried (the open is the
  `open_file_no_follow_at` call in its candidate loop).
- **Allocated by:** `openat_retry` inside `open_file_no_follow_at` (`posix_secure_read.hpp`), flags
  `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC` (`kFileFlags`). The regular-file check is an
  fstat on the descriptor.
- **Owner type:** `ScopedFile` (`posix_secure_read.hpp`, move-only), carried in `FileOpen::file`.
- **Release point:** `~ScopedFile` at the end of the loop iteration. The `continue` and every `return` in
  `read_rpm_dir` leave through it.
- **Transfer:** one move, local to `FileOpen::file`. Everything else borrows the int: `stamp_of`, the
  `fd_source` closure (captured by value) and `read_rpm_sqlite`'s 20-byte header pread. The temporary
  `ByteSource` lives to the end of the `read_blobs(...)` call.
- **Failure cleanup:** RAII only.
- **Not covered / limitation:** sqlite reopens the path with its own handle (see the `sqlite3*` entry), so the
  before/after stamp proves the inode this descriptor opened, not the one sqlite reads. Documented residual.

### rpm transaction lock file descriptor (`.rpm.lock`), ndb and Berkeley DB only
- **Site:** `rpm_transaction_refusal` (`yuzu/agent/pkgdb_read.hpp`), called from `read_rpm_dir`
  after the first stamp and before the first read, and only when the candidate has a byte-source reader
  (`c.read_blobs`, that is ndb and Berkeley DB; sqlite is never probed). One per ndb or bdb database read.
- **Allocated by:** `open_file_no_follow_at(dir_fd, ".rpm.lock")` through the database's own directory
  descriptor, flags `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC` (`kFileFlags`; `O_NONBLOCK` is what keeps
  a FIFO in that slot from blocking the open). Opened read-only; the file is never created.
- **Owner type:** the `ScopedFile` inside the `const auto lock` (`FileOpen`) local to the function. Move-only.
- **Release point:** function return, on every path: absent file, refused open, failed query, locked, free.
- **Transfer:** never. `lock.file.fd()` is lent as an `int` to the `lock_query` callable for the duration of that
  one call; nothing stores it.
- **Failure cleanup:** RAII only. ENOENT is "no transaction has run here" (not locked); a link, a non-regular
  file or any other open error maps to its own `PkgDbCause` (`symlink_refused`, `not_regular`, `unreadable`); a
  failed `fcntl` is `unreadable`. None of them reads as "not locked".
- **Lock behaviour:** the function NEVER takes a lock. The only fcntl call is `F_GETLK` over a stack
  `struct flock` (`F_WRLCK`, whole file), which asks whether a write lock would conflict and changes nothing. No
  `flock`, no `F_SETLK`, no `F_OFD_SETLK` in production code, so the reader cannot delay rpm. The query is
  non-blocking, so there is no `EINTR` retry path.
- **Not covered / limitation:** rpm's lock path is configurable (`%_rpmlock_path`); one moved out of the database
  directory is not seen. The probe is a write lock on purpose, so a shared holder also reads as locked.
- **Test seam:** `lock_query` (default `default_lock_query`) is overridable by a test only, so a failed
  query can be shown to read as `unreadable`.

### dpkg text files (`status`, each `status.d` file)
- **Site:** `read_dpkg` (path form) and `read_dpkg_status_d` (directory-descriptor form).
- **Allocated by:** `openat_retry` in `read_file` / `read_file_at`.
- **Owner type:** the `ScopedFile closer` in `read_open_fd` (`posix_secure_read.hpp`); the bytes are the
  `std::string` in `FileRead`, capped at `dpkg_max_bytes`.
- **Release point:** `read_open_fd` return.
- **Transfer:** `file.data` is lent to `parse_dpkg_status` as a `string_view`; the parser copies every field it
  keeps. The buffer dies at the end of the loop iteration (status.d) or of the function (status).
- **Failure cleanup:** an oversized or I/O failure clears `data`. Any failure returns no packages.
- **Not covered / limitation:** the path form applies `O_NOFOLLOW` to the leaf only; ancestors are followed.

### Directory streams (`DIR*`): rpm directory, `status.d`, and the dpkg updates directory
- **Site:** `read_rpm_dir`, `read_dpkg_status_d` and `dpkg_updates_failure` (its directory handle is the
  `open_dir_no_follow` result at the top of the function).
- **Allocated by:** `open_dir_no_follow` and `finish_dir_open` (`posix_secure_read.hpp`, `fdopendir`).
- **Owner type:** `ScopedDir` (`posix_secure_read.hpp`, move-only). The raw fd is owned by the `DIR*` or
  closed once on failure, never both.
- **Release point:** function exit.
- **Transfer:** borrowed. `dir.dir.get()` goes to `walk_dir_capped`, and `dir.dir.fd()` goes to the `_at` opens
  (including the `.rpm.lock` open above), all before the function returns. A `dirent*` is valid only inside the
  walk callback. `read_dpkg_status_d` copies `d_name` into `names`.
- **The updates directory in particular:** only NAMES are listed. `dpkg_updates_failure` opens and reads nothing
  inside `var/lib/dpkg/updates`; the callback tests each name against the digits-only rule
  (`is_dpkg_journal_record`) and stops the walk on the first journal record. It stores no name. The walk
  is bounded by `dir_entry_bound` (twice `max_packages`, then `row_cap`) and polls the deadline per entry
  through `budget.check_time()`. An absent directory is "no journal"; a link, a non-directory or a failed listing
  is a named failure (`dir_open_cause`), never "no journal".
- **Failure cleanup:** RAII.
- **Not covered / limitation:** the open and the `readdir` have no deadline of their own; the worker's wall bounds
  the caller, not the call.

### sqlite3 connection (`sqlite3*`)
- **Site:** `read_rpm_sqlite` (`yuzu/agent/pkgdb_read.hpp`); the open is its `sqlite3_open_v2` call.
- **Allocated by:** `sqlite3_open_v2(..., READONLY|URI|NOMUTEX)`.
- **Owner type:** `std::unique_ptr<sqlite3, SqliteCloser>` (the `db` local in `read_rpm_sqlite`). It owns the
  pointer even when the open failed.
- **Release point:** function exit, any return. `sqlite3_close` runs after the statement is finalized, because
  `stmt` is declared later and so is destroyed first.
- **Transfer:** never. The handle is used by this one worker thread (NOMUTEX).
- **Failure cleanup:** every early return goes through the owner.
- **Not covered / limitation:** the path reopen of a file the descriptor already vetted (accepted residual). A
  hostile schema can use heap within the 20 s wall; `sqlite3_hard_heap_limit64` is not set (not verified).

### sqlite3 statement (`sqlite3_stmt*`)
- **Site:** the `sqlite3_prepare_v2` call in `read_rpm_sqlite`.
- **Allocated by:** `sqlite3_prepare_v2`.
- **Owner type:** `std::unique_ptr<sqlite3_stmt, StmtFinalizer>` (the `stmt` local in `read_rpm_sqlite`).
- **Release point:** function exit, before the connection (reverse declaration order).
- **Transfer:** never.
- **Failure cleanup:** the step loop returns through the owner.

### sqlite progress-handler context (`&budget`)
- **Site:** the `sqlite3_progress_handler` registration in `read_rpm_sqlite`.
- **Owner type:** none (non-owning pointer). It targets the `budget` parameter, which refers to `read_rpm_dir`'s
  local, declared before the read call and destroyed after it.
- **Release point:** the handler dies with the connection, which closes inside `read_rpm_sqlite`. It is not
  cleared explicitly; closing the connection is the clearing.
- **Transfer:** never.
- **Failure cleanup:** the handler is `noexcept` and only runs `check_time()`, which is itself `noexcept`: an
  `expired` closure that throws is caught inside it. A non-zero return interrupts the query, and the failure then
  carries the budget's own cause: `timeout` when the deadline passed, `unreadable` when the closure threw.

### sqlite blob view (`sqlite3_column_blob`) and the header string views
- **Site:** the step loop in `read_rpm_sqlite` (the `sqlite3_column_blob` read); `RpmHeader::text`
  (`rpmdb_parsers.hpp`).
- **Allocated by:** sqlite (the row's column buffer), or the ndb/bdb reader's scratch buffer. A `std::span` and,
  from `RpmHeader::text`, `std::string_view`s borrow it.
- **Owner type:** sqlite, or the reader's buffer.
- **Release point:** invalid at the next `sqlite3_step` / finalize, or when the reader reuses its buffer.
- **Transfer:** the span goes to `collect_header`, whose `RpmHeader` borrows it. `rpm_package_from_header`
  takes each string as a `string_view`, charges its length to the kept-text budget, and only then copies it into
  an owning `std::string`. No view escapes the row; the returned `RpmPackage` owns its strings.
- **Failure cleanup:** a non-blob, empty or over-cap value returns `corrupt` or `oversized` before any use; a
  refused kept-text charge fails the record with `byte_cap` before the copy.

### Read budget, the kept-text budget and the expiry closure
- **Site:** `PkgDbBudget` (`pkgdb_budget.hpp`, fields `rows_left`, `bytes_left`, `kept_left`, `max_item_bytes`,
  `expired`); `read_dpkg` (shared with status.d and the updates listing by reference); `read_rpm_dir`
  (one per candidate).
- **Kept-text budget (amended by the governance round 1 fix):** `Limits::rpm_max_kept_bytes = 8 MiB`
  (`Limits`, `yuzu/agent/pkgdb_read.hpp`) is set on the rpm budget as `.kept_left` in `read_rpm_dir`. It bounds
  the strings the rpm readers KEEP, apart from `bytes_left` (the bytes READ, 1 GiB). Charged by
  `PkgDbBudget::charge_kept` (`pkgdb_budget.hpp`), called once per kept string from `rpm_package_from_header`
  (`rpmdb_parsers.hpp`), before the copy, so six tags naming one stored string are each charged. A refused
  charge is `byte_cap` and fails the whole read. The value is the old inner capture cap (`kToolOutputCap`,
  `installed_apps_plugin.cpp`, 8 MiB), above the collector's 3.5 MiB outer cap.
- **Owner type:** a local value (plain counters plus a `std::function<bool()>`).
- **Release point:** end of the reader's scope.
- **Transfer:** readers take it by `PkgDbBudget&`. The ndb/bdb callback captures it by reference,
  the sqlite loop passes it to `collect_header`; it is never copied.
- **Failure cleanup:** a refused charge returns a `PkgDbCause`. No partial result is published. A throwing
  `expired` closure is caught in `check_time()`, which records it in `expired_threw` and answers `unreadable` from
  then on; nothing propagates to a caller or to sqlite.
- **Not covered / limitation:** the `expired` closure captures `&stop` and `deadline`. `stop` is a member of the
  worker closure (next entry), so it is valid for the worker's whole life.

### Detached bounded worker and its closure
- **Site:** `read_host_packages_bounded` (`installed_apps_pkgdb_read.hpp`), over `bounded_call_ex`
  (`bounded_wait.hpp`).
- **Allocated by:** the outstanding-call ceiling guard (64), the `State` `shared_ptr`, and
  `std::thread(...).detach()` inside `bounded_call_ex`.
- **Owner type:** the thread lambda owns the callable by move. The callable owns `root`, `lim`, `stop`, `reader`
  and `deadline` by value. `State` is shared with the caller. All handles above live on the worker stack.
- **Release point:** thread exit destroys the closure, the `shared_ptr` and the ceiling guard.
- **Transfer:** on `Completed` the result moves out of `State::value` under the mutex. On `TimedOut` or `Rejected`
  there is no value.
- **Failure cleanup:** a reader exception is caught in the closure and returned as `pkgdb:unreadable`. A
  setup failure is `Rejected`, giving `pkgdb:busy`. Timeout gives `pkgdb:timeout`.
- **Not covered / limitation:** the deadline is cooperative. A worker blocked in a syscall on a dead volume is
  abandoned, not cancelled, and may outlive plugin unload (accepted, same as `printing` and `power_health`; the
  shared shape is tracked in #8364).

### Tracked-call counter, stop flag, agent shutdown latch and shutdown quiesce
- **Site:** `installed_apps_plugin.cpp` (`g_outstanding_pkgdb_calls`, `g_pkgdb_stop`, `PkgDbCallGuard`,
  `quiesce_pkgdb_calls`), the plugin's `read_host_packages_bounded` (the guard wraps the call and the stop
  predicate), and `InstalledAppsPlugin::init` and `shutdown`.
- **Owner type:** namespace-scope atomics. `PkgDbCallGuard` is an RAII increment and decrement on the calling
  thread (its constructor and destructor).
- **Stop predicate (amended by the governance round 1 fix):** the readers' `expired` closure is now
  `g_pkgdb_stop || yuzu::agent::subprocess_cancel_requested()`. The second term is a read of the agent's sticky
  shutdown latch (an atomic load owned by agent core, set at agent stop and never cleared in production); this
  plugin owns nothing there and acquires nothing.
- **Release point:** guard destructor, on return or exception.
- **Transfer:** never.
- **Failure cleanup:** `shutdown` sets the stop flag, which ends any live worker at its next poll. It then waits
  up to 5 s (20 ms polls) and logs the residue.
- **Not covered / limitation:** the guard counts the caller's wait, not an abandoned worker. A worker blocked in
  the kernel can outlive the unload (`bounded_wait.hpp` residual).

### Reader scratch buffers (ndb, bdb)
- **Site:** `rpmdb_parsers.hpp`: `read_rpm_ndb` `page`, `blob`, `seen` (`blob.resize`) and `read_rpm_bdb` `page`,
  `opage`, `chain`, `off`, `seen` (`off.resize`, `chain.reserve`).
- **Owner type:** local `std::vector` and `std::unordered_set` of the reader.
- **Release point:** reader return.
- **Transfer:** a `span` is lent to the `RpmBlobFn` for that call only; the callback copies (through the kept-text
  charge above).
- **Failure cleanup:** RAII. Every length is checked against the file size, the item cap and the byte budget
  before `resize` or `reserve`, so peak is one header plus one or two pages.
- **Not covered / limitation:** none.

### Result vectors (`HostPackages`, `RpmPackage`, `DpkgPackage`)
- **Site:** `HostPackages` in `yuzu/agent/pkgdb_read.hpp`; mapped at `installed_apps_plugin.cpp`
  (`get_installed_apps_linux` and the Linux inventory collector).
- **Owner type:** `std::vector` of owning-string structs. Fields are copied out of the file or blob.
- **Release point:** `HostPackages` goes out of scope in the collector.
- **Transfer:** moved reader to `HostPackages` to `State::value` to caller, then copied into `AppInfo` /
  `InvRecord`.
- **Failure cleanup:** a failure returns no packages, and `read_dpkg` clears the status packages when status.d
  fails or a dpkg update journal is pending (`dpkg_updates:locked`). A detection that finds a database with no
  package keeps no vector from it and tries the next candidate directory.
- **Bound (amended; the round 1 pending note is closed):** the text an rpm read keeps is at most
  `rpm_max_kept_bytes` (8 MiB) in total, charged per string before the copy, plus the fixed per-row struct
  overhead (about 224 bytes per row; about 11 MB at the 50,000-row cap). A header whose six string tags alias one
  32 MiB string is refused on its first charge. The `AppInfo` / `InvRecord` copies each hold at most one more copy
  of the kept fields. dpkg kept text is at most the file text, capped at 32 MiB (`dpkg_max_bytes`).
- **Not covered / limitation:** none.

### File-list reads (`read_package_files`, `yuzu/agent/pkgdb_read.hpp`)

`read_package_files` runs on the caller's thread (it has no bounded wrapper in this change; the consumer binds
it under ADR-3008) and reuses every handle above for its status read, its rpm walk and its updates listing. It
queries both databases: dpkg when a stanza is in a state that has files on disk, then the rpm database always (three failed directory
opens on a host with none). What it adds is below. Every handle is created and closed inside the one call.

#### dpkg info directory (`var/lib/dpkg/info`)
- **Site:** `dpkg_package_files`, the `info` local; opened only when at least one stanza in a state that has files
  on disk names the package.
- **Allocated by:** `open_dir_no_follow` and `finish_dir_open` (`posix_secure_read.hpp`, `fdopendir`).
- **Owner type:** `ScopedDir` (`info.dir`), move-only.
- **Release point:** function exit, on every early return and on the normal return.
- **Transfer:** borrowed. `info.dir.fd()` is the base of the `format` read, the `format-new` stat and each
  list-file open, for that call only. The directory is never listed: it is opened and used as an `openat` base,
  nothing more.
- **Failure cleanup:** RAII. ENOENT is `dpkg_list:unreadable`; a link or any other open error maps through
  `dir_open_cause`.
- **Not covered / limitation:** the path open applies `O_NOFOLLOW` to the leaf only (ancestors are followed), as
  for `status.d`; the open has no deadline of its own.

#### dpkg info format (`info/format`, `info/format-new`)
- **Site:** `read_infodb_format`, once per call, after the info directory is opened and before the first list.
- **Allocated by:** `openat_retry` inside `read_file_no_follow_at`, relative to the info descriptor, the same
  flags as a list file; the regular-file check is an fstat on the descriptor. The `format-new` check is one
  `fstatat(AT_SYMLINK_NOFOLLOW)` on the info descriptor.
- **Owner type:** the `ScopedFile` inside the read; only bytes leave it, as the `std::string` in `FileRead`,
  capped at 64 bytes (`kInfodbFormatCap`). The fstat opens nothing and owns nothing. Not charged to the list
  budget (a fixed 64-byte cap).
- **Release point / transfer:** the read's return; `file.data` is lent to `parse_dpkg_infodb_format` as a
  `string_view` and only the two-valued result is kept.
- **Failure cleanup:** an absent `format` is the legacy layout; a number other than 0 or 1, or any `format-new`
  entry, is `dpkg_list:unsupported_format`; text that is not a number is `corrupt`; a link, a non-regular file,
  a file over the cap or any other read or stat error maps through `cause_of` (`unreadable` for the rest).
  Any failure clears every instance.
- **Not covered / limitation:** none.

#### dpkg list file (`info/<package>[:<arch>].list`)
- **Site:** `dpkg_package_files`, one read per selected package, through the injectable `read_list` (default
  `read_file_no_follow_at`, `posix_secure_read.hpp`), of the ONE leaf `dpkg_list_leaf` forms (the arch-qualified
  name only for a Multi-Arch: same package in a format-1 info database, else the bare name; no second try).
- **Allocated by:** `openat_retry` inside `read_file_no_follow_at`, relative to the info descriptor, flags
  `O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_NOCTTY|O_CLOEXEC` (`kFileFlags`); the regular-file check is an fstat on the
  descriptor.
- **Owner type:** the `ScopedFile` inside the read (`read_open_fd`). The descriptor is closed INSIDE the read; only
  bytes leave it, as the `std::string` in `FileRead`, capped at `dpkg_max_bytes` per file and then charged to the
  list budget's bytes (one file over the cap is `oversized`; files that each fit but sum over the budget are
  `byte_cap`).
- **Release point:** the read's return.
- **Transfer:** `file.data` is lent to `parse_dpkg_list` as a `string_view`; every kept line is charged to the
  list budget (`charge_kept`: its length plus `sizeof(std::string)`) and then copied. The `FileRead` dies at the
  end of the loop iteration.
- **Failure cleanup:** a missing leaf for a selected package is `dpkg_list:unreadable`; a leaf that cannot be
  formed (a name holding '/' or NUL, or an architecture that is not a plain word when it is part of the leaf) is
  `corrupt` and nothing is opened; a link is `symlink_refused`, a non-regular file `not_regular`, a file over the
  cap `oversized`, a refused byte charge `byte_cap`. Any failure clears every instance.
- **Not covered / limitation:** none beyond the info-directory entry.

#### dpkg update journal, second listing
- **Site:** the closing check of `dpkg_package_files`, a second call of `dpkg_updates_failure`.
- **Owner type, release, transfer:** the same `ScopedDir` and rules as the "Directory streams" entry: names only,
  nothing inside `var/lib/dpkg/updates` opened, no name stored; the handle closes when the call returns.
- **Failure cleanup:** a journal record is `dpkg_updates:locked`, a failed listing is named, and either clears every
  instance. The deadline is polled per entry on the list-phase budget below.

#### dpkg roster identity stamp
- **Site:** `stamp_dpkg_roster`, taken in `read_package_files` before the status read and again at the end of
  `dpkg_package_files`.
- **Allocated by:** one `fstatat(AT_FDCWD, ..., AT_SYMLINK_NOFOLLOW)` for the status file, then (when
  `var/lib/dpkg/status.d` exists) ONE directory handle (`open_dir_no_follow`), ONE `fstat` of that handle before
  the listing (the directory's own stamp, so an entry made or removed between two stamps changes it), the listing
  through `list_status_d`, the same capped, deadline-polled walk `read_dpkg_status_d` uses (names only, sorted, at
  most `max_packages`), and one `fstatat(AT_SYMLINK_NOFOLLOW)` per name on that handle. No file inside status.d is
  opened.
- **Owner type:** the `ScopedDir` for the directory (closed on return) and a `RosterStamp` value: a `StatusStamp`,
  the directory's `Stamp` and a vector of (name, `Stamp`), copied by the caller; the names are bounded by
  `max_packages`.
- **Failure cleanup:** only ENOENT is an absent file or directory (a valid stamp: a `status.d`-only tree has no
  status file); any other stat error is `dpkg_status:unreadable` (the status file) or a `dpkg_status_d` cause (a
  failed `fstat` of the directory handle is `dpkg_status_d:unreadable`). A different status stamp is
  `dpkg_status:changed_during_read`, a different status.d part (the directory's stamp or any entry's)
  `dpkg_status_d:changed_during_read`.

#### List-phase budget (a second `PkgDbBudget`)
- **Site:** the `budget` local in `dpkg_package_files`. The status read's own budget lives inside `read_dpkg` and is
  gone before the list phase, so one `read_package_files` call reads at most twice `dpkg_max_bytes` of dpkg text:
  the status text under the first and the list text under the second. This is deliberate (`read_dpkg` is shared
  unchanged with the `installed_apps` path); the `Limits::dpkg_max_bytes` comment says so. The kept bound of the
  list text starts from the one `Limits::file_list_max_kept_bytes` (32 MiB) allowance `read_package_files` holds;
  what the lists leave of it is written back and is the rpm read's kept bound.
- **Owner type:** a local value (counters plus the `expired` closure).
- **Release point:** function exit. **Transfer:** by `PkgDbBudget&` to `parse_dpkg_list` and
  `dpkg_updates_failure`; never copied.
- **Failure cleanup:** a refused charge returns a `PkgDbCause` and clears every instance.

#### Non-owning rpm array views and directory-name views
- **Site:** `RpmHeader::int32_array` and `RpmHeader::string_array` (`rpmdb_parsers.hpp`), which return `RpmU32Array`
  and `RpmStringArray`, and the local `dirs` vector of `string_view`s in `rpm_file_list_from_header`.
- **Owner type:** none. The views are spans into the header blob, which is the sqlite column buffer or the ndb/bdb
  reader's scratch buffer (see the blob-view entry).
- **Release point / transfer:** valid only inside the visitor call that was handed the blob. Every path is copied
  into an owning `std::string` before the visitor returns; no view is stored. `dirs` holds at most `max_files`
  views and is sized only after the counts are checked against `max_files`.
- **Failure cleanup:** a failed check is `corrupt` or `row_cap`, and a failed list is never partial.

#### File-list results (`PackageFiles`, `PackageInstance`)
- **Site:** `read_package_files` and `PackageFiles` in `yuzu/agent/pkgdb_read.hpp`.
- **Owner type:** `std::vector<PackageInstance>`, each holding its ecosystem tag, owning `std::string` version,
  arch and state, and a `std::vector<std::string>` of paths (the database's raw bytes, not validated as UTF-8).
- **Bound:** at most `max_instances` (64) instances across both databases and `max_files` (100,000) paths per
  instance. Kept text is under ONE allowance of `Limits::file_list_max_kept_bytes` (32 MiB) for the whole
  answer, across both databases: each path is charged its length plus `sizeof(std::string)` before it is copied.
  `dpkg_package_files` spends from it and hands the remainder back (`kept_left`); the rpm read passes
  `read_rpm_host` a `Limits` copy carrying that remainder as `rpm_max_kept_bytes`; `read_host_packages` keeps
  8 MiB.
- **Release point / transfer:** moved to the caller; no consumer is wired in this change.
- **Failure cleanup:** any failure, in either database, returns no instances and `database_found` clear.

## macOS installer receipt parse (`parse_receipt_plist`, `yuzu/agent/macos_receipt_plist.hpp`)

A pure parse of one receipt's bytes on the caller's thread: no file, thread or handle. The installed-applications
plugin reads the file and passes the bytes in. Every CoreFoundation object lives inside the one call, and the
returned `ReceiptInfo` holds only owning `std::string`s.

| Resource | Owner | Acquired | Released | Borrowed lifetime and transfer | Failure path |
|---|---|---|---|---|---|
| `CFDataRef data` (a copy of the input bytes) | `ScopedCFRef<CFDataRef>` local | `CFDataCreate` (Create rule) | function exit | lent to `CFPropertyListCreateWithData` for that call; never stored | null: return `nullopt` |
| `CFPropertyListRef root` | `ScopedCFRef<CFPropertyListRef>` local | `CFPropertyListCreateWithData` (Create rule) | function exit | every borrowed value below is owned by it and used only while it lives | null or not a dictionary: return `nullopt`; the owner releases a non-null wrong type |
| `CFErrorRef error` | `ScopedCFRef<CFErrorRef>` local, adopted from `raw_error` on the next statement | `CFPropertyListCreateWithData`'s out-parameter (Create rule) | function exit | never read and never leaves the function | owns a null when no error was set |
| `version_val` (`PackageVersion`) | borrowed from `root` (Get rule) | `CFDictionaryGetValue` | not released | type-checked, then copied into a 512-byte local buffer | absent, wrong type or too long: return `nullopt` |
| `date_val` (`InstallDate`) | borrowed from `root` (Get rule) | `CFDictionaryGetValue` | not released | type-checked, then converted to a string by value | absent or wrong type: return `nullopt` |
| `PackageIdentifier` value | borrowed from `root` (Get rule), `v` in `optional_string` | `CFDictionaryGetValue` | not released | type-checked, then copied into an owning `std::string` of at most 1,024 bytes | absent, wrong type or too long: the field stays empty |
| `InstallPrefixPath` value | borrowed from `root` (Get rule), `v` in `optional_string` | `CFDictionaryGetValue` | not released | as above | as above |

`dict` is `root` seen as a `CFDictionaryRef` after the type check; it is not a second reference. The `CFSTR` keys are
constants that are never released.

## Test code

- `tests/unit/test_installed_apps_pkgdb.cpp`: the held-lock cases (Linux only) hold an open-file-description lock
  through a `yuzu::shared::ScopedFile` (a `std::optional<ScopedFile>` where the lock is released mid-test by
  `reset()`); the temp trees are `TempDir` with the `yuzu_test_pkgdb_` prefix. No raw `::close`, no `FILE*`.
- `tests/unit/test_installed_apps_pkgdb.cpp`: `ScopedNoAccess` drops one `TempDir` subtree's mode to none for an
  unsearchable-link-target case and restores `owner_all` in its destructor with the non-throwing `error_code` overload
  (one owner, one release on every exit including a `SKIP`; it is destroyed before the `Root` that owns the path, so
  `TempDir` can still remove the tree). It acquires nothing else.
- `tests/unit/test_rpmdb_parsers.cpp`: `blobs_of_sqlite` owns the connection and the statement with `std::unique_ptr`
  (the connection first, before the `REQUIRE` on the open result, so a failed open still closes; the statement
  declared after it so it is finalized first). This closes finding `qe-6-raw-sqlite-handle-in-test`.
- `tests/unit/test_pkgdb_file_list.cpp`: `double_rows` owns its sqlite connection in a `SqliteDb`
  (`std::unique_ptr` with `sqlite3_close`), taken before the open result is asserted and released at scope exit on
  every path, a failed assertion included.
- `tests/unit/test_pkgdb_file_list.cpp`: `append_rows_of` owns its sqlite connection with a `std::unique_ptr` (declared
  before the `REQUIRE` on the open result, so a failed open still closes); the roots are `TempDir` with the
  `yuzu_test_pkgdb_files_` prefix, and the symlink case links only inside its own scratch root.

## Not introduced
- No new socket, thread other than the `bounded_call_ex` worker, library handle, allocated C string or `FILE*`.
- No manual `delete`, `free`, `close` or `sqlite3_free` in new production or test C++. Every handle above is owned
  by an RAII type.
- The `fstat` on the rpm directory descriptor in `read_rpm_dir` and the `lstat` and `stat` calls in
  `symlink_hides_database` open and own nothing; `read_dirs` and `link_dirs` are local value vectors.
- No lock is ever taken by the readers: the `.rpm.lock` probe is `F_GETLK` only, the updates directory is listed by
  name only, and nothing opens a file inside it.
- `refresh_local_zone` (`installed_apps_plugin.cpp`) calls `::tzset()`, which only touches process-global time-zone
  state and owns nothing. `local_tm` writes a caller-owned `std::tm`.
