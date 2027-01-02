# Resource Ledger: components plugin (Java archive scan, Linux and macOS legs)

New owned resources introduced by `agents/plugins/components/` (`component_scan.hpp`,
`components_plugin.cpp`), the POSIX leg it walks through (`PosixFs`, in
`agents/shared/fs_walk_posix.hpp`) and the shared `ScopedFile` owner and `openat_retry` helper in
`agents/shared/posix_secure_read.hpp`. Every path (normal return, early
return, `bad_alloc` unwind) releases exactly the resource listed.

## Resources

### Directory descriptor and `DIR*`
- **Site:** `PosixFs::acquire` and `PosixFs::list` (`agents/shared/fs_walk_posix.hpp`), one open per path
  component, from "/" down, no link followed.
- **Allocated by:** `yuzu::shared::open_dir_no_follow_at` (`openat` with `O_NOFOLLOW|O_DIRECTORY`,
  retried on `EINTR` by `detail::openat_retry`, then `fdopendir`).
- **Owner type:** the existing `ScopedDir`; the raw descriptor is handed to `fdopendir` at once and
  the `DIR*` owns it from then on (`finish_dir_open` closes it exactly once on failure).
- **Release point:** destructor (`closedir`); a hop's parent is released when the next hop replaces it.
- **Transfer:** move-only.

### Archive file descriptor
- **Site:** `PosixFs::open_file` (`agents/shared/fs_walk_posix.hpp`), once per candidate archive; every later read goes through that one
  `FileView`.
- **Allocated by:** `yuzu::shared::open_file_no_follow_at` (`openat`, same `EINTR` retry; the
  descriptor is `fstat`ed for "regular file", size and mtime).
- **Owner type:** the new move-only `ScopedFile`, held in a `shared_ptr<FileOpen>` captured by the
  `FileView`'s read and `unchanged` closures.
- **Release point:** destructor (`close`) when the last copy of the `FileView` is dropped, at the end
  of the archive's read in `scan`.
- **Transfer:** `ScopedFile` is non-copyable; move-assign closes the descriptor it replaces (tested).

### `z_stream` (raw inflate of a version entry)
- **Site:** `inflate_raw_capped` (`component_scan.hpp`), at most two small entries per archive.
- **Allocated by:** `inflateInit2` over a function-local `z_stream`; the output buffer is allocated
  BEFORE `inflateInit2`, so a `bad_alloc` strands no zlib state.
- **Release point:** `inflateEnd` on every path after a successful init; one exit path.
- **Transfer:** never.

### Buffers (central directory up to 16 MiB, entries up to 64 KiB, tail)
- **Owner:** `std::string` / `std::vector`, scope end; the directory buffer is the largest.
  Parsed entry names are views into it and do not outlive the archive's read.

### Mount table snapshot
- **Site:** `read_network_mounts` (`component_fs_posix.cpp`, over the shared `agents/shared/mount_table_read.hpp`:
  `/proc/<pid>/mountinfo` on Linux, `getmntinfo_r_np` on macOS).
- **Owner:** the Linux read goes through a `ScopedFile`; the macOS buffer is freed by the caller-side
  `unique_ptr`. The result is a value (`vector<string>`) held in `Targets`.

## Pass state (the slices of one read)

A read that does not fit one slice carries a cursor to the next call. What carries it, and what each
holder releases:

### Cursor key
- **Site:** `cursor_key()` (`components_plugin.cpp`): a function-local static 32-byte key and the mutex
  that guards it.
- **Allocated by:** one `RAND_bytes` draw on the first dispatch that needs it; a failed or all-zero draw
  leaves the key unset and no token is sealed or opened under it.
- **Owner type:** the static itself, for the life of the plugin image; every copy is made under the mutex.
- **Release point:** the image unload or process end. The key is never written to disk, logged or put in
  an answer, so a cursor is valid only in the process that drew it.
- **Transfer:** copied by value into the seal and open calls; never stored by them.

### Walk slot
- **Site:** `walk_slot()` (`components_plugin.cpp`): a function-local static `std::mutex`, one per
  process, whichever action is walking.
- **Taken by:** `admit_slice` (`component_slice.hpp`) with a `std::unique_lock` built `try_to_lock`: a
  second call is answered `walk_in_progress` and never waits.
- **Release point:** the `unique_lock` destructor, at the end of the slice on every path.
- **Transfer:** none.

### Kept directory pass inside a leg
- **Site:** `KeptPassSlot` (`agents/shared/fs_walk.hpp`), one per leg (`PosixFs`, `WinDirLeg`): a directory
  listing a slice's stop hook cut, kept with the open descriptor or handle it reads from.
- **Owner type:** the `KeptPass` value in the slot's `std::optional`; on POSIX the directory stream is
  the pass state's `DirOpen` (`PosixPassState`), on Windows the duplicated directory handle is a
  `WinHandle` in the pass's `KeptScan`.
- **Release point:** destructor of the `KeptPass` when the next call does not continue it, when the
  slot is replaced or `drop()`ped, and with the leg. The `components` plugin builds a leg per call, so a
  pass it cut is released when that call returns; nothing is kept between two `components` calls.
- **Transfer:** move-only.

### Held leg of the certificates `walk` (the one consumer that keeps a leg between calls)
- **Site:** `walk_held_leg()` (`agents/plugins/certificates/src/certificates_file_leg.hpp`): one
  `KeptLeg` per process holding the walker leg, and with it the kept directory pass, between two slices
  of one `walk`.
- **Owner type:** `KeptLeg` (`agents/shared/fs_walk_kept.hpp`), touched only by the call that holds the
  certificates walk slot and by shutdown.
- **Release point:** `HeldLegRelease`, a guard built right after the call takes the slot, drops the leg
  unless the slice left a pass to continue; the leg is also dropped when a call finds it unused past
  5 minutes, when a new pass starts, when the plan changes (POSIX) and at shutdown. No timer thread
  releases it sooner (ADR-3008).
- **Transfer:** none; the holder is the only owner.

## The daily collection (agent core)

`dispatch_components` (`agents/core/src/sync_source_installed_software.cpp`) runs the slices of one
`sweep` pass on the daily-sync thread.

- **Stop flag:** a `std::shared_ptr<std::atomic<bool>>` the agent owns for its whole life; the source
  holds a copy inside its stop callable, so a source rebuilt per reconnect never reads through `this`.
  Released with the last holder.
- **Memory:** at most `kComponentPassCaptureBytes` (28 MiB: 8 slices of the 3.5 MiB capture cap) of
  sweep text is read in one collection, and at most 160,008 parsed rows (8 slices of one more than the
  20,000-row section cap) are held before the planner cuts them to 20,000. Both are `static_assert`ed.

## Not introduced
No thread, socket, temp path, callback context outliving a call, library handle, `FILE*`,
subprocess, SQLite or OpenSSL object. The plugin context pointer is stored in `init` and cleared in
`shutdown`; `execute` is one `try/catch(...)` at the ABI seam.
