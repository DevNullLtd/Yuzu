# Resource Ledger: shared walker, content reader, paged listing

Range: `origin/dev..HEAD` (branch `refactor/shared-walker-reader`, issue #8429), as built at `5de79d4de2`, after the fix and recovery rounds, and corrected in the review round that followed (the later commits add no resource).

Recorded by: Doomgoose

## Summary

The diff adds these owned resources: the POSIX content leaf descriptor, the Windows attribute probe handle and data handle, and the content read's worker thread and single-flight slot; it adds no SOCKET, `FILE*`, `sqlite3*`, OpenSSL/BCrypt object, mapped library, temp path, subprocess or callback context. The fix round changed three rows of the table below (the POSIX leaf open, the macOS dataless guard and the Windows probe handle) and added borrows only: the descriptor filesystem check, the leaf typing and the change-time query each use a descriptor or handle the code already owns and open nothing. Every row is owned by an RAII type; there is no manual cleanup in new C++.

## Table 1: owned resources

| resource | owner type | acquired | released | transfer | failure cleanup |
|---|---|---|---|---|---|
| POSIX parent-directory hops (`open_checked`, `list`, `list_page`, `enumerate`) | Acquired (`DIR*`/`ScopedFd` via `shared::DirOpen` inside `acquire_plain`/`acquire_stacked`) | `acquire()` hop by hop from "/" (`O_NOFOLLOW`) | Acquired destructor at scope end (generic `make_fs_ops` path: `acquire_plain`, nothing cached; search leg: `acquire_stacked` keeps a bounded stack, unchanged, not on the paged or content path) | none; borrowed `a.fd()`/`a.get()` within the scope | RAII; every early return in `open_checked`/`enumerate` returns before or after the owner's scope |
| POSIX content leaf fd | `shared::FileOpen` (ScopedFd inside) | `open_file_no_follow_at(parent, leaf)` (it opens O_RDONLY, O_NOFOLLOW, O_NONBLOCK, O_NOCTTY and O_CLOEXEC, then `fstat` and `S_ISREG` on the descriptor), only after `open_checked` has rebuilt the path, judged it against the refused mounts (`local_path::posix_under_mount`, pure) and typed the leaf with `fstatat(AT_SYMLINK_NOFOLLOW)`: a link, device node, FIFO or socket is refused at the typing, and a FIFO, device node or directory swapped in between the typing and the open is opened non-blocking, closed and refused on its descriptor with no read (a socket cannot be opened and reads `io`) | `FileOpen` destructor | `open_checked` returns it by move in `std::expected`; `read_chunk_os` keeps it for `stamped_chunk`; `open_file` wraps it in `shared_ptr<FileOpen>` captured by the FileView lambdas (unchanged lifetime) | RAII |
| `content_stamp(fd)` / `pread_range(fd, ...)` / `posix_fd_refusal(fd, err)` | none (borrow) | n/a | n/a | the fd is borrowed only for the call; `posix_fd_refusal` runs `fstatfs` on the opened descriptor before any stamp or read, and the stamp now also reads `ctime_of(fstat)` from the same `fstat` | n/a |
| macOS dataless guard | `DatalessMaterializationOff` (thread-scoped `setiopolicy_np`, RAII, restores the previous policy) | once in the worker lambda of `read_file_content_chunk`, before the seam-or-OS dispatch (`#if defined(__APPLE__)`; Linux and Windows build no guard) | the lambda's scope end, after the chunk returns, so a seam function runs under it too | none; the `guard_failed` flag (`!engaged()` or the test knob) is passed by value to `read_chunk_os`, which refuses before opening anything | RAII; the chunk is refused when the guard is not engaged |
| Windows probe handle | `yuzu::win::NoReparseHandle` (RAII HANDLE) | `open_file_no_reparse(path, share, FILE_READ_ATTRIBUTES)`; the opener now ORs `SYNCHRONIZE` into the mask itself (required by `FILE_SYNCHRONOUS_IO_NONALERT`), so the caller's mask no longer has to | closed at the end of the probe block, before the data open | none | RAII; refusal returns while the probe is still in scope |
| Windows data handle | `NoReparseHandle` | `open_file_no_reparse(path)` (`FILE_GENERIC_READ`) | caller's destructor (`read_chunk_os` scope) | `std::expected<NoReparseHandle, ReadStatus>` returned by move (`std::move(data.file)`) | RAII; re-checked after open, before any `ReadFile` |
| `content_stamp(HANDLE)` on the Windows data handle | none (borrow) | n/a | n/a | one extra `GetFileInformationByHandleEx(FileBasicInfo)` on the handle already owned, into a stack `FILE_BASIC_INFO`; a failed query returns `nullopt` and the chunk ends `io` (never a zero that restores an older stamp) | n/a |
| Windows directory handle + listing buffer (`list_directory_page`) | `NoReparseHandle` + `std::vector<uint64_t>` (`kBatchBytes`) buffer | `open_dir_no_reparse` | scope end | `batch_source` lambda captures buffer and `restart` by reference; consumed inside the same function only | RAII; every failure path returns `failed` with no entries |
| `PageSelector` heap | `std::vector<DirEntry>` member | `add()` | `page.finish()` moves it into the `ListResult` | by move | bounded at cap + 1 entries; the constructor now clamps cap to `SIZE_MAX - 1`, so the bound never wraps to 0 |
| agent-core worker thread + slot (`read_file_content_chunk`) | `win::detail::run_bounded_read` over `SingleFlightSlot& g_content_slot = win::detail::new_slot()` (process-wide, never destroyed) | one worker per call behind the single-flight slot | the worker finishes on its own; an abandoned worker is recorded in the slot; the caller gets copies only | the lambda captures path, mounts, offset, max_bytes, test fn and guard flag by value | slot reserve/abandon protocol of ADR-3008 (pre-existing driver); the hang on a mount nothing refuses stays the ADR-3008 D7 residual (#3925) |
| test seams `g_test_content`, `g_dataless_guard_failure` | `std::atomic<fn ptr>`/`<bool>` | `set_*_for_test` | restored by the test | n/a | n/a |

## Table 2: borrowed lifetimes checked and unchanged

| shape | why it is safe |
|---|---|
| `batch_source` lambda in `list_directory_page` | captures buffer and `restart` by reference, consumed inside the same function only |
| `read_file_once` raw HANDLE | documented to outlive the call |
| `read_chunk_os` `[&]` captures | synchronous, nothing escapes the scope |
| `ReadResult::stamp` as `std::optional<FileStamp>` | a value type; no ownership |
