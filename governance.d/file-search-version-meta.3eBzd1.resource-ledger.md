# Resource Ledger: file_search version and product filter (#9149)

Every owning boundary the range adds or changes in C++: `agents/core/src/binary_version_read.cpp` and its header, `open_file_read_at` in `agents/core/src/confined_fs_win.cpp`, `agents/shared/{binary_version,binary_header_pe}.hpp`, `linux_thread_caps.hpp`, `macos_dataless_off.hpp`, `win_placeholder_view.hpp`, the `file_search` plugin sources and the tests. Entries name functions and types, not line numbers. The bounded driver (`bounded_single_flight`, `bounded_call_ex`) and the owner types `ScopedDir`, `ScopedFile`, `ScopedCapRaise`, `ThreadErrorModeGuard` and `WinHandle` exist on `dev`; this range uses them.

## The bounded read (`read_binary_version`)

| ID | Resource / construct | Owner type | Acquired | Released | Transfer or borrow | Failure path |
|---|---|---|---|---|---|---|
| R1 | single-flight slot `g_slot` | `SingleFlightSlot` made by `win::detail::new_slot()` (`new`, never deleted) | static initialisation | **never, on purpose**: an abandoned worker calls `release()` on it whenever its blocked call returns, which can be after static destructors have run; a destroyed mutex or condition variable would then be used after free. One object per process, so nothing grows | borrowed by reference by every caller and worker | none needed: it holds no OS resource that must be returned |
| R2 | slot ownership (busy state and generation) | the `Releaser` local, declared first inside the worker lambda of `bounded_single_flight` | `try_acquire` / `acquire_until` | when the worker returns or throws | the caller marks only its own generation abandoned | budget spent before hand-off: the caller releases; `Rejected` (the worker never ran): the caller releases |
| R3 | detached worker thread and its outstanding-call place | `bounded_call_ex`: `std::thread(...).detach()` with `OutstandingCallGuard` moved into the lambda; result in a `shared_ptr<State>` held by both sides | per read | guard and state reference drop when the lambda ends | caller waits up to the deadline and then returns | thread or state construction throws: `Rejected`, the guard releases. `fn` throws: no value, reported at once. Deadline: `TimedOut`, the slot is marked abandoned |
| R4 | closure state: copies of `BinaryVersionRequest`, the absolute `until`, and in the test seam the injected `std::function` | the worker lambda, by value (`req = request`, `owned = reader`) | per call | with the lambda | moved into the worker; nothing refers to the caller's frame | none needed |

**What an abandoned worker still holds** (blocked in an open, `stat` or read): the slot (so later callers are answered `Abandoned`, never started), one of the 64 outstanding-call places, its thread and its copies (R3, R4), its thread settings (R5 to R8), and whichever of R9 to R13 it had open at the blocked call. All are released by the same destructors when the call returns. If it never returns they last until the process exits. The code it runs is agent-core text, so a plugin unload does not remove it. `read_in_environment` is `noexcept` and turns any exception into `unreadable`, after the locals' destructors have run.

## Worker thread settings (`ReaderEnvironment`, a local of `read_in_environment`, on the worker)

| ID | Resource / construct | Owner type | Acquired | Released | Transfer or borrow | Failure path |
|---|---|---|---|---|---|---|
| R5 | Windows thread error mode | `ThreadErrorModeGuard` member `errors_` | constructor (`SetThreadErrorMode`) | destructor restores the previous mode | none | RAII |
| R6 | Windows cloud placeholder view, per thread | `ScopedExposedPlaceholderView` member `view_` (this range moves the plugin's local `PlaceholderView` struct into `win_placeholder_view.hpp` under this name; the `file_search` worker uses it too) | constructor, through `RtlSetThreadPlaceholderCompatibilityMode` | destructor restores the replaced mode, only if the set succeeded | not copyable. The resolved function pointer and the `ntdll` module handle are borrowed, never freed | export absent or call refused: nothing changed, nothing to restore |
| R7 | macOS dataless materialisation off, per thread | `DatalessMaterializationOff` member `dataless_off_` | constructor (`setiopolicy_np`) | destructor restores the previous policy, only if changed | not copyable | `ok()` false: the read answers `unreadable` before any open |
| R8 | Linux `CAP_DAC_READ_SEARCH` raised around the opens; disk I/O priority | `thread_caps::ScopedCapRaise`, a local of `open_posix` only | constructor | destructor drops it only if this object raised it, when `open_posix` returns or throws, so before any byte is read | not copyable | raise fails: opens run without it. The constructor of `ReaderEnvironment` also drops the effective bit, and `read_os` requires `effective_lacks` before reading, else `unreadable`. The Linux idle I/O class and the macOS throttle policy are not restored: they end with the single-use thread |

## Files and handles

| ID | Resource / construct | Owner type | Acquired | Released | Transfer or borrow | Failure path |
|---|---|---|---|---|---|---|
| R9 | POSIX directory descriptors of the walk from `/` | `DirOpen::dir` (`ScopedDir`, a `DIR*` from `fdopendir`), locals of `open_posix`; `O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC` | `open_dir_no_follow`, then `open_dir_no_follow_at` | each when the next hop is move-assigned over it; the last at return | the parent fd is borrowed for one `openat` | `fdopendir` fails: `finish_dir_open` closes the raw fd. Any refused hop returns, closing what is held |
| R10 | POSIX leaf descriptor | `ScopedFile`; `O_NOFOLLOW \| O_NONBLOCK \| O_NOCTTY \| O_CLOEXEC`, regular files only | `open_file_no_follow_at` | with `Opened` at the end of `read_os` | moved `FileOpen::file` to `Opened::file`; the `Source` and stamp lambdas borrow the `int` and do not outlive `read_os` | not regular or `fstat` fails: the local `ScopedFile` closes it |
| R11 | Windows volume root handle | `confined_fs::ConfinedRoot::h_` (`WinHandle`) inside `OpenRootResult` | `open_root` | end of `read_os` | `HANDLE parent` borrows it | no root: nothing owned |
| R12 | Windows directory hop chain | one `WinHandle held`; each `OpenDirResult::h` is move-assigned into it | `open_dir_at`, parent-handle-relative | the previous hop closes when replaced; the last at end of `read_os` | `parent` borrows `held.get()` only while `held` owns it | refused or placeholder hop: the local result closes its handle and `held` closes at return |
| R13 | Windows leaf handles: attribute-only `judged`, then the data-right `data` | `OpenFileResult::h` (`WinHandle`) | `open_file_attributes_at`, then `open_file_read_at` | end of `read_os`; both are alive together so identity can be compared | the `Source` and stamp lambdas borrow the raw `HANDLE` and do not outlive `read_os` | any refusal returns and closes both |
| R14 | inside `open_file_read_at` | `NtOpenResult::handle` (`WinHandle`), the primitive's one data-right open (`FILE_READ_DATA`) | `nt_open_relative` | closed with the local on every refusal | moved into `OpenFileResult::h` only on success | `GetFileInformationByHandle` fails or the volume serial differs: returns without moving it out, so it closes |
| R15 | read buffers and parsed output | `std::string` / `std::vector` values | per read | scope exit | `BinaryVersionRead` is moved to the caller | allocation failure is caught by `read_in_environment` |

## The rest of the range

- **Shared parsers** (`binary_version.hpp`, `binary_header_pe.hpp`, `file_search_query.hpp`, `file_search_position.hpp`): no OS resource. They read through the caller's `Source` callback and own only standard containers. `extract_if_unchanged` wraps that callback in local lambdas that do not outlive the call.
- **`effective_lacks`** (`linux_thread_caps.hpp`) and **`ok()`** (`macos_dataless_off.hpp`) read state; they acquire nothing.
- **`file_search` plugin:** it opens no new handle for this feature. The `version` leg is a lambda without captured state that calls `read_binary_version` with copied values; agent core re-opens the file itself. The existing worker's placeholder view is the same type as R6.
- **Fuzz target** `fuzz_binary_version`: no OS resource; local `Source` lambdas over the input bytes.
- **Tests:** temporary trees are `Fixture` / `TempDir` with `yuzu_test_` prefixes (the symlinks and the FIFO live inside them); permission changes are restored by a `ScopeExit`; a blocking reader's gate is opened by a `ScopeExit` and the case waits for the slot to recover, with abandonable state captured by value; plugin descriptors are shut down by a `ScopeExit`.

No manual cleanup, `FILE*`, SQLite handle, subprocess, mapped memory or callback registered with the OS is added.
