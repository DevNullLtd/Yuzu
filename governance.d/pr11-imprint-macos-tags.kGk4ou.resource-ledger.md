# Resource Ledger: pr11-imprint-macos-tags

Every owning boundary the diff adds or changes in C++: the macOS tag attribute unit (`agents/core/src/mac_file_tag.hpp`), the macOS legs in `agents/core/src/walk_read.cpp` (the stamp read's lead, the tag leg, the second hash pass, the key open), and the shared rules in `agents/core/include/yuzu/agent/walk_tag.hpp`. The calls add no thread, handle, descriptor or slot: they run inline on the walk's worker, on the descriptor that worker opened. Branch `feat/imprint-macos-tags`, base `origin/dev`.

| ID | Resource / construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | The file descriptor the tag calls use (stamp read: the descriptor `match_facts` opens for its callback; hash: `opened->file.fd()` from `open_checked` in `hash_os`) | the existing walk owners (`PosixFs::match_facts`, the `open_checked` file object); `FdTagOps` holds an `int` and owns nothing | by the walk worker, before any tag call | by the same owners when the worker's body ends | none: no `dup`, no second owner, no close in the unit | a failed open answers before any tag call; a throw inside a flow answers `failed` and leaves the descriptor with its owner |
| R2 | The 128-byte read buffer of `read_tag` | `std::array<unsigned char, kBufferBytes>` on the worker's stack | per read | scope exit | the bytes are copied into the answer's `std::string` only when the count is within the buffer | a count past the buffer, or an errno other than ERANGE or ENOATTR, answers `failed` with no bytes kept; never resized |
| R3 | The `fgetattrlist` reply (20 bytes) and the `stat` and `statfs` records of `FdTagOps::volume` | locals on the worker's stack | per volume query | scope exit | none | a failed query leaves the record unread and the volume `read=false`, so no attribute call is made |
| R4 | The worker thread and the per-volume slot of the stamp read and of the hash | the existing single-flight driver (`bounded<>` in `read_walk_stamp`, `hash_walk_file`) | when the driver admits the call | the worker returning | none | the outer wait is `walk_stamp_wait(volume, deadline)` or `walk_hash_wait(volume, deadline)`, so it covers the tag calls; no tag call starts past it, and the second hash pass starts none past the outer end |
| R5 | The confirming second pass | `hash_pass` over R1 after `lseek(fd, 0, SEEK_SET)` | after a set that wrote the tag, inside what is left of the outer wait | with the hash that ran it | none | a pass that cannot run, finds the file changed or has no time left answers its own kind and the digest is dropped |
| R6 | The device tag key (`TagKey`) opened on macOS | `std::shared_ptr<const TagKey>` made in agent core inside `open_walk_tag_key`'s bounded lambda under `g_tag_key_slot` | on that worker, once per start | the last reference | the answer carries the key in a control block made in agent core | no file operation of `tag_key_store.cpp` is part of this diff; its one edit is a log line |
| R7 | The pure flows and the errno and volume tables (`read_tag`, `write_tag`, `tag_kind_of_errno`, `mac_tag_refusal_of`, `fold_volume_uuid`) | none: function templates over an injected `Ops`, values returned by copy | n/a | n/a | n/a | every flow is `noexcept`; a throw from an injected op answers `failed` |

## Borrowed state (owned elsewhere)

| Borrowed | Owner | This diff's interaction |
|---|---|---|
| `fs_walk::content_stamp` (`fs_walk_posix.hpp`) | agents/shared | called on R1 to take a stamp; reads attributes and times only and keeps nothing |
| `bounded_file_hash.hpp` (`HashClock`) | agents/shared | the unit's clock is an alias of it |
| `bounded<>` and `SingleFlightSlot` | agent-core | the one driver, not edited here |

## Harness-only notes

`tests/unit/test_mac_file_tag.cpp` drives the flows over fake `Ops` with an injected clock; its `[real]` cases open a file in a `yuzu_test_` temp directory through a scoped descriptor and skip when that directory is not on APFS. None of it ships.
