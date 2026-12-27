#pragma once

/**
 * walk_read.hpp -- agent core's bounded reads of a walked volume: one page of a directory, one file's stamp,
 * one file's SHA-256 (ADR-3008). The open, the listing and the read block on a stalled disk, so each runs on
 * an agent-core worker behind the single-flight driver, and the caller gets its thread back within the
 * deadline it passes. A page, a stamp and a hash have one slot per volume (WalkVolume::walk_root), so a read
 * that never returns holds up its own volume only (on Windows the handle hash inside a hash call has a second
 * slot of its own per volume); the mount table and free-space reads have one slot each. `cancel`, the caller's
 * stop flag from make_hash_cancel_flag() (may be null), also ends the wait: a worker still blocked in the OS
 * yuzu::shared::kGiveUpGrace after the flag is set is left behind and the call reads TimedOut.
 *
 * Every call opens what it needs through the walker's legs (fs_walk_posix.hpp, fs_walk_win.hpp) and closes it
 * on its own worker: nothing is held between calls, and the caller receives copied data only. A read that did
 * not complete (`status`) says nothing about the disk: it is never an empty directory or a missing file.
 *
 * The worker takes the walk's own thread scope (walk_thread_scope) before it opens anything. Where that
 * cannot be had (macOS, dataless materialisation cannot be switched off) nothing is opened and the call reads
 * `Rejected`.
 */

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/tag_key_store.hpp> // TagKey, TagKeyStatus, TagKeyReason
#include <yuzu/plugin.h> // YUZU_EXPORT

#include <fs_read.hpp> // FileStamp (agents/shared)
#include <fs_walk.hpp> // ListResult, ListFloor
#include <file_search_governor.hpp> // GovernorLimits
#if !defined(_WIN32)
#include <mount_table_read.hpp> // MountTable
#endif

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::agent {

#if defined(_WIN32)
namespace win {
struct HandleHashResult;
}
#endif

/// The longest a page or a stamp waits. A page is at most the walker's page cap of names.
inline constexpr std::chrono::milliseconds kWalkPageDeadline{60'000};
inline constexpr std::chrono::milliseconds kWalkStampDeadline{10'000};

#if !defined(_WIN32)
/// The longest the mount table read waits.
inline constexpr std::chrono::milliseconds kWalkMountsDeadline{10'000};

struct WalkMountsRead {
    BoundedStatus status{BoundedStatus::Rejected};
    std::optional<yuzu::shared::MountTable> table; ///< empty: the read failed or did not complete
};

/// Every mount of the device (fsw::read_mount_table, kept whole).
[[nodiscard]] YUZU_EXPORT WalkMountsRead read_walk_mounts(std::shared_ptr<std::atomic<bool>> cancel,
                                                          std::chrono::milliseconds deadline);
#endif

/// The longest the free-space probe waits.
inline constexpr std::chrono::milliseconds kWalkSpaceDeadline{5'000};

struct FreeSpaceRead {
    BoundedStatus status{BoundedStatus::Rejected};
    std::optional<std::int64_t> bytes; ///< empty: the probe failed or did not complete
};

/// The free bytes available on the volume holding `dir`.
[[nodiscard]] YUZU_EXPORT FreeSpaceRead read_free_space(const std::filesystem::path& dir,
                                                        std::shared_ptr<std::atomic<bool>> cancel,
                                                        std::chrono::milliseconds deadline);

/// The longest the device tag key's open waits.
inline constexpr std::chrono::milliseconds kWalkTagKeyDeadline{10'000};

/// The device tag key, opened on an agent-core worker. `key` is engaged only when `key_status` is `ready`; its
/// control block is made in agent core, so the last reference may be dropped on any thread. `unsupported`: this
/// build keeps no tag key (Linux), and no file was touched. `unavailable`: the key file was refused, for
/// `reason`, and nothing was created or repaired. Windows and macOS keep one.
struct WalkTagKeyRead {
    BoundedStatus status{BoundedStatus::Rejected};
    TagKeyStatus key_status{TagKeyStatus::unavailable};
    TagKeyReason reason{TagKeyReason::io_error};
    std::shared_ptr<const TagKey> key;
};

/// Opens the tag key of `data_dir` (TagKey::open_or_create), creating it when the file is absent. One call in
/// flight at a time; a call that does not return is left behind when `cancel` is set, like every walk read.
[[nodiscard]] YUZU_EXPORT WalkTagKeyRead open_walk_tag_key(const std::filesystem::path& data_dir,
                                                           std::shared_ptr<std::atomic<bool>> cancel,
                                                           std::chrono::milliseconds deadline);

/// The closed state token of the device tag key, for `imprint.status`: `ready`, `unsupported`,
/// `unavailable:<reason>` (a refused key file, never repaired), `timeout` (the open outlived its deadline) or
/// `busy` (another open is in flight, its worker has not returned, or none could start).
[[nodiscard]] inline std::string walk_tag_key_state_of(const WalkTagKeyRead& read) {
    switch (read.status) {
    case BoundedStatus::Completed:
        break;
    case BoundedStatus::TimedOut:
        return "timeout";
    case BoundedStatus::Busy:
    case BoundedStatus::Abandoned:
    case BoundedStatus::Rejected:
        return "busy";
    }
    switch (read.key_status) {
    case TagKeyStatus::ready:
        return read.key ? "ready" : "unavailable:io_error";
    case TagKeyStatus::unsupported:
        return "unsupported";
    case TagKeyStatus::unavailable:
        break;
    }
    return "unavailable:" + std::string(to_string(read.reason));
}

/// The volume a read is made on.
struct WalkVolume {
    std::string walk_root;          ///< The volume's key for its read slots. Windows: "X:/", also opened.
    std::vector<std::string> prune; ///< POSIX: mount points that are never opened or listed.
    std::string fs_type;            ///< Windows: the volume's filesystem name.
    /// Windows and macOS: the device tag key (open_walk_tag_key). Set: a hash of a file also writes its tag
    /// (ADR-3019 D10) and, with `read_tags`, a stamp also reads and verifies it. Null: no tag call of any kind is
    /// made. Linux keeps no key and makes no tag call whatever is set here.
    std::shared_ptr<const TagKey> tag_key;
    bool read_tags{false}; ///< a stamp also reads the file's tag (only with `tag_key`)
};

struct WalkPageRead {
    BoundedStatus status{BoundedStatus::Rejected};
    yuzu::shared::fs_walk::ListResult list; ///< meaningful only when Completed
};

/// How a file's tag call ended, on either side. A write (after a hash): `written` (the tag was set), `kept` (the
/// attribute already held the right bytes, no set), `changed` (the file moved under the call), `interrupted`
/// (the stop flag was seen before the set), `timeout`, `busy`, `access_denied`, `read_only`, `ea_limit`,
/// `unsupported` (a refusal of that kind, per file), `failed` (anything else, a throw included). A read (with a
/// stamp): `lead` (a tag whose MAC verifies for this file under the held key), `absent` (the file carries no
/// tag), `mismatch` (a tag that does not verify: another file, another key, damaged bytes), `failed`. `none`:
/// no tag call was made (no key, or reads off).
enum class WalkTagKind {
    none,
    written,
    kept,
    changed,
    interrupted,
    timeout,
    busy,
    access_denied,
    read_only,
    ea_limit,
    unsupported,
    failed,
    lead,
    absent,
    mismatch,
};

/// What a stamp found at the entry the listing named a file: `placeholder` a cloud file (known from the listing or
/// first seen on the opened handle), `link` a link (the entry was swapped after the listing, or the open
/// refused it as one), `unreadable` anything that could not be opened or is not a regular file.
enum class WalkStampKind { stamped, placeholder, link, unreadable };

struct WalkStampRead {
    BoundedStatus status{BoundedStatus::Rejected};
    WalkStampKind kind{WalkStampKind::unreadable};
    yuzu::shared::fs_read::FileStamp stamp;
    /// With a key and `read_tags`, how the read of the file's tag ended: `lead`, `absent`, `mismatch` or `failed`
    /// (`WalkTagKind`, below); `none` when no tag call was made. A tag is a lead and never a proof: `lead` carries
    /// the digest a tag whose MAC verifies for this file names, and the file is still hashed.
    WalkTagKind tag{WalkTagKind::none};
    std::string lead; ///< lower-case SHA-256 of a `lead` tag
};

/// How a hash ended. `interrupted`: the stop flag was seen, nothing was hashed to the end.
enum class WalkHashKind {
    ok,
    interrupted,
    changed,
    timeout,
    busy,
    sharing_violation,
    placeholder,
    link,
    not_regular,
    mount_refused,
    access_denied,
    read_failure,
};

struct WalkHashRead {
    BoundedStatus status{BoundedStatus::Rejected};
    WalkHashKind kind{WalkHashKind::read_failure};
    std::string hex; ///< lower-case SHA-256 when `ok`
    yuzu::shared::fs_read::FileStamp before;
    yuzu::shared::fs_read::FileStamp after;
    /// How the tag call after the hash ended (`none` with no key). With `written` and kind `ok` the file was
    /// hashed a second time on the same handle and `hex`, `before` and `after` are that second hash's: a digest
    /// never stands beside a stamp that a tag set moved. When the confirming hash did not finish, the answer
    /// carries that kind and no digest. `tag` is then `changed` or `interrupted` to match, and stays `written`
    /// only for any other kind, because the tag is on the file.
    WalkTagKind tag{WalkTagKind::none};
};

#if defined(_WIN32)
/// What a bounded handle hash's answer means.
[[nodiscard]] YUZU_EXPORT WalkHashKind walk_hash_kind_of(const win::HandleHashResult& r) noexcept;
#endif

/// The calling thread's scope for filesystem work, until the guard is released: lower disk priority; macOS,
/// cloud files are not materialised; Windows, no hard-error dialog and cloud files shown as they are. Null
/// when the work cannot be made safe (macOS).
[[nodiscard]] YUZU_EXPORT std::shared_ptr<void> walk_thread_scope();

/// The page of `dir` above `floor`, at most `cap` entries in name order (FsOps::list_page). A pruned mount
/// point is not in it.
[[nodiscard]] YUZU_EXPORT WalkPageRead read_walk_page(const WalkVolume& volume, const std::string& dir,
                                                      const yuzu::shared::fs_walk::ListFloor& floor,
                                                      std::size_t cap, std::shared_ptr<std::atomic<bool>> cancel,
                                                      std::chrono::milliseconds deadline);

/// The stamp of the entry `name` of `dir`, from the descriptor or handle of its own no-follow open. No byte
/// of the file is read.
[[nodiscard]] YUZU_EXPORT WalkStampRead read_walk_stamp(const WalkVolume& volume, const std::string& dir,
                                                        const std::string& name,
                                                        std::shared_ptr<std::atomic<bool>> cancel,
                                                        std::chrono::milliseconds deadline);

/// The SHA-256 of the file at `path`, read through one held descriptor or handle that is stamped before the
/// first read and after the last. `deadline` bounds the reads; the open before them has its own
/// kWalkStampDeadline on top. The worker paces its reads by `pace` with a SliceGovernor over the device's load
/// (the duty nap and the busy pause), inside `deadline`; on Windows the reads also run at background I/O
/// priority.
[[nodiscard]] YUZU_EXPORT WalkHashRead hash_walk_file(const WalkVolume& volume, const std::string& path,
                                                      const yuzu::shared::file_search::GovernorLimits& pace,
                                                      std::shared_ptr<std::atomic<bool>> cancel,
                                                      std::chrono::milliseconds deadline);

namespace detail {
/// Where a walk's tag leg calls the test hook: right before it writes the tag, and right before it hashes again.
enum class WalkTagPhase { before_write, before_confirm };
/// Test seam: run on the worker inside a hash's tag leg at each phase (null: nothing). Windows and macOS.
YUZU_EXPORT void set_walk_tag_hook_for_test(void (*hook)(WalkTagPhase)) noexcept;
/// Test seam: run on the worker of every walk read before it opens anything (null: nothing).
YUZU_EXPORT void set_walk_read_hook_for_test(void (*hook)()) noexcept;
/// Test seam: run on the worker before every read of a file's bytes (null: nothing).
YUZU_EXPORT void set_walk_file_read_hook_for_test(void (*hook)()) noexcept;
/// Test seam: while set, the thread scope answers as when macOS refuses to switch dataless materialisation off.
YUZU_EXPORT void set_walk_dataless_failure_for_test(bool fail) noexcept;
/// Test seam: while set, every file a read judges on macOS reads as dataless (a host cannot make one).
YUZU_EXPORT void set_walk_dataless_file_for_test(bool dataless) noexcept;
} // namespace detail

} // namespace yuzu::agent
