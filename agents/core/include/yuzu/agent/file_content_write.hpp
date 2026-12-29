#pragma once

/**
 * file_content_write.hpp -- agent core's ONE bounded write of a file's content (ADR-3008): a path, the bytes and
 * a closed operation in; one outcome word, the warnings and the counts out.
 *
 * ONE BOUNDED CALL PER WRITE. The path acquisition, the stamp checks, the writes, the flush and the rename all
 * block (a dead mount, a stuck volume), so they run on an agent-core worker behind the single-flight driver, with
 * a process-wide slot of its own, and the caller gets its thread back within the deadline it passes. A second
 * write while one is in flight answers Busy at once; after a deadline, every write answers Abandoned until the
 * blocked worker returns, so there is never a second blocked thread. The worker owns the request and every
 * descriptor or handle it opens.
 *
 * NO LATE COMMIT. The worker starts no chunk and no rename at or after its stop point, three quarters of the
 * deadline. Two operations read the stop point once instead: an append before its first byte, so its later chunks
 * can be written after the caller stopped waiting, and a temp entry before its create.
 *
 * WHAT A CALL THAT DID NOT COMPLETE MEANS. TimedOut of a replace: the target holds either the complete old content
 * or the complete new content, and which is not known. TimedOut of a create_exclusive: the file is written at its
 * own name, so part of it can be there while the worker is blocked, and it is absent or complete once the worker
 * ends. TimedOut of an append: some or all of the bytes may have been added, or may still be. Busy, Abandoned and
 * Rejected: nothing was started by this call. Never an empty success.
 *
 * The write itself is the held-parent helpers of agents/shared/atomic_file_write.hpp, called from this unit
 * alone; the parent is acquired through the walker's confinement (no link or reparse point at any component).
 */

#include <atomic_file_write.hpp> // WriteOutcome, WriteWarning, fs_read::FileStamp

#include <yuzu/agent/bounded_status.hpp> // types only: a plugin includes this header (ADR-3008 D5)
#include <yuzu/plugin.h>                 // YUZU_EXPORT

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::agent {

enum class FileWriteOp {
    replace,          ///< atomic: temp beside the target, then rename over it
    create_exclusive, ///< a new file only, removed again unless it was written whole
    append,           ///< not atomic
    make_temp_file,
    make_temp_dir,
};

struct FileWriteRequest {
    FileWriteOp op{FileWriteOp::replace};
    /// Absolute, in the walker's form. For the temp ops the directory to create in; empty is the system's
    /// temporary directory.
    std::string path{};
    std::string bytes{};
    std::optional<yuzu::shared::fs_read::FileStamp> expect{}; ///< replace: the stamp the target must still carry
    std::vector<std::string> refused_mounts{};                ///< POSIX: never opened or looked under
    bool create{true};     ///< replace, create_exclusive: whether an absent target may be created
    bool newline{false};   ///< append: a '\n' first when the target does not end a line
    std::string prefix{};  ///< temp ops: the caller's part of the name, before the random part
    std::string suffix{};  ///< temp ops: after it
    bool keep{true};       ///< temp ops: false removes the entry again before the answer
};

/// What one call answered. Unless `status` is Completed, nothing else is readable.
struct FileWrite {
    BoundedStatus status{BoundedStatus::Rejected};
    yuzu::shared::WriteOutcome outcome{yuzu::shared::WriteOutcome::io};
    std::optional<yuzu::shared::WriteWarning> warnings{};
    std::string created_path{};     ///< the temp ops: the entry's full path, walker's form
    std::uint64_t bytes_written{0}; ///< bytes this call put in the file (append: its separator too)
    std::uint64_t size{0};          ///< the target's size afterwards
};

/// ADR-3008 D6: a base plus the bytes at a floor rate, both at least four times the worst healthy write.
inline constexpr std::chrono::milliseconds kFileWriteBaseDeadline{5000};
inline constexpr std::uint64_t kFileWriteFloorBytesPerSecond{4U * 1024 * 1024};

[[nodiscard]] constexpr std::chrono::milliseconds file_write_deadline(std::size_t bytes) noexcept {
    return kFileWriteBaseDeadline +
           std::chrono::milliseconds{static_cast<std::uint64_t>(bytes) * 1000 / kFileWriteFloorBytesPerSecond};
}

/// Performs `request`, waiting at most `deadline` (file_write_deadline of the bytes).
[[nodiscard]] YUZU_EXPORT FileWrite write_file_content(FileWriteRequest request,
                                                       std::chrono::milliseconds deadline);

namespace detail {

using FileWriteFn = FileWrite (*)(const FileWriteRequest& request, std::chrono::steady_clock::time_point stop_at);

/// TEST SEAM: `enable=true` makes the bounded worker run `fn(request, stop_at)` in place of the OS write (a null
/// `fn` leaves the real write); `enable=false` restores it. The rules of set_file_content_for_test.
YUZU_EXPORT void set_file_write_for_test(FileWriteFn fn, bool enable) noexcept;

/// TEST SEAM: `setup` runs in the calling thread's setup of a call, with the stop point the worker will be
/// handed; it may move it or throw. Null restores.
YUZU_EXPORT void set_file_write_setup_for_test(void (*setup)(std::chrono::steady_clock::time_point& stop_at)) noexcept;

} // namespace detail

} // namespace yuzu::agent
