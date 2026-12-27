#pragma once

/**
 * win_held_file.hpp -- what every bounded call on a file the caller holds open shares (the handle hash and
 * the tag attribute calls): a duplicate of the caller's handle, what a handle says about its file, and, for the
 * hash, the digest cache one caller may hand to the flow, and the error mapping of both (one definition). Internal
 * to agent-core. The cache hook is portable (a
 * test on any OS feeds it); the calls that make an OS call exist on Windows only.
 */

#include <yuzu/agent/win_file_hash.hpp> // HandleHashFacts

#include <fs_read.hpp> // fs_read::FileStamp
#include <fs_walk_win.hpp> // content_read_refusal: pure above its Windows guard

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace yuzu::agent::win::detail {

/// The digests a caller of the handle hash keeps for the files it has hashed, as two closures over a stamp. The
/// flow asks `lookup` at ONE point: after the held handle's refusals and size limit, the one data-right open,
/// the data handle's refusals, the same-file check and its size limit, and before the first read. A hit
/// answers `ok` with that digest and no bytes read, so a hit is only ever given for a file this request could
/// have read. `store` runs once, for an `ok` hash only, with the stamp the digest was taken at. The closures own
/// what they touch: they run on a worker.
struct HeldHashCache {
    std::function<std::optional<std::string>(const yuzu::shared::fs_read::FileStamp& stamp)> lookup;
    std::function<void(const yuzu::shared::fs_read::FileStamp& stamp, const std::string& hex)> store;
};

// The OS errors every open, query and read can answer that keep a value of their own (static_asserted against
// the SDK in each unit's Windows section).
inline constexpr std::uint32_t kErrorAccessDenied = 5;      // ERROR_ACCESS_DENIED
inline constexpr std::uint32_t kErrorSharingViolation = 32; // ERROR_SHARING_VIOLATION
inline constexpr std::uint32_t kErrorLockViolation = 33;    // ERROR_LOCK_VIOLATION

/// The outcome of a failed OS call, in the outcome enum `Outcome` of the call (HandleHashOutcome or
/// FileEaOutcome): a refusal for rights or for another handle's hold keeps its own value at every stage; any
/// other code is the stage's `otherwise`, and the result keeps the code.
template <class Outcome>
[[nodiscard]] constexpr Outcome outcome_of(std::uint32_t os_error, Outcome otherwise) noexcept {
    switch (os_error) {
    case kErrorAccessDenied:
        return Outcome::access_denied;
    case kErrorSharingViolation:
    case kErrorLockViolation:
        return Outcome::sharing_violation;
    default:
        return otherwise;
    }
}

/// The refusal a handle's facts call for, from its attributes alone, in `Outcome`; nullopt when it may be used.
template <class Outcome>
[[nodiscard]] std::optional<Outcome> refusal_of(const HandleHashFacts& facts) noexcept {
    if (!facts.disk_file)
        return Outcome::not_regular;
    switch (yuzu::shared::fs_walk::content_read_refusal(facts.attributes)) {
    case yuzu::shared::fs_read::ReadStatus::not_regular:
        return Outcome::not_regular;
    case yuzu::shared::fs_read::ReadStatus::placeholder:
        return Outcome::placeholder;
    case yuzu::shared::fs_read::ReadStatus::link:
        return Outcome::link;
    default:
        return std::nullopt;
    }
}

/// What a worker does first, on its own thread: expose the cloud-files view for the life of the returned guard,
/// or return null when the thread could not be given it. Null function: the flow needs no view (a test image).
using ExposeView = std::function<std::shared_ptr<void>()>;

/// Test seam: hash_file_handle_for_test over the same flow, with `cache` handed to it (copied to the worker).
/// For test binaries only. No default arguments.
YUZU_EXPORT HandleHashResult hash_file_handle_with_cache_for_test(
    SingleFlightSlot& slot, std::unique_ptr<HandleHashOps> ops, const HeldHashCache& cache, std::uint64_t max_bytes,
    std::chrono::milliseconds deadline, std::shared_ptr<const std::atomic<bool>> cancel,
    const yuzu::shared::file_search::GovernorLimits& pace);

} // namespace yuzu::agent::win::detail

#ifdef _WIN32

#include <fs_walk_win.hpp>
#include <win_no_reparse_open.hpp> // NoReparseHandle: the owner of the duplicate
#include <win_placeholder_view.hpp> // the worker's own cloud-files view

#include <expected>

namespace yuzu::agent::win::detail {

/// The whole hash of the file behind `held`, on the calling thread, which is a worker of agent-core: `held` is a
/// handle the caller keeps open for the call and owns (it is queried, never read, and never closed here); the
/// one data-right open is a new file object of the call's own, closed before this returns. Every refusal, the
/// one reopen, the same-file check and the stamps before and after are those of hash_file_handle_bounded;
/// `cache` is null for no cache. No privilege is enabled and nothing is logged.
[[nodiscard]] YUZU_EXPORT HandleHashResult hash_held_file_on_worker(HANDLE held, std::uint64_t max_bytes,
                                                                    std::chrono::steady_clock::time_point stop_at,
                                                                    const std::atomic<bool>* cancel,
                                                                    const HeldHashCache* cache);

/// A duplicate of the caller's handle, made on the calling thread (the only thread on which the caller's handle
/// is known to be open): null or INVALID_HANDLE_VALUE is ERROR_INVALID_HANDLE, a failed DuplicateHandle is its
/// OS error. The owner is built only from a successful duplicate, so a failed one never leaves one to close.
[[nodiscard]] inline std::expected<yuzu::win::NoReparseHandle, std::uint32_t> duplicate_held(void* file_handle) {
    const auto handle = static_cast<HANDLE>(file_handle);
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE)
        return std::unexpected(static_cast<std::uint32_t>(ERROR_INVALID_HANDLE));
    HANDLE raw = INVALID_HANDLE_VALUE;
    if (DuplicateHandle(GetCurrentProcess(), handle, GetCurrentProcess(), &raw, 0, FALSE, DUPLICATE_SAME_ACCESS) == FALSE)
        return std::unexpected(static_cast<std::uint32_t>(GetLastError()));
    return yuzu::win::NoReparseHandle{raw};
}

/// The thread view is per thread and the walk's own is not a worker's: without it a recall-on-open file looks
/// ordinary on the handle, so a worker that cannot have it judges and reads nothing (null).
inline std::shared_ptr<void> expose_placeholder_view() {
    auto view = std::make_shared<yuzu::win::ScopedExposedPlaceholderView>();
    if (!view->engaged())
        return nullptr;
    return view;
}

/// What `h` says about its file: the attribute query, then the stamp query. The OS error of whichever failed.
inline std::expected<HandleHashFacts, std::uint32_t> facts_of(HANDLE h) {
    namespace fsw = yuzu::shared::fs_walk;
    const auto attributes = fsw::win_detail::stamp_of(h);
    if (!attributes)
        return std::unexpected(static_cast<std::uint32_t>(GetLastError()));
    const auto stamp = fsw::content_stamp(h);
    if (!stamp)
        return std::unexpected(static_cast<std::uint32_t>(GetLastError()));
    return HandleHashFacts{static_cast<std::uint32_t>(attributes->attributes), GetFileType(h) == FILE_TYPE_DISK,
                           *stamp};
}

} // namespace yuzu::agent::win::detail

#endif // _WIN32
