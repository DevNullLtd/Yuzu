// certificates_file_leg.hpp -- the construction of a FileLeg (certificates_discover.hpp) and the walker leg `walk` keeps
// between slices; the POSIX construction is shared by the
// `discover` and `scan` shells: the ordered walker over PosixFs (links never followed, a refused-mount list), the
// bounded one-call content reader with the same list, and the monotonic clock. The shell supplies the mounts it
// refuses (Linux: /proc/self/mountinfo) and the action's stop predicate.
#pragma once

#include "certificates_discover.hpp"

#include <fs_walk_kept.hpp>

#include <chrono>
#include <memory>
#include <string_view>

namespace yuzu::certificates_discover {

/// The walker leg the `walk` action keeps between two slices, type-erased: a shared PosixFs on POSIX, the volume legs
/// on Windows (a directory pass a slice cut stays in it, with the descriptor or handle it reads). One per process,
/// touched only by the call that holds the walk slot and by shutdown (certificates_plugin.cpp). The next walk call that
/// finds it unused for kWalkHeldIdleLimit drops it, as do a call that starts a new pass, a pass that does not continue
/// and shutdown, and on POSIX a plan change (the key a leg is taken under is the unit's root and refused mounts; the
/// Windows set is one leg under one key, so a changed plan there is a refused cursor and ends the call): ADR-3008
/// forbids a timer thread that would release it sooner, and until then the directory it holds open cannot be unmounted
/// (POSIX) or renamed (Windows).
using HeldLeg = ::yuzu::shared::fs_walk::KeptLeg<std::shared_ptr<void>>;
inline constexpr std::chrono::minutes kWalkHeldIdleLimit{5};

[[nodiscard]] inline HeldLeg& walk_held_leg() {
    static HeldLeg held{kWalkHeldIdleLimit};
    return held;
}

/// Whether a walk call drops the held leg before its slice runs: it owns the walk slot (`slot_busy` false) and starts a
/// new pass (no cursor) or finds the leg unused past the idle limit. A call refused the slot touches nothing.
/// The expiry is asked only of a call that owns the slot: a refused call must not read a leg the slot's owner is
/// changing, so it is a callable that is never invoked for a busy slot.
template <class Expired>
[[nodiscard]] constexpr bool release_before_slice(bool slot_busy, bool cursor_empty, Expired&& leg_expired) {
    return !slot_busy && (cursor_empty || static_cast<bool>(leg_expired()));
}

/// Whether a slice that answered `status` leaves the held leg for the next call: a refused cursor (`invalid`) and a
/// failed slice (`internal_error`) have no pass to continue; every other answer may.
[[nodiscard]] constexpr bool leaves_pass_to_continue(std::string_view status) noexcept {
    return status != "invalid" && status != "internal_error";
}

/// The release of the held leg when a walk call ends, as a destructor: built right after the call took the walk slot,
/// it drops the leg unless settle() was told a slice left a pass to continue (so a slice that throws drops it too),
/// and does nothing for a call that does not own the slot. The call that owns the slot is the only one that may touch
/// the leg (certificates_plugin.cpp), and shutdown builds one with no slice to settle.
class HeldLegRelease {
public:
    /// `drop_now`: the call that found the held leg expired, or that starts a new pass, drops it here, at
    /// construction, so no hand-written release stands beside the guard.
    HeldLegRelease(HeldLeg& held, bool owns_slot, bool drop_now = false) noexcept : held_(held), owns_(owns_slot) {
        if (drop_now)
            held_.drop();
    }
    HeldLegRelease(const HeldLegRelease&) = delete;
    HeldLegRelease& operator=(const HeldLegRelease&) = delete;
    ~HeldLegRelease() {
        if (owns_ && !keep_)
            held_.drop();
    }

    /// The slice ended with the answer `status`.
    void settle(std::string_view status) noexcept { keep_ = leaves_pass_to_continue(status); }

private:
    HeldLeg& held_;
    bool owns_;
    bool keep_{false};
};

} // namespace yuzu::certificates_discover

#if !defined(_WIN32)

#include <fs_walk_posix.hpp>

#include <yuzu/agent/file_content_read.hpp>

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace yuzu::certificates_discover {

namespace detail {

/// The leg over the PosixFs `posix_of()` answers each time a listing or an open is made: the one built for this leg, or
/// the one a holder keeps between slices.
template <class PosixOf>
[[nodiscard]] FileLeg posix_file_leg(PosixOf posix_of, std::vector<std::string> mounts, std::function<bool()> stop) {
    namespace fsw = ::yuzu::shared::fs_walk;
    FileLeg leg;
    leg.fs.list = [posix_of](const std::string& dir, std::size_t cap) { return posix_of().list(dir, cap); };
    leg.fs.list_page = [posix_of](const std::string& dir, const fsw::ListFloor& floor, std::size_t cap,
                                  const std::function<bool()>& page_stop) {
        return posix_of().list_page(dir, floor, cap, page_stop);
    };
    leg.fs.open_file = [posix_of](const std::string& path) { return posix_of().open_file(path); };
    leg.fs.now = [] { return std::chrono::steady_clock::now(); };
    leg.root_state = [posix_of](const std::string& path) { return posix_of().root_state(path); };
    leg.read_chunk = [mounts = std::move(mounts)](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        return yuzu::agent::chunk_of(yuzu::agent::read_file_content_chunk(path, mounts, offset, max_bytes,
                                                                          yuzu::agent::kFileContentDeadline));
    };
    leg.now = [] { return std::chrono::steady_clock::now(); };
    leg.stop = std::move(stop);
    return leg;
}

} // namespace detail

[[nodiscard]] inline FileLeg make_posix_file_leg(std::vector<std::string> mounts, std::function<bool()> stop) {
    const auto posix = std::make_shared<const ::yuzu::shared::fs_walk::PosixFs>(mounts);
    return detail::posix_file_leg([posix]() -> const ::yuzu::shared::fs_walk::PosixFs& { return *posix; }, std::move(mounts),
                                  std::move(stop));
}

/// The same leg over the PosixFs walk_held_leg() keeps between slices, keyed by the plan it was built for (the unit's root
/// and refused mounts). The PosixFs is looked up on every listing and open, never at build time, so a plan that builds the
/// legs of every unit and walks one of them holds only that unit's PosixFs (and its cut directory pass) between slices.
/// Called only inside the walk slot, which is the holder's only lock.
[[nodiscard]] inline FileLeg make_held_posix_file_leg(const std::string& root, std::vector<std::string> mounts,
                                                      std::function<bool()> stop) {
    namespace fsw = ::yuzu::shared::fs_walk;
    std::string key = root;
    for (const std::string& mount : mounts) {
        key += '\0'; // no path holds a NUL: another root or another mount table is another plan
        key += mount;
    }
    auto posix_of = [key = std::move(key), mounts]() -> const fsw::PosixFs& {
        std::shared_ptr<void>& leg = walk_held_leg().take(key, HeldLeg::Clock::now(),
                                               [&mounts] { return std::static_pointer_cast<void>(std::make_shared<fsw::PosixFs>(mounts)); });
        return *static_cast<const fsw::PosixFs*>(leg.get());
    };
    return detail::posix_file_leg(std::move(posix_of), std::move(mounts), std::move(stop));
}

} // namespace yuzu::certificates_discover

#else // _WIN32

#include "certificates_discover.hpp"

#include <functional>
#include <optional>
#include <string>

namespace yuzu::certificates_discover {

/// The Windows file leg and the ProgramData known folder, defined in certificates_scan_win.cpp (the one file that holds the
/// bounded content read and the known-folder lookups); the `discover` shell reads the machine's SSH directory through them.
/// The leg is the shared no-reparse listing of fixed drives only, the bounded content read, and the root-state answer that
/// judges a bare drive root as well as a path below one; the `scan` plan and the `walk` shell (certificates_walk_win.cpp)
/// build their legs from it too.
[[nodiscard]] FileLeg make_win_file_leg(std::function<bool()> stop);
/// The same leg over the volume legs walk_held_leg() keeps between slices (one set for the whole walk: every volume's
/// directory leg, and the pass a slice cut in one of them).
[[nodiscard]] FileLeg make_held_win_file_leg(std::function<bool()> stop);
[[nodiscard]] std::optional<std::string> known_folder_program_data();

} // namespace yuzu::certificates_discover

#endif // !_WIN32
