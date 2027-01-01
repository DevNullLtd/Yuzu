// certificates_file_leg.hpp -- the construction of a FileLeg (certificates_discover.hpp) and the walker leg `walk` keeps
// between slices; the POSIX construction is shared by the
// `discover` and `scan` shells: the ordered walker over PosixFs (links never followed, a refused-mount list), the
// bounded one-call content reader with the same list, and the monotonic clock. The shell supplies the mounts it
// refuses (Linux: /proc/self/mountinfo) and the action's stop predicate. The same reader serves the one small file the
// plugin reads outside a leg (read_small_file: the Linux account list).
#pragma once

#include "certificates_discover.hpp"

#include <fs_walk_kept.hpp>

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::certificates_discover {

/// The walker leg the `walk` action keeps between two slices, type-erased: a shared PosixFs on POSIX, the volume legs
/// on Windows (a directory pass a slice cut stays in it, with the descriptor or handle it reads). One per process,
/// touched only by the call that holds the walk slot and by shutdown (certificates_plugin.cpp). The next walk call that
/// finds it unused for kWalkHeldIdleLimit drops it, as do a call that starts a new pass, a pass that does not continue
/// and shutdown, and on POSIX a leg asked for under another key (the key is the unit's root and refused mounts, so a
/// plan that gained or lost a mount under the unit builds a new leg and the cut pass is listed again from the cursor's
/// position; the Windows set is one leg under one key, which a changed plan leaves alone): ADR-3008 forbids a timer
/// thread that would release it sooner, and until then the directory it holds open cannot be unmounted (POSIX) or
/// renamed (Windows).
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

/// Whether a slice that answered `status` leaves the carried rest of a read for the next call: the answer is one that
/// may continue and it carries a cursor (`continues`), the key the carry is kept under.
[[nodiscard]] constexpr bool leaves_carry_to_continue(std::string_view status, bool continues) noexcept {
    return continues && leaves_pass_to_continue(status);
}

/// The release of a kept holder when a call ends, as a destructor: built right after the call took the slot the holder
/// belongs to, it drops what the holder keeps unless settle() was told the slice left something to continue (so a slice
/// that throws drops it too), and does nothing for a call that does not own the slot. The call that owns the slot is the
/// only one that may touch the holder (certificates_plugin.cpp), and shutdown builds one with no slice to settle.
/// `Holder` is a `fs_walk::KeptLeg`.
template <class Holder>
class KeptRelease {
public:
    /// `drop_now`: the call that found the holder expired, or that starts a new pass, drops it here, at construction, so
    /// no hand-written release stands beside the guard.
    KeptRelease(Holder& held, bool owns_slot, bool drop_now = false) noexcept : held_(held), owns_(owns_slot) {
        if (drop_now)
            held_.drop();
    }
    KeptRelease(const KeptRelease&) = delete;
    KeptRelease& operator=(const KeptRelease&) = delete;
    ~KeptRelease() {
        if (owns_ && !keep_)
            held_.drop();
    }

    /// The slice left something for the next call to continue (`keep`), or did not.
    void settle(bool keep) noexcept { keep_ = keep; }

private:
    Holder& held_;
    bool owns_;
    bool keep_{false};
};

/// The release of the held walker leg: kept when the slice's answer leaves a pass to continue.
class HeldLegRelease : public KeptRelease<HeldLeg> {
public:
    using KeptRelease::KeptRelease;

    /// The slice ended with the answer `status`.
    void settle(std::string_view status) noexcept { KeptRelease::settle(leaves_pass_to_continue(status)); }
};

/// What a slice of `discover`, `scan` or `walk` keeps of the read it ended inside of (certificates_carry.hpp), one holder
/// per action, kept under the digest of the cursor token the answer ended with. Like the walker leg it is touched only by
/// the call that holds the action's slot and by shutdown, and the next call that finds it unused for kWalkHeldIdleLimit
/// drops it (ADR-3008 forbids a timer thread that would do it sooner): until then it holds up to kMaxCarryBytes of what the
/// slice read, in wiping buffers.
using CarryHolder = ::yuzu::shared::fs_walk::KeptLeg<CarriedChunk>;

[[nodiscard]] inline CarryHolder& discover_carry() {
    static CarryHolder held{kWalkHeldIdleLimit};
    return held;
}
[[nodiscard]] inline CarryHolder& scan_carry() {
    static CarryHolder held{kWalkHeldIdleLimit};
    return held;
}
[[nodiscard]] inline CarryHolder& walk_carry() {
    static CarryHolder held{kWalkHeldIdleLimit};
    return held;
}

/// The driver's view of a CarryHolder: the carry under a key is handed over once, and every other key finds nothing and
/// forgets what the holder kept (KeptLeg replaces the leg of another key).
class HeldCarry final : public CarrySlot {
public:
    explicit HeldCarry(CarryHolder& held) noexcept : held_(held) {}

    [[nodiscard]] std::optional<CarriedChunk> take(const std::string& key) override {
        CarriedChunk& at = held_.take(key, CarryHolder::Clock::now(), [] { return CarriedChunk{}; });
        std::optional<CarriedChunk> out;
        if (!at.items.empty()) // a leg made for a key the holder did not keep is empty
            out.emplace(std::move(at));
        return out;
    }
    void keep(const std::string& key, CarriedChunk&& carried) override {
        bool made = false;
        CarriedChunk& at = held_.take(key, CarryHolder::Clock::now(), [&] {
            made = true;
            return std::move(carried);
        });
        if (!made) // the holder already stood under this key: what it held is replaced
            at = std::move(carried);
    }

private:
    CarryHolder& held_;
};

} // namespace yuzu::certificates_discover

#if !defined(_WIN32)

#include <fs_walk_posix.hpp>

#include <yuzu/agent/file_content_read.hpp>

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::certificates_discover {

using ChunkReadFn = std::function<rd::Chunk(const std::string& path, std::uint64_t offset, std::size_t max_bytes)>;

/// One bounded agent-core content read per call (ADR-3008), the path judged against `mounts`: the chunk reader of the
/// POSIX leg and of every small file the plugin reads outside one. The list is prepared once, at the first read, and
/// every copy of the reader shares it: a plan that builds many legs and reads through one prepares one. The prepare is
/// handed a copy of the list, so one that throws leaves the list whole for the next read. The reader and its copies are
/// used from one thread.
[[nodiscard]] inline ChunkReadFn bounded_chunk_reader(std::vector<std::string> mounts) {
    struct Refused {
        std::vector<std::string> mounts;
        std::shared_ptr<const yuzu::agent::RefusedMounts> prepared;
    };
    return [refused = std::make_shared<Refused>(Refused{std::move(mounts), {}})](
               const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        if (!refused->prepared)
            refused->prepared = yuzu::agent::prepare_refused_mounts(refused->mounts);
        return yuzu::agent::chunk_of(yuzu::agent::read_file_content_chunk(refused->prepared, path, offset, max_bytes,
                                                                          yuzu::agent::kFileContentDeadline));
    };
}

struct SmallFileRead {
    std::optional<std::string> text; ///< the whole file; nullopt for every read that did not reach its end within the cap
    /// Why a read that did not answer did not (a bounded call's cause token); empty for every other end.
    std::string cause;
};

/// A file of at most `cap` bytes read whole through `read_chunk`, one deadline over all its chunks and the action's
/// `stop` asked before each chunk. A read that is partial, over the cap or failed returns no text: a part of the file is
/// never an answer. A read the stop cut did not answer: its cause is `deadline_exceeded`, the action's own deadline.
[[nodiscard]] inline SmallFileRead read_small_file(const std::string& path, std::size_t cap, const ChunkReadFn& read_chunk,
                                                   const std::function<std::chrono::steady_clock::time_point()>& now,
                                                   const std::function<bool()>& stop) {
    rd::ReadBudget budget;
    budget.max_bytes = cap + 1; // one byte past the cap: its arrival proves the file is over it
    budget.chunk_bytes = kFileChunkBytes;
    budget.deadline = now() + kFileReadDeadline;
    const rd::ReadResult r = rd::read_bounded(
        [&](std::uint64_t offset, std::size_t n) { return read_chunk(path, offset, n); }, 0, budget, now, stop);
    SmallFileRead out;
    switch (r.stop) {
    case rd::ReadStop::complete:
        if (r.bytes.size() <= cap)
            out.text = detail::public_text(r.bytes);
        break;
    case rd::ReadStop::failed:
        if (r.status == rd::ReadStatus::unanswered)
            out.cause = std::string(r.cause);
        break;
    case rd::ReadStop::budget_time:
    case rd::ReadStop::stopped: out.cause = "deadline_exceeded"; break;
    case rd::ReadStop::budget_bytes: break;
    }
    return out;
}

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
    leg.fs.read_link = [posix_of](const std::string& dir, const std::string& name) { return posix_of().read_link(dir, name); };
    leg.root_state = [posix_of](const std::string& path) { return posix_of().root_state(path); };
    leg.read_chunk = bounded_chunk_reader(std::move(mounts));
    leg.stop = std::move(stop);
    return leg;
}

} // namespace detail

[[nodiscard]] inline FileLeg make_posix_file_leg(std::vector<std::string> mounts, std::function<bool()> stop) {
    const auto posix = std::make_shared<const ::yuzu::shared::fs_walk::PosixFs>(mounts);
    return detail::posix_file_leg([posix]() -> const ::yuzu::shared::fs_walk::PosixFs& { return *posix; }, std::move(mounts),
                                  std::move(stop));
}

/// The same leg over the PosixFs walk_held_leg() keeps between slices, keyed by the plan it was built for (the unit's root,
/// refused mounts and folded network mounts). `folded` is the plan's network spellings of the unit (Unit::network), which
/// the walk compares in the judged spelling: on a case-insensitive volume a share listed as `/Volumes/NAS` and met as `nas`
/// is still the share. The PosixFs is looked up on every listing and open, never at build time, so a plan that builds the
/// legs of every unit and walks one of them holds only that unit's PosixFs (and its cut directory pass) between slices.
/// Called only inside the walk slot, which is the holder's only lock.
[[nodiscard]] inline FileLeg make_held_posix_file_leg(const std::string& root, std::vector<std::string> mounts,
                                                      std::vector<std::string> folded, std::function<bool()> stop) {
    namespace fsw = ::yuzu::shared::fs_walk;
    std::string key = root;
    for (const std::vector<std::string>* list : {&mounts, &folded}) {
        for (const std::string& mount : *list) {
            key += '\0'; // no path holds a NUL: another root or another mount table is another plan
            key += mount;
        }
        key += '\1'; // the two lists never run into one another
    }
    auto posix_of = [key = std::move(key), mounts, folded]() -> const fsw::PosixFs& {
        std::shared_ptr<void>& leg = walk_held_leg().take(key, HeldLeg::Clock::now(), [&mounts, &folded] {
            fsw::PosixFsOptions opts;
            opts.folded_mounts = folded;
            return std::static_pointer_cast<void>(std::make_shared<fsw::PosixFs>(mounts, fsw::AccessLog{}, std::move(opts)));
        });
        return *static_cast<const fsw::PosixFs*>(leg.get());
    };
    FileLeg leg = detail::posix_file_leg(std::move(posix_of), std::move(mounts), std::move(stop));
    leg.keeps_pass = true; // the PosixFs the holder keeps continues the pass a cut page was reading
    return leg;
}

} // namespace yuzu::certificates_discover

#else // _WIN32

#include "certificates_discover.hpp"

#include <functional>
#include <optional>
#include <string>

namespace yuzu::certificates_discover {

/// The Windows file leg and the known-folder lookup, defined in certificates_file_leg_win.cpp (the one file that holds the
/// bounded content read and the known-folder API); the `discover` shell reads the machine's SSH directory through them.
/// The leg is the shared no-reparse listing of fixed drives only, the bounded content read, and the root-state answer that
/// judges a bare drive root as well as a path below one; the `scan` plan and the `walk` shell (certificates_walk_win.cpp)
/// build their legs from it too.
[[nodiscard]] FileLeg make_win_file_leg(std::function<bool()> stop);
/// The same leg over the volume legs walk_held_leg() keeps between slices (one set for the whole walk: every volume's
/// directory leg, and the pass a slice cut in one of them).
[[nodiscard]] FileLeg make_held_win_file_leg(std::function<bool()> stop);
/// The known folders a Windows shell asks for: the machine's data and program roots and the Windows directory.
enum class KnownFolder { program_data, program_files, program_files_x86, windows };
/// A known folder as a walk path (`C:/Program Files`), or nothing when the lookup failed.
[[nodiscard]] std::optional<std::string> known_folder(KnownFolder which);

} // namespace yuzu::certificates_discover

#endif // !_WIN32
