/**
 * walk_read.cpp -- the bounded reads of yuzu/agent/walk_read.hpp. The workers run entirely on agent-core
 * threads: each owns copies of its arguments, opens and closes its own descriptors and handles, and returns
 * copied data.
 *
 * POSIX: every directory is reached one hop at a time from "/" with no link followed (PosixFs), a pruned mount
 * is never opened, and a file is stamped from the descriptor of its own no-follow, non-blocking open, so a
 * FIFO or device node swapped in after the listing is refused on that descriptor and never waited on. A hash
 * reads through the same confined open and then reads the held descriptor, never the path again; the stop
 * flag is read before every 64 KiB.
 */

#include <yuzu/agent/walk_read.hpp>

#include "win_bounded_run.hpp" // new_slot

#include <yuzu/agent/bounded_single_flight.hpp>

#if !defined(_WIN32)
#include <bounded_file_hash.hpp>
#include <fs_walk_posix.hpp>

#include <cerrno>
#include <limits>
#include <optional>
#include <utility>

#include <unistd.h>
#if defined(__APPLE__)
#include <macos_dataless_off.hpp>

#include <sys/resource.h>
#include <sys/stat.h>
#elif defined(__linux__)
#include <sys/syscall.h>
#endif
#endif

namespace yuzu::agent {

namespace {

namespace fsw = yuzu::shared::fs_walk;
namespace fsr = yuzu::shared::fs_read;

// Process-wide, one call of each kind in flight.
SingleFlightSlot& g_page_slot = win::detail::new_slot();
SingleFlightSlot& g_stamp_slot = win::detail::new_slot();
SingleFlightSlot& g_hash_slot = win::detail::new_slot();

std::atomic<void (*)()> g_test_hook{nullptr};

/// One read on a worker that holds the walk's thread scope. `fn` owns everything it touches.
template <typename Result, typename Fn>
Result bounded(SingleFlightSlot& slot, std::chrono::milliseconds deadline,
               const std::shared_ptr<std::atomic<bool>>& cancel, Fn fn) {
    auto flight = ::yuzu::agent::detail::bounded_single_flight(
        slot, deadline, SlotWait::none,
        [fn = std::move(fn), hook = g_test_hook.load()]() mutable -> std::optional<Result> {
            if (hook != nullptr)
                hook();
            const std::shared_ptr<void> scope = walk_thread_scope();
            if (!scope)
                return std::nullopt; // nothing is opened
            return fn();
        },
        cancel.get());
    const bool answered = flight.value && *flight.value;
    Result out = answered ? std::move(**flight.value) : Result{};
    out.status = flight.status == BoundedStatus::Completed && !answered ? BoundedStatus::Rejected : flight.status;
    return out;
}

#if !defined(_WIN32)

/// A file whose bytes live in the cloud: macOS marks it dataless, and reading it would download it.
[[nodiscard]] bool is_dataless(const struct stat& st) noexcept {
#if defined(__APPLE__)
    return (st.st_flags & SF_DATALESS) != 0;
#else
    (void)st;
    return false;
#endif
}

/// The disk-priority scope. The previous value is read first and put back by the destructor.
class ThreadScope {
public:
    ThreadScope() noexcept {
#if defined(__linux__)
        previous_ = static_cast<int>(::syscall(SYS_ioprio_get, kIoprioWhoProcess, 0));
        changed_ = previous_ >= 0 && ::syscall(SYS_ioprio_set, kIoprioWhoProcess, 0, kIoprioIdle) == 0;
#elif defined(__APPLE__)
        previous_ = ::getiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD);
        changed_ = previous_ >= 0 && ::setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, IOPOL_THROTTLE) == 0;
#endif
    }
    ~ThreadScope() {
        if (!changed_)
            return;
#if defined(__linux__)
        (void)::syscall(SYS_ioprio_set, kIoprioWhoProcess, 0, previous_);
#elif defined(__APPLE__)
        (void)::setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, previous_);
#endif
    }
    ThreadScope(const ThreadScope&) = delete;
    ThreadScope& operator=(const ThreadScope&) = delete;

    /// false on macOS when the dataless-materialisation policy could not be switched off: a walk or a hash then
    /// could download a cloud file inside a read the deadline cannot interrupt, so no work runs.
    [[nodiscard]] bool safe() const noexcept {
#if defined(__APPLE__)
        return dataless_off_.engaged();
#else
        return true;
#endif
    }

private:
#if defined(__linux__)
    // IOPRIO_WHO_PROCESS with who 0 is the calling thread; the idle class (3) sits in the class bits.
    static constexpr int kIoprioWhoProcess = 1;
    static constexpr int kIoprioIdle = 3 << 13;
#endif
    int previous_{-1};
    bool changed_{false};
#if defined(__APPLE__)
    yuzu::shared::DatalessMaterializationOff dataless_off_;
#endif
};

WalkPageRead page_os(const WalkVolume& volume, const std::string& dir, const fsw::ListFloor& floor,
                     std::size_t cap, const std::atomic<bool>* cancel) {
    WalkPageRead out;
    const fsw::PosixFs posix{volume.prune};
    out.list = posix.list_page(dir, floor, cap,
                               [cancel] { return cancel != nullptr && cancel->load(std::memory_order_acquire); });
    // A pruned mount point is typed network_mount from its path alone and is dropped here: the plan's rows
    // are the one record of it, so the walk neither reports nor enters it.
    std::erase_if(out.list.entries,
                  [](const fsw::DirEntry& e) { return e.type == fsw::DirEntry::Type::network_mount; });
    return out;
}

/// Read from the descriptor of the leaf's own open. Not opened (a link, a FIFO, a device node, gone, refused)
/// is unreadable; a dataless file (macOS) is a placeholder.
WalkStampRead stamp_os(const WalkVolume& volume, const std::string& dir, const std::string& name) {
    const fsw::PosixFs posix{volume.prune};
    std::optional<fsr::FileStamp> stamp;
    bool dataless = false;
    const fsw::MatchFacts facts = posix.match_facts(dir, name, [&](int fd, const struct stat& st) {
        stamp = fsw::content_stamp_with(fd, [&st](struct stat& out) {
            out = st;
            return 0;
        });
        dataless = is_dataless(st);
    });
    WalkStampRead out;
    if (!facts.opened || !stamp)
        return out;
    if (dataless) {
        out.kind = WalkStampKind::placeholder;
        return out;
    }
    out.kind = WalkStampKind::stamped;
    out.stamp = *stamp;
    return out;
}

/// What a refused open means for the file's row.
[[nodiscard]] WalkHashKind hash_kind_of_open(fsr::ReadStatus status) noexcept {
    switch (status) {
    case fsr::ReadStatus::link:
        return WalkHashKind::link;
    case fsr::ReadStatus::not_regular:
        return WalkHashKind::not_regular;
    case fsr::ReadStatus::placeholder:
        return WalkHashKind::placeholder;
    case fsr::ReadStatus::mount_refused:
        return WalkHashKind::mount_refused;
    case fsr::ReadStatus::permission_denied:
        return WalkHashKind::access_denied;
    case fsr::ReadStatus::busy:
        return WalkHashKind::busy;
    default: // not_found (gone since the walk), io, invalid: a read that could not be made
        return WalkHashKind::read_failure;
    }
}

WalkHashRead hash_os(const WalkVolume& volume, const std::string& path, const std::atomic<bool>* cancel,
                     std::chrono::milliseconds deadline) {
    WalkHashRead out;
    const fsw::PosixFs posix{volume.prune};
    const auto opened = posix.open_checked(path);
    if (!opened) {
        out.kind = hash_kind_of_open(opened.error());
        return out;
    }
    const int fd = opened->file.fd();
    struct stat st {};
    const auto before = fsw::content_stamp_with(fd, [&st, fd](struct stat& s) {
        const int rc = ::fstat(fd, &s);
        st = s;
        return rc;
    });
    if (!before)
        return out; // read_failure
    out.before = *before;
    if (is_dataless(st)) { // before any read: the read is what would download it
        out.kind = WalkHashKind::placeholder;
        return out;
    }
    bool stopped = false;
    const yuzu::shared::BoundedHash hashed = yuzu::shared::hash_stream_bounded(
        [&](unsigned char* buf, std::size_t len) -> long long {
            if (cancel != nullptr && cancel->load(std::memory_order_acquire)) {
                stopped = true;
                return -1;
            }
            for (;;) {
                const ssize_t n = ::read(fd, buf, len);
                if (n >= 0 || errno != EINTR)
                    return static_cast<long long>(n);
            }
        },
        std::numeric_limits<std::uint64_t>::max(), yuzu::shared::HashClock::now() + deadline);
    if (stopped) {
        out.kind = WalkHashKind::interrupted;
        return out;
    }
    if (hashed.status == yuzu::shared::HashStatus::timeout) {
        out.kind = WalkHashKind::timeout;
        return out;
    }
    const auto after = fsw::content_stamp(fd);
    if (hashed.status != yuzu::shared::HashStatus::ok || !after)
        return out; // read_failure
    out.kind = WalkHashKind::ok;
    out.hex = hashed.hex;
    out.after = *after;
    return out;
}

#endif // !_WIN32

} // namespace

#if !defined(_WIN32)
std::shared_ptr<void> walk_thread_scope() {
    auto scope = std::make_shared<ThreadScope>();
    if (!scope->safe())
        return nullptr;
    return scope;
}
#endif

namespace detail {

void set_walk_read_hook_for_test(void (*hook)()) noexcept { g_test_hook.store(hook); }

} // namespace detail

// The driver is instantiated here so every byte the detached threads run is agent-core text.

WalkPageRead read_walk_page(const WalkVolume& volume, const std::string& dir, const fsw::ListFloor& floor,
                            std::size_t cap, std::shared_ptr<std::atomic<bool>> cancel,
                            std::chrono::milliseconds deadline) {
    return bounded<WalkPageRead>(g_page_slot, deadline, cancel, [volume = volume, dir = dir, floor = floor, cap, cancel = cancel] {
        return page_os(volume, dir, floor, cap, cancel.get());
    });
}

WalkStampRead read_walk_stamp(const WalkVolume& volume, const std::string& dir, const std::string& name,
                              std::shared_ptr<std::atomic<bool>> cancel, std::chrono::milliseconds deadline) {
    return bounded<WalkStampRead>(g_stamp_slot, deadline, cancel,
                                  [volume = volume, dir = dir, name = name] { return stamp_os(volume, dir, name); });
}

WalkHashRead hash_walk_file(const WalkVolume& volume, const std::string& path,
                            std::shared_ptr<std::atomic<bool>> cancel, std::chrono::milliseconds deadline) {
    return bounded<WalkHashRead>(g_hash_slot, deadline + kWalkStampDeadline, cancel,
                                 [volume = volume, path = path, cancel = cancel, deadline] {
                                     return hash_os(volume, path, cancel.get(), deadline);
                                 });
}

} // namespace yuzu::agent
