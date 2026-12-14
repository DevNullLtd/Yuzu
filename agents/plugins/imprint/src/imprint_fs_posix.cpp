/**
 * imprint_fs_posix.cpp -- the Linux and macOS shell of the baseline. See imprint_fs.hpp. Empty on Windows.
 *
 * LISTING AND STAMPING go through the shared POSIX leg (PosixFs): every directory is reached one hop at a
 * time from "/" with no link followed, a mount the plan prunes is never opened, and a file is stamped from
 * the descriptor of its own no-follow, non-blocking open, so a FIFO or device node swapped in after the
 * listing is refused on that descriptor and never waited on. Nothing is read from a file to stamp it.
 *
 * THE SCOPE of a walk or hash lowers the thread's disk priority (Linux: the idle class; macOS: throttled)
 * and, on macOS, keeps dataless files from being materialised by the walk. The worker thread outlives
 * every walk, so the guard restores what it set.
 */

#ifndef _WIN32

#include "imprint_fs.hpp"

#include <device_load_read.hpp>
#include <fs_walk_posix.hpp>

#include <algorithm>
#include <chrono>
#include <memory>
#include <string>
#include <utility>

#if defined(__APPLE__)
#include <macos_dataless_off.hpp>

#include <sys/resource.h>
#include <sys/stat.h>
#elif defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace yuzu::imprint {

namespace {

namespace fsw = yuzu::shared::fs_walk;
namespace fsr = yuzu::shared::fs_read;

/// Mounts are read whole: a table with more kept mounts than the reader's cap is a failed read, and a failed
/// read is a plan that is not ok (nothing detached).
ImprintPlan plan_of_host() {
    return plan_posix(fsw::read_mount_table(fsw::MountKeep{}), kHostOs);
}

/// `list` and `list_page` of one unit. A pruned mount point is typed network_mount from its path alone and
/// is dropped here: the plan's rows are the one record of a pruned mount (a nested unit by its own volume
/// row, a refused mount by its refusal), so the walk neither reports nor enters it.
fsw::FsOps ops_of(const std::shared_ptr<const fsw::PosixFs>& posix) {
    const auto without_pruned = [](fsw::ListResult r) {
        std::erase_if(r.entries, [](const fsw::DirEntry& e) { return e.type == fsw::DirEntry::Type::network_mount; });
        return r;
    };
    fsw::FsOps ops;
    ops.list = [posix, without_pruned](const std::string& dir, std::size_t cap) {
        return without_pruned(posix->list(dir, cap));
    };
    ops.list_page = [posix, without_pruned](const std::string& dir, const fsw::ListFloor& floor, std::size_t cap,
                                            const std::function<bool()>& stop) {
        return without_pruned(posix->list_page(dir, floor, cap, stop));
    };
    ops.open_file = [](const std::string&) -> std::optional<fsw::FileView> { return std::nullopt; };
    ops.now = [] { return std::chrono::steady_clock::now(); };
    return ops;
}

/// The stamp of the entry `name` of `dir`: read from the descriptor of the leaf's own open. Not opened (a
/// link, a FIFO, a device node, gone, refused) is unreadable; a dataless file (macOS) is a placeholder.
StampAnswer stamp_of(const fsw::PosixFs& posix, const std::string& dir, const fsw::DirEntry& entry) {
    std::optional<fsr::FileStamp> stamp;
    bool dataless = false;
    const fsw::MatchFacts facts = posix.match_facts(dir, entry.name, [&](int fd, const struct stat& st) {
        stamp = fsw::content_stamp_with(fd, [&st](struct stat& out) {
            out = st;
            return 0;
        });
#if defined(__APPLE__)
        dataless = (st.st_flags & SF_DATALESS) != 0;
#else
        (void)fd;
#endif
    });
    StampAnswer answer;
    if (!facts.opened || !stamp)
        return answer;
    if (dataless) {
        answer.kind = StampAnswer::Kind::placeholder;
        return answer;
    }
    answer.kind = StampAnswer::Kind::stamped;
    answer.stamp = *stamp;
    return answer;
}

/// The disk-priority scope. The previous value is read first and put back by the destructor.
class FsScope {
public:
    FsScope() noexcept {
#if defined(__linux__)
        previous_ = static_cast<int>(::syscall(SYS_ioprio_get, kIoprioWhoProcess, 0));
        changed_ = previous_ >= 0 && ::syscall(SYS_ioprio_set, kIoprioWhoProcess, 0, kIoprioIdle) == 0;
#elif defined(__APPLE__)
        previous_ = ::getiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD);
        changed_ = previous_ >= 0 && ::setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, IOPOL_THROTTLE) == 0;
#endif
    }
    ~FsScope() {
        if (!changed_)
            return;
#if defined(__linux__)
        (void)::syscall(SYS_ioprio_set, kIoprioWhoProcess, 0, previous_);
#elif defined(__APPLE__)
        (void)::setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, previous_);
#endif
    }
    FsScope(const FsScope&) = delete;
    FsScope& operator=(const FsScope&) = delete;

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

} // namespace

ScopeGuard make_fs_scope() {
    return std::make_shared<FsScope>();
}

UnitFs make_unit_fs(const ImprintUnit& unit, std::shared_ptr<std::atomic<bool>> /*cancel*/,
                    std::function<void(const std::string&)> on_access) {
    const auto posix = std::make_shared<const fsw::PosixFs>(unit.prune, std::move(on_access));
    UnitFs fs;
    fs.ops = ops_of(posix);
    fs.stamp = [posix](const std::string& dir, const fsw::DirEntry& entry) { return stamp_of(*posix, dir, entry); };
    return fs;
}

Boundary make_boundary(std::string store_dir, std::function<void(std::chrono::milliseconds)> nap,
                       std::function<std::optional<int64_t>()> free_disk,
                       std::shared_ptr<std::atomic<bool>> cancel) {
    Boundary b;
    b.plan = &plan_of_host;
    b.open_unit = [cancel = std::move(cancel)](const ImprintUnit& unit) { return make_unit_fs(unit, cancel); };
    b.load = [baseline = yuzu::agent::DeviceLoadBaseline{}]() mutable {
        return yuzu::agent::keep_load_read(
            baseline, yuzu::agent::read_device_load(baseline, yuzu::agent::kDeviceLoadDeadline));
    };
    b.now = [] { return yuzu::shared::file_search::Clock::now(); };
    b.nap = std::move(nap);
    b.free_disk = std::move(free_disk);
    b.fs_scope = &make_fs_scope;
    b.store_dir = std::move(store_dir);
    return b;
}

} // namespace yuzu::imprint

#endif // !_WIN32
