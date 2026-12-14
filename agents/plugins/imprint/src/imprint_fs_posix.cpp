/**
 * imprint_fs_posix.cpp -- the Linux and macOS shell of the baseline. See imprint_fs.hpp. Empty on Windows.
 *
 * LISTING AND STAMPING go through the shared POSIX leg (PosixFs): every directory is reached one hop at a
 * time from "/" with no link followed, a mount the plan prunes is never opened, and a file is stamped from
 * the descriptor of its own no-follow, non-blocking open, so a FIFO or device node swapped in after the
 * listing is refused on that descriptor and never waited on. Nothing is read from a file to stamp it.
 *
 * A HASH reads through the same confined open (open_checked: no link followed, a non-regular leaf refused
 * before it is opened, the filesystem of the open descriptor judged) and then reads the held descriptor, never
 * the path again. The chunk loop is the shared bounded one (hash_stream_bounded) with a hook before every
 * 64 KiB read, which is where the baseline's stop and pacing are asked; hash_fd_regular has no such hook and
 * is not used. The file is stamped from the descriptor before the first read and after the last.
 *
 * THE SCOPE of a walk or hash lowers the thread's disk priority (Linux: the idle class; macOS: throttled)
 * and, on macOS, keeps dataless files from being materialised by the walk. The worker thread outlives
 * every walk, so the guard restores what it set.
 */

#ifndef _WIN32

#include "imprint_fs.hpp"

#include <bounded_file_hash.hpp>
#include <device_load_read.hpp>
#include <fs_walk_posix.hpp>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>

#include <unistd.h>

#if defined(__APPLE__)
#include <macos_dataless_off.hpp>

#include <sys/resource.h>
#include <sys/stat.h>
#elif defined(__linux__)
#include <sys/syscall.h>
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

/// A file whose bytes live in the cloud: macOS marks it dataless, and reading it would download it.
[[nodiscard]] bool is_dataless(const struct stat& st) noexcept {
#if defined(__APPLE__)
    return (st.st_flags & SF_DATALESS) != 0;
#else
    (void)st;
    return false;
#endif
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
        dataless = is_dataless(st);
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

/// What a refused open means for the file's row.
[[nodiscard]] HashKind hash_kind_of(fsr::ReadStatus status) noexcept {
    switch (status) {
    case fsr::ReadStatus::link:
        return HashKind::link;
    case fsr::ReadStatus::not_regular:
        return HashKind::not_regular;
    case fsr::ReadStatus::placeholder:
        return HashKind::placeholder;
    case fsr::ReadStatus::mount_refused:
        return HashKind::mount_refused;
    case fsr::ReadStatus::permission_denied:
        return HashKind::access_denied;
    case fsr::ReadStatus::busy:
        return HashKind::busy;
    default: // not_found (gone since the walk), io, invalid: a read that could not be made
        return HashKind::read_failure;
    }
}

/// The 32 bytes of a lowercase hex digest; nullopt when it is not one.
[[nodiscard]] std::optional<Sha256Digest> digest_of_hex(const std::string& hex) noexcept {
    if (hex.size() != 2 * std::tuple_size_v<Sha256Digest>)
        return std::nullopt;
    const auto nibble = [](char c) { return c >= 'a' ? c - 'a' + 10 : c - '0'; };
    Sha256Digest out{};
    for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<std::uint8_t>(nibble(hex[2 * i]) << 4 | nibble(hex[2 * i + 1]));
    return out;
}

/// The hash of the file at `path` through its own confined open. `between_reads` and `cancel` are asked
/// before every read; either one ends the hash as interrupted with nothing hashed to the end.
HashAnswer hash_of(const fsw::PosixFs& posix, const std::atomic<bool>* cancel, const std::string& path,
                   std::chrono::milliseconds deadline, const std::function<bool()>& between_reads) {
    HashAnswer answer;
    const auto opened = posix.open_checked(path);
    if (!opened) {
        answer.kind = hash_kind_of(opened.error());
        return answer;
    }
    const int fd = opened->file.fd();
    struct stat st {};
    const auto before = fsw::content_stamp_with(fd, [&st, fd](struct stat& out) {
        const int rc = ::fstat(fd, &out);
        st = out;
        return rc;
    });
    if (!before)
        return answer; // read_failure
    answer.before = *before;
    if (is_dataless(st)) { // before any read: the read is what would download it
        answer.kind = HashKind::placeholder;
        return answer;
    }
    bool stopped = false;
    const yuzu::shared::BoundedHash hashed = yuzu::shared::hash_stream_bounded(
        [&](unsigned char* buf, std::size_t len) -> long long {
            if (!between_reads() || (cancel != nullptr && cancel->load(std::memory_order_acquire))) {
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
        answer.kind = HashKind::interrupted;
        return answer;
    }
    if (hashed.status == yuzu::shared::HashStatus::timeout) {
        answer.kind = HashKind::timeout;
        return answer;
    }
    const auto digest = hashed.status == yuzu::shared::HashStatus::ok ? digest_of_hex(hashed.hex) : std::nullopt;
    const auto after = fsw::content_stamp(fd);
    if (!digest || !after)
        return answer; // read_failure
    answer.kind = HashKind::ok;
    answer.sha256 = *digest;
    answer.after = *after;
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

UnitFs make_unit_fs(const ImprintUnit& unit, std::shared_ptr<std::atomic<bool>> cancel,
                    std::function<void(const std::string&)> on_access) {
    const auto posix = std::make_shared<const fsw::PosixFs>(unit.prune, std::move(on_access));
    UnitFs fs;
    fs.ops = ops_of(posix);
    fs.stamp = [posix](const std::string& dir, const fsw::DirEntry& entry) { return stamp_of(*posix, dir, entry); };
    fs.hash = [posix, cancel = std::move(cancel)](const std::string& path, std::chrono::milliseconds deadline,
                                                  const std::function<bool()>& between_reads) {
        return hash_of(*posix, cancel.get(), path, deadline, between_reads);
    };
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
