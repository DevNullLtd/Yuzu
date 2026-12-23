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
 *
 * WINDOWS: each call builds the shared directory leg (fsw::WinDirLeg) for the volume root with the cloud policy
 * of the file search, so every directory is opened relative to the handle of its parent and a letter re-pointed
 * at a removable or network drive is refused. A file is opened attributes-only (no data right, so that handle
 * can neither read nor recall it), judged again on the handle, and hashed by hash_file_handle_bounded.
 */

#include <yuzu/agent/walk_read.hpp>
#include <yuzu/agent/walk_tag.hpp> // the outer waits (every OS) and the tag rules (Windows, macOS)

#include "bounded_run.hpp" // new_slot, contained_setup
#include "volume_slots.hpp"

#include <yuzu/agent/bounded_single_flight.hpp>

#include <utility>

#if defined(_WIN32)
#include <yuzu/agent/confined_fs.hpp>
#include <yuzu/agent/win_file_ea.hpp>
#include <yuzu/agent/win_file_hash.hpp>

#include <fs_walk_win.hpp>
#include <win_placeholder_view.hpp>
#include <win_thread_error_mode.hpp>

#include <limits>
#include <optional>
#include <utility>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include "hash_pacer.hpp"

#include <bounded_file_hash.hpp>
#include <fs_walk_posix.hpp>

#include <algorithm>
#include <cerrno>
#include <limits>
#include <optional>
#include <utility>

#include <unistd.h>
#if defined(__APPLE__)
#include "mac_file_tag.hpp" // the tag attribute calls: this file is the one includer under agents/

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

// One page, stamp and hash in flight PER VOLUME, so a read that never returns holds its own volume's slot
// and no other's. `hash` is held by hash_walk_file around the whole call; `handle_hash` is the slot of the
// handle hash the call makes inside it (Windows), a second slot of its own, because the inner call would find
// the outer one held by its own caller. The slots are never destroyed. Past kMaxVolumeSlots distinct
// (kind, root) pairs the later roots share one slot per kind.
enum class Kind : unsigned { page, stamp, hash, handle_hash };

// ADR-3008 D6 states how many roots fit before slots are shared: a root holds a slot for each of the reads below.
#if defined(_WIN32)
inline constexpr std::size_t kReadsPerRoot = 4; // page, stamp, hash and the handle hash inside it
inline constexpr std::size_t kRootsBeforeSharing = 96;
#else
inline constexpr std::size_t kReadsPerRoot = 3; // page, stamp and hash
inline constexpr std::size_t kRootsBeforeSharing = 128;
#endif
static_assert(detail::kMaxVolumeSlots == kReadsPerRoot * kRootsBeforeSharing);

/// nullptr when the slot could not be made (the caller's read is then Rejected).
[[nodiscard]] SingleFlightSlot* volume_slot(Kind kind, const std::string& walk_root) noexcept {
    // Never destroyed: an abandoned worker can return after the process has begun to exit.
    const auto table = bounded_run::contained_setup([] {
        static auto* const slots = new detail::VolumeSlots{detail::kMaxVolumeSlots};
        return slots;
    });
    return table ? (*table)->get(static_cast<unsigned>(kind), walk_root) : nullptr;
}

SingleFlightSlot& g_space_slot = bounded_run::new_slot();
SingleFlightSlot& g_tag_key_slot = bounded_run::new_slot();
#if !defined(_WIN32)
SingleFlightSlot& g_mounts_slot = bounded_run::new_slot();
#endif

std::atomic<void (*)()> g_test_hook{nullptr};
std::atomic<void (*)()> g_test_file_read{nullptr};
std::atomic<void (*)(detail::WalkTagPhase)> g_test_tag_hook{nullptr};
std::atomic<bool> g_test_dataless_failure{false};
std::atomic<bool> g_test_dataless_file{false};

/// One read on a worker that holds the walk's thread scope. `fn` owns everything it touches.
template <typename Result, typename Fn>
Result bounded(SingleFlightSlot& slot, std::chrono::milliseconds deadline,
               const std::shared_ptr<std::atomic<bool>>& cancel, Fn fn) {
    auto flight = ::yuzu::agent::detail::bounded_single_flight(
        slot, deadline, SlotWait::within_deadline,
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
    return (st.st_flags & SF_DATALESS) != 0 || g_test_dataless_file.load();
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
        return dataless_off_.engaged() && !g_test_dataless_failure.load();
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
    fsw::PosixFsOptions options;
    options.judge_listed_fs = true; // a network mount attached after the plan is not read
    const fsw::PosixFs posix{volume.prune, {}, std::move(options)};
    out.list = posix.list_page(dir, floor, cap,
                               [cancel] { return cancel != nullptr && cancel->load(std::memory_order_acquire); });
    // A pruned mount point is typed network_mount from its path alone and is dropped here: the plan's rows
    // are the one record of it, so the walk neither reports nor enters it.
    std::erase_if(out.list.entries,
                  [](const fsw::DirEntry& e) { return e.type == fsw::DirEntry::Type::network_mount; });
    return out;
}

#if defined(__APPLE__)
/// The lead the tag attribute of the open file gives, for the stamp `held` this call took from the same descriptor.
/// The attribute read makes one call and one more stamp, and the lead is the rule of walk_tag.hpp over the read, the
/// held stamp exactly as the OS reported it, and the binding with the volume's UUID in place of the device number.
/// A volume that takes no tag call (not APFS, no identity) makes none and answers `none`. Never throws.
[[nodiscard]] WalkTagLead mac_lead_of(const TagKey& key, int fd, const fsr::FileStamp& held) noexcept {
    mac_tag::FdTagOps ops{fd};
    const mac_tag::MacTagVolume volume = ops.volume();
    const WalkTagKind refused = mac_tag::mac_tag_refusal_of(volume, false);
    if (refused == WalkTagKind::unsupported)
        return {WalkTagKind::none, {}};
    if (refused != WalkTagKind::none)
        return {WalkTagKind::failed, {}};
    return walk_tag_lead_of(mac_tag::read_tag(ops), held, tag_binding_of(held, volume.id), key);
}
#endif

/// Read from the descriptor of the leaf's own open. Not opened (a link, a FIFO, a device node, gone, refused),
/// or on a network, FUSE or pseudo filesystem, is unreadable; a dataless file (macOS) is a placeholder.
WalkStampRead stamp_os(const WalkVolume& volume, const std::string& dir, const std::string& name) {
    const fsw::PosixFs posix{volume.prune};
    std::optional<fsr::FileStamp> stamp;
    bool dataless = false;
    WalkTagLead lead; // macOS: what the file's tag attribute gave, read on this descriptor
    lead.kind = WalkTagKind::none;
    const fsw::MatchFacts facts = posix.match_facts(dir, name, [&](int fd, const struct stat& st) {
        int fs_err = 0; // a share mounted on the directory since it was listed is judged on the opened file
        if (yuzu::shared::local_path::posix_fd_refusal(fd, fs_err) != yuzu::shared::local_path::Refusal::none)
            return;
        stamp = fsw::content_stamp_with(fd, [&st](struct stat& out) {
            out = st;
            return 0;
        });
        dataless = is_dataless(st);
#if defined(__APPLE__)
        if (stamp && !dataless && volume.tag_key && volume.read_tags)
            lead = mac_lead_of(*volume.tag_key, fd, *stamp);
#endif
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
    out.tag = lead.kind;
    out.lead = std::move(lead.hex);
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

/// One paced pass over the open descriptor from its current offset to its end, inside `deadline`. `kind` is `ok`
/// (with `hex` and the stamp the descriptor has after the last read in `after`), `interrupted` (the stop flag was
/// seen), `timeout`, or `read_failure`.
WalkHashRead hash_pass(int fd, const yuzu::shared::file_search::GovernorLimits& pace, const std::atomic<bool>* cancel,
                       std::chrono::milliseconds deadline) {
    WalkHashRead out;
    bool stopped = false;
    const auto stopping = [cancel] { return cancel != nullptr && cancel->load(std::memory_order_acquire); };
    detail::HashPacer pacer{pace, deadline, cancel};
    const yuzu::shared::BoundedHash hashed = yuzu::shared::hash_stream_bounded(
        [&](unsigned char* buf, std::size_t len) -> long long {
            pacer.pace();
            if (stopping()) {
                stopped = true;
                return -1;
            }
            if (void (*hook)() = g_test_file_read.load(); hook != nullptr)
                hook();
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

#if defined(__APPLE__)
/// The tag leg of a hash that answered ok into `out`, on the descriptor the hash read (ADR-3019 D10): the shared
/// order of run_walk_tag_leg (walk_tag.hpp), with the attribute write of mac_file_tag.hpp and a second pass over
/// the same descriptor as its two calls. The binding is the file's stamp with the volume's UUID in place of the
/// device number, which names no volume on this system. The calls run inline on the worker that opened the
/// descriptor, as the stamp and read calls of this file do, under the per-volume slot and the call's outer wait.
/// The stop point of the one set is the smaller of the tag call's allowance and the outer wait's end `outer_end`:
/// it decides whether the set starts, and a set already entered is not recalled. No second pass starts once the
/// outer wait has ended. A volume that takes no tag call (not APFS, read-only, no identity) answers its kind
/// with no call. Never throws.
void mac_tag_leg(WalkHashRead& out, const TagKey& key, int fd, const yuzu::shared::file_search::GovernorLimits& pace,
                 const std::atomic<bool>* cancel, std::chrono::milliseconds deadline,
                 yuzu::shared::HashClock::time_point outer_end) noexcept {
    try {
        mac_tag::FdTagOps ops{fd};
        const mac_tag::MacTagVolume volume = ops.volume();
        if (const WalkTagKind refused = mac_tag::mac_tag_refusal_of(volume, true); refused != WalkTagKind::none) {
            out.tag = refused;
            return;
        }
        const auto stop_at = (std::min)(yuzu::shared::HashClock::now() + kWalkTagCallDeadline, outer_end);
        run_walk_tag_leg(
            out, key, tag_binding_of(out.after, volume.id), cancel,
            [](detail::WalkTagPhase phase) {
                if (const auto fn = g_test_tag_hook.load())
                    fn(phase);
            },
            [&](std::string_view tag) { return mac_tag::write_tag(ops, tag, out.after, cancel, stop_at); },
            [&]() {
                WalkTagConfirm again; // read_failure until a pass answers
                const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                    outer_end - yuzu::shared::HashClock::now());
                const auto allowance = walk_confirm_allowance(deadline, left);
                if (allowance <= std::chrono::milliseconds::zero()) {
                    again.kind = WalkHashKind::timeout; // the outer wait has ended: no hash starts
                    return again;
                }
                const auto before = ::lseek(fd, 0, SEEK_SET) == 0 ? ops.stamp() : std::nullopt;
                if (!before)
                    return again;
                const WalkHashRead pass = hash_pass(fd, pace, cancel, allowance);
                again.kind = pass.kind;
                if (pass.kind != WalkHashKind::ok)
                    return again;
                if (!(pass.after == *before)) {
                    again.kind = WalkHashKind::changed; // the file moved while the second pass read it
                    return again;
                }
                again.hex = pass.hex;
                again.stamp = pass.after;
                return again;
            });
    } catch (...) {
        out.tag = WalkTagKind::failed;
    }
}
#endif // __APPLE__

WalkHashRead hash_os(const WalkVolume& volume, const std::string& path,
                     const yuzu::shared::file_search::GovernorLimits& pace, const std::atomic<bool>* cancel,
                     std::chrono::milliseconds deadline, [[maybe_unused]] yuzu::shared::HashClock::time_point outer_end) {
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
    const WalkHashRead pass = hash_pass(fd, pace, cancel, deadline);
    out.kind = pass.kind;
    if (pass.kind == WalkHashKind::ok) {
        out.hex = pass.hex;
        out.after = pass.after;
#if defined(__APPLE__)
        if (volume.tag_key && out.before == out.after) // a file that moved under its own hash is tagged by no one
            mac_tag_leg(out, *volume.tag_key, fd, pace, cancel, deadline, outer_end);
#endif
    }
    return out;
}

#else

namespace wr = yuzu::shared::fs_walk::win_rules;
namespace cfs = yuzu::agent::confined_fs;

/// The thread environment of a walk or a hash. Declaration order is the order each part is set; the
/// destructor ends background mode first and the members then put back the rest.
class ThreadScope {
public:
    ThreadScope() = default;
    ~ThreadScope() {
        if (background_)
            (void)::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
    }
    ThreadScope(const ThreadScope&) = delete; // a copy would end the mode twice
    ThreadScope& operator=(const ThreadScope&) = delete;

private:
    yuzu::win::ThreadErrorModeGuard errors_{SEM_FAILCRITICALERRORS};
    bool background_{::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) != 0};
    yuzu::win::ScopedExposedPlaceholderView view_;
};

/// What an opened handle says about its entry.
enum class Judgement { file, recalled, link, other };

[[nodiscard]] Judgement judge(const cfs::OpenFileResult& opened) noexcept {
    if (wr::has_recall(opened.attributes))
        return Judgement::recalled;
    const wr::Listed now = wr::classify(opened.attributes, opened.reparse_tag);
    if (now.type == fsw::DirEntry::Type::file && !now.gap)
        return Judgement::file;
    return now.type == fsw::DirEntry::Type::link ? Judgement::link : Judgement::other;
}

/// The directory leg of one call. The drive class is asked before the volume root is opened.
[[nodiscard]] fsw::WinDirLeg leg_of(const WalkVolume& volume) {
    const char drive = fsw::drive_of_walk_path(volume.walk_root).value_or('\0');
    fsw::WinDirLegOptions options;
    options.reparse = cfs::ReparseDirs::allow_populated_cloud;
    options.fs_name = volume.fs_type;
    options.admit = [drive] { return drive != '\0' && fsw::live_drive_class(drive) == fsw::DriveClass::fixed; };
    return fsw::WinDirLeg{
        std::string{drive, ':', '\\'}, {},
        [drive](const std::string& dir) -> std::optional<std::vector<std::string>> {
            if (fsw::drive_of_walk_path(dir) != drive)
                return std::nullopt;
            return fsw::walk_components(dir);
        },
        std::move(options)};
}

WalkPageRead page_os(const WalkVolume& volume, const std::string& dir, const fsw::ListFloor& floor,
                     std::size_t cap, const std::atomic<bool>* cancel) {
    auto leg = leg_of(volume);
    WalkPageRead out;
    out.list = leg.list_page(dir, floor, cap,
                             [cancel] { return cancel != nullptr && cancel->load(std::memory_order_acquire); });
    return out;
}

/// What a refused attribute open of an entry says about it. The open asks for a non-directory, so the kernel
/// answers a directory (a junction or a directory symbolic link at a file's name included) with the same
/// access-denied error a refused right gets; the name is then opened as a directory under the refusing
/// policy, which separates the three: a reparse point is a link, a plain directory is not a regular file,
/// and a name that opens as neither is what the first open said.
enum class Refusal { other, access_denied, link, directory };

[[nodiscard]] Refusal refusal_of(HANDLE parent, const std::string& name, const cfs::FileIdentity& identity,
                                 const cfs::OpenFileResult& opened) {
    if (wr::list_error_of(opened.reason, static_cast<std::uint32_t>(opened.os_error), opened.reparse_tag) !=
        fsw::ListError::permission_denied)
        return Refusal::other;
    const cfs::OpenDirResult dir = cfs::open_dir_at(parent, name, identity, cfs::ReparseDirs::refuse);
    if (dir.reason == cfs::Reason::ReparseRejected)
        return Refusal::link;
    return dir.h.valid() ? Refusal::directory : Refusal::access_denied;
}

WalkStampRead stamp_os(const WalkVolume& volume, const std::string& dir, const std::string& name) {
    auto leg = leg_of(volume);
    WalkStampRead out;
    const auto held = leg.acquire(dir);
    if (held.failure)
        return out;
    const cfs::OpenFileResult opened = cfs::open_file_attributes_at(held.handle, name, leg.identity());
    if (!opened.h.valid()) {
        if (refusal_of(held.handle, name, leg.identity(), opened) == Refusal::link)
            out.kind = WalkStampKind::link;
        return out;
    }
    switch (judge(opened)) {
    case Judgement::file:
        break;
    case Judgement::recalled: // first seen on the opened handle: the listing did not say so
        out.kind = WalkStampKind::placeholder;
        return out;
    case Judgement::link:
        out.kind = WalkStampKind::link;
        return out;
    case Judgement::other:
        return out; // unreadable for this slice
    }
    if (const auto stamp = fsw::content_stamp(opened.h.get())) {
        out.kind = WalkStampKind::stamped;
        out.stamp = *stamp;
        if (volume.tag_key && volume.read_tags) {
            // The attribute read re-opens the duplicate of this attribute-only handle: no data right, no name.
            const win::FileEaResult read = win::read_tag_ea_bounded(opened.h.get(), win::kFileEaDeadline);
            WalkTagLead lead = walk_tag_lead_of(read, out.stamp, *volume.tag_key);
            out.tag = lead.kind;
            out.lead = std::move(lead.hex);
        }
    }
    return out;
}

} // namespace

/// What a bounded handle hash's answer means for the file's row.
WalkHashKind walk_hash_kind_of(const win::HandleHashResult& r) noexcept {
    using win::HandleHashOutcome;
    switch (r.status) {
    case BoundedStatus::Completed:
        break;
    case BoundedStatus::TimedOut:
        return WalkHashKind::timeout;
    case BoundedStatus::Busy:
    case BoundedStatus::Abandoned:
    case BoundedStatus::Rejected:
        return WalkHashKind::busy; // another hash is in flight or its worker has not returned: a later batch
    }
    switch (r.outcome) {
    case HandleHashOutcome::ok:
        return WalkHashKind::ok;
    case HandleHashOutcome::cancelled:
        return WalkHashKind::interrupted;
    case HandleHashOutcome::timeout:
        return WalkHashKind::timeout;
    case HandleHashOutcome::not_regular:
        return WalkHashKind::not_regular;
    case HandleHashOutcome::link:
        return WalkHashKind::link;
    case HandleHashOutcome::placeholder:
        return WalkHashKind::placeholder;
    case HandleHashOutcome::changed:
        return WalkHashKind::changed;
    case HandleHashOutcome::sharing_violation:
        return WalkHashKind::sharing_violation;
    case HandleHashOutcome::access_denied:
        return WalkHashKind::access_denied;
    case HandleHashOutcome::oversize: // no cap is asked for
    case HandleHashOutcome::read_failed:
    case HandleHashOutcome::reopen_failed:
    case HandleHashOutcome::unsupported:
    case HandleHashOutcome::unknown:
        break;
    }
    return WalkHashKind::read_failure;
}

namespace {

/// The tag leg of a hash that answered ok with `hashed`, on the same held handle (ADR-3019 D10): the shared
/// order of run_walk_tag_leg (walk_tag.hpp), with the Windows write and the handle hash as its two calls. The
/// binding is the file's own stamp, volume serial included.
void tag_leg(WalkHashRead& out, const TagKey& key, void* file, const win::HandleHashResult& hashed,
             SingleFlightSlot& handle_slot, const yuzu::shared::file_search::GovernorLimits& pace,
             const std::shared_ptr<std::atomic<bool>>& cancel, std::chrono::milliseconds deadline) noexcept {
    run_walk_tag_leg(
        out, key, tag_binding_of(hashed.stamp), cancel.get(),
        [](detail::WalkTagPhase phase) {
            if (const auto fn = g_test_tag_hook.load())
                fn(phase);
        },
        [&](std::string_view tag) {
            const win::FileEaResult wrote =
                win::write_tag_ea_bounded(file, tag, hashed.stamp, cancel, win::kFileEaDeadline);
            return WalkTagWrite{walk_tag_write_kind_of(wrote), wrote.stamp};
        },
        [&]() {
            const win::HandleHashResult again =
                win::hash_file_handle_bounded(handle_slot, file, (std::numeric_limits<std::uint64_t>::max)(), deadline,
                                              cancel, win::HashIoMode::background, pace);
            return WalkTagConfirm{walk_hash_kind_of(again), again.hex, again.stamp};
        });
}

/// The file at `path`, whose directory is a directory of the volume's drive.
WalkHashRead hash_os(const WalkVolume& volume, const std::string& path, SingleFlightSlot& handle_slot,
                     const yuzu::shared::file_search::GovernorLimits& pace,
                     const std::shared_ptr<std::atomic<bool>>& cancel, std::chrono::milliseconds deadline) {
    WalkHashRead out; // read_failure until something better is known
    const std::size_t slash = path.rfind('/');
    if (slash == std::string::npos || slash + 1 >= path.size())
        return out;
    const std::string dir = path.substr(0, slash == 2 ? 3 : slash); // "X:/f" is the root's entry
    auto leg = leg_of(volume);
    const auto held = leg.acquire(dir);
    if (held.failure) {
        if (held.failure->list == fsw::ListError::permission_denied)
            out.kind = WalkHashKind::access_denied;
        else if (held.failure->list == fsw::ListError::dataless)
            out.kind = WalkHashKind::placeholder;
        return out;
    }
    const cfs::OpenFileResult opened = cfs::open_file_attributes_at(held.handle, path.substr(slash + 1), leg.identity());
    if (!opened.h.valid()) {
        switch (refusal_of(held.handle, path.substr(slash + 1), leg.identity(), opened)) {
        case Refusal::access_denied:
            out.kind = WalkHashKind::access_denied;
            break;
        case Refusal::link:
            out.kind = WalkHashKind::link;
            break;
        case Refusal::directory:
            out.kind = WalkHashKind::not_regular;
            break;
        case Refusal::other:
            break;
        }
        return out;
    }
    switch (judge(opened)) {
    case Judgement::file:
        break;
    case Judgement::recalled: // no hash call is made for a placeholder
        out.kind = WalkHashKind::placeholder;
        return out;
    case Judgement::link:
        out.kind = WalkHashKind::link;
        return out;
    case Judgement::other:
        out.kind = WalkHashKind::not_regular;
        return out;
    }
    const win::HandleHashResult hashed = win::hash_file_handle_bounded(
        handle_slot, opened.h.get(), (std::numeric_limits<std::uint64_t>::max)(), deadline, cancel,
        win::HashIoMode::background, pace);
    out.kind = walk_hash_kind_of(hashed);
    if (out.kind != WalkHashKind::ok)
        return out;
    out.hex = hashed.hex;
    out.before = hashed.stamp; // the call proved the stamp equal before the first read and after the last
    out.after = hashed.stamp;
    if (volume.tag_key)
        tag_leg(out, *volume.tag_key, opened.h.get(), hashed, handle_slot, pace, cancel, deadline);
    return out;
}

#endif // !_WIN32

} // namespace

std::shared_ptr<void> walk_thread_scope() {
    auto scope = std::make_shared<ThreadScope>();
#if !defined(_WIN32)
    if (!scope->safe())
        return nullptr;
#endif
    return scope;
}


namespace detail {

void set_walk_read_hook_for_test(void (*hook)()) noexcept { g_test_hook.store(hook); }
void set_walk_tag_hook_for_test(void (*hook)(WalkTagPhase)) noexcept { g_test_tag_hook.store(hook); }
void set_walk_file_read_hook_for_test(void (*hook)()) noexcept {
    g_test_file_read.store(hook);
#if defined(_WIN32)
    win::set_handle_hash_read_hook_for_test(hook); // the Windows hash reads through the handle hash
#endif
}
void set_walk_dataless_failure_for_test(bool fail) noexcept { g_test_dataless_failure.store(fail); }
void set_walk_dataless_file_for_test(bool dataless) noexcept { g_test_dataless_file.store(dataless); }

} // namespace detail

// The driver is instantiated here so every byte the detached threads run is agent-core text.

FreeSpaceRead read_free_space(const std::filesystem::path& dir, std::shared_ptr<std::atomic<bool>> cancel,
                              std::chrono::milliseconds deadline) {
    return bounded<FreeSpaceRead>(g_space_slot, deadline, cancel, [dir = dir] {
        FreeSpaceRead out;
        std::error_code ec;
        const auto info = std::filesystem::space(dir, ec);
        if (!ec)
            out.bytes = static_cast<std::int64_t>(info.available);
        return out;
    });
}

WalkTagKeyRead open_walk_tag_key(const std::filesystem::path& data_dir, std::shared_ptr<std::atomic<bool>> cancel,
                                 std::chrono::milliseconds deadline) {
    return bounded<WalkTagKeyRead>(g_tag_key_slot, deadline, cancel, [dir = data_dir] {
        WalkTagKeyRead out;
#if defined(_WIN32) || defined(__APPLE__)
        auto opened = TagKey::open_or_create(dir);
        out.key_status = opened.status;
        out.reason = opened.reason;
        if (opened.key)
            out.key = std::make_shared<const TagKey>(std::move(*opened.key));
#else
        (void)dir; // Linux keeps no key: no file is named, opened or made
        out.key_status = TagKeyStatus::unsupported;
        out.reason = TagKeyReason::none;
#endif
        return out;
    });
}

#if !defined(_WIN32)
WalkMountsRead read_walk_mounts(std::shared_ptr<std::atomic<bool>> cancel, std::chrono::milliseconds deadline) {
    return bounded<WalkMountsRead>(g_mounts_slot, deadline, cancel, [] {
        WalkMountsRead out;
        out.table = fsw::read_mount_table(fsw::MountKeep{});
        return out;
    });
}
#endif

WalkPageRead read_walk_page(const WalkVolume& volume, const std::string& dir, const fsw::ListFloor& floor,
                            std::size_t cap, std::shared_ptr<std::atomic<bool>> cancel,
                            std::chrono::milliseconds deadline) {
    SingleFlightSlot* const slot = volume_slot(Kind::page, volume.walk_root);
    if (slot == nullptr)
        return {};
    return bounded<WalkPageRead>(*slot, deadline, cancel, [volume = volume, dir = dir, floor = floor, cap, cancel = cancel] {
        return page_os(volume, dir, floor, cap, cancel.get());
    });
}

WalkStampRead read_walk_stamp(const WalkVolume& volume, const std::string& dir, const std::string& name,
                              std::shared_ptr<std::atomic<bool>> cancel, std::chrono::milliseconds deadline) {
    SingleFlightSlot* const slot = volume_slot(Kind::stamp, volume.walk_root);
    if (slot == nullptr)
        return {};
#if defined(_WIN32) || defined(__APPLE__)
    const bool reads_tag = volume.tag_key && volume.read_tags; // a stamp that also reads the tag waits for that call too
#else
    const bool reads_tag = false; // no tag is read on this build
#endif
    return bounded<WalkStampRead>(*slot, walk_stamp_wait(deadline, reads_tag), cancel,
                                  [volume = volume, dir = dir, name = name] { return stamp_os(volume, dir, name); });
}

WalkHashRead hash_walk_file(const WalkVolume& volume, const std::string& path,
                            const yuzu::shared::file_search::GovernorLimits& pace,
                            std::shared_ptr<std::atomic<bool>> cancel,
                            std::chrono::milliseconds deadline) {
    SingleFlightSlot* const slot = volume_slot(Kind::hash, volume.walk_root);
    if (slot == nullptr)
        return {};
#if defined(_WIN32)
    SingleFlightSlot* const handle_slot = volume_slot(Kind::handle_hash, volume.walk_root);
    if (handle_slot == nullptr)
        return {};
    // With a key the call also writes a tag and may hash a second time: both are inside the wait.
    return bounded<WalkHashRead>(*slot, walk_hash_wait(deadline, volume.tag_key != nullptr), cancel,
                                 [volume = volume, path = path, pace = pace, cancel = cancel, deadline, handle_slot] {
                                     return hash_os(volume, path, *handle_slot, pace, cancel, deadline);
                                 });
#else
#if defined(__APPLE__)
    const bool has_key = volume.tag_key != nullptr; // with a key the call also writes a tag and may hash a second time
#else
    const bool has_key = false; // no tag call is made on this build
#endif
    // The outer wait's end, taken before the driver call: the worker starts no second pass past it.
    const auto outer_end = yuzu::shared::HashClock::now() + walk_hash_wait(deadline, has_key);
    return bounded<WalkHashRead>(*slot, walk_hash_wait(deadline, has_key), cancel,
                                 [volume = volume, path = path, pace = pace, cancel = cancel, deadline, outer_end] {
                                     return hash_os(volume, path, pace, cancel.get(), deadline, outer_end);
                                 });
#endif
}

} // namespace yuzu::agent
