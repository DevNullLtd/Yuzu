// binary_version_read.cpp -- bounded read of the version and product an executable declares. See
// yuzu/agent/binary_version_read.hpp for why this lives in agent-core and for the open rules.

#include <yuzu/agent/binary_version_read.hpp>

#include "win_bounded_run.hpp"

#include <yuzu/agent/confined_fs_rules.hpp>

#include <binary_version.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <yuzu/agent/confined_fs.hpp>

#include <win_placeholder_view.hpp>
#include <win_str.hpp>
#include <win_thread_error_mode.hpp>

#include <filesystem>
#else
#include <linux_thread_caps.hpp>
#include <macos_dataless_off.hpp>
#include <posix_secure_read.hpp>

#include <cerrno>

#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#endif

namespace yuzu::agent {

namespace {

namespace bv = yuzu::shared::binary_version;
using Clock = std::chrono::steady_clock;

// Process-wide: one read in flight. Never destroyed, so an abandoned worker's release is safe.
SingleFlightSlot& g_slot = win::detail::new_slot();

/// Deepest path a request may name, the leaf included. Every component passes confined_fs::is_invalid_component.
constexpr std::size_t kMaxComponents = 128;

[[nodiscard]] bv::BinaryVersionFacts outcome_only(bv::Outcome o) {
    bv::BinaryVersionFacts f;
    f.outcome = o;
    return f;
}

/// What the worker thread sets up before it opens anything, and keeps for the whole read. Linux's idle I/O
/// class dies with the thread; its capability bit is dropped from the effective set here (whatever the caller's
/// thread held, so no byte is read or parsed with it), raised around the opens only (open_posix) and checked
/// clear again before the first read (read_os). On macOS the dataless guard must have taken (ok()).
class ReaderEnvironment {
public:
    ReaderEnvironment() noexcept {
#if defined(__linux__)
        (void)yuzu::shared::thread_caps::drop_effective(yuzu::shared::thread_caps::kCapDacReadSearch);
        // IOPRIO_WHO_PROCESS with who 0 is the calling thread; class IDLE (3) in the class bits.
        (void)::syscall(SYS_ioprio_set, 1, 0, 3 << 13);
#elif defined(__APPLE__)
        (void)::setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, IOPOL_THROTTLE);
#elif defined(_WIN32)
        background_ = ::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN) != 0;
#endif
    }
    ~ReaderEnvironment() {
#if defined(_WIN32)
        if (background_)
            (void)::SetThreadPriority(::GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
#endif
    }
    ReaderEnvironment(const ReaderEnvironment&) = delete;
    ReaderEnvironment& operator=(const ReaderEnvironment&) = delete;

    /// false when the environment is not safe to open in: macOS could not turn dataless materialisation off, so an
    /// open or read of a dataless file could download it.
    [[nodiscard]] bool ok() const noexcept {
#if defined(__APPLE__)
        return dataless_off_.ok();
#else
        return true;
#endif
    }

private:
#if defined(__APPLE__)
    yuzu::shared::DatalessMaterializationOff dataless_off_;
#elif defined(_WIN32)
    yuzu::win::ThreadErrorModeGuard errors_{SEM_FAILCRITICALERRORS};
    bool background_{false};
    yuzu::win::ScopedExposedPlaceholderView view_;
#endif
};

#ifndef _WIN32

// ---- POSIX ----

/// The components of an absolute path, or nothing when the request does not meet the rules.
[[nodiscard]] std::optional<std::vector<std::string>> split_path(const std::string& path) {
    if (path.size() < 2 || path.front() != '/' || path.back() == '/' || path.find('\0') != std::string::npos)
        return std::nullopt;
    std::vector<std::string> parts;
    for (std::size_t at = 1; at <= path.size();) {
        const std::size_t slash = std::min(path.find('/', at), path.size());
        std::string part = path.substr(at, slash - at);
        if (confined_fs::is_invalid_component(part, false) || parts.size() == kMaxComponents)
            return std::nullopt;
        parts.push_back(std::move(part));
        at = slash + 1;
    }
    return parts;
}

[[nodiscard]] bv::Outcome outcome_of_errno(int e) noexcept {
    switch (e) {
    case ENOENT:
        return bv::Outcome::absent;
    case EACCES:
    case EPERM:
        return bv::Outcome::denied;
    case ELOOP: // a link (leaf or ancestor)
    case ENOTDIR:
        return bv::Outcome::not_regular;
#if defined(__APPLE__)
    case EDEADLK: // a dataless file, with materialisation off
        return bv::Outcome::placeholder;
#endif
    default:
        return bv::Outcome::unreadable;
    }
}

struct Opened {
    yuzu::shared::ScopedFile file;
    bv::Outcome refused{bv::Outcome::ok}; // not ok: the open failed with this answer
};

/// Walks from "/" one no-follow directory open per component, then opens the leaf (O_NONBLOCK, regular files
/// only). The capability that lets the agent open other accounts' files is raised around THIS function only.
[[nodiscard]] Opened open_posix(const std::vector<std::string>& parts) {
#if defined(__linux__)
    const yuzu::shared::thread_caps::ScopedCapRaise raise;
#endif
    Opened out;
    yuzu::shared::DirOpen dir = yuzu::shared::open_dir_no_follow("/");
    if (!dir.opened()) {
        out.refused = outcome_of_errno(dir.err);
        return out;
    }
    for (std::size_t i = 0; i + 1 < parts.size(); ++i) {
        yuzu::shared::DirOpen next = yuzu::shared::open_dir_no_follow_at(dir.dir.fd(), parts[i].c_str());
        if (!next.opened()) {
            out.refused = outcome_of_errno(next.err);
            return out;
        }
        dir = std::move(next);
    }
    yuzu::shared::FileOpen leaf = yuzu::shared::open_file_no_follow_at(dir.dir.fd(), parts.back().c_str());
    if (!leaf.opened()) {
        out.refused = leaf.error == yuzu::shared::ReadError::io ? outcome_of_errno(leaf.err)
                                                                : bv::Outcome::not_regular;
        return out;
    }
    out.file = std::move(leaf.file);
    return out;
}

[[nodiscard]] bool same_stamp(const struct stat& a, const struct stat& b) noexcept {
    const timespec ta = yuzu::shared::mtime_of(a);
    const timespec tb = yuzu::shared::mtime_of(b);
    return a.st_size == b.st_size && ta.tv_sec == tb.tv_sec && ta.tv_nsec == tb.tv_nsec;
}

/// pread of exactly `len` bytes at `offset`, fewer only at end of file; nullopt on an error or once `until` passed.
[[nodiscard]] std::optional<std::string> pread_range(int fd, Clock::time_point until, std::uint64_t offset,
                                                      std::size_t len) {
    std::string buf(len, '\0');
    std::size_t got = 0;
    while (got < len) {
        if (Clock::now() >= until)
            return std::nullopt;
        const ssize_t n = ::pread(fd, buf.data() + got, len - got, static_cast<off_t>(offset + got));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return std::nullopt;
        }
        if (n == 0)
            break;
        got += static_cast<std::size_t>(n);
    }
    buf.resize(got);
    return buf;
}

[[nodiscard]] bv::BinaryVersionFacts read_os(const BinaryVersionRequest& req, Clock::time_point until) {
    const auto parts = split_path(req.path);
    if (!parts)
        return outcome_only(bv::Outcome::absent);
    Opened opened = open_posix(*parts);
    if (opened.refused != bv::Outcome::ok)
        return outcome_only(opened.refused);
#if defined(__linux__)
    // The start drop and the drop after the opens are unchecked (capget and capset can fail): read the set once
    // here, so no byte is read or parsed on a thread that still holds the bit.
    if (!yuzu::shared::thread_caps::effective_lacks(yuzu::shared::thread_caps::kCapDacReadSearch))
        return outcome_only(bv::Outcome::unreadable);
#endif
    const int fd = opened.file.fd();
    struct stat before {};
    if (::fstat(fd, &before) != 0)
        return outcome_only(bv::Outcome::unreadable);
    // An expected value of 0 is "unknown" (the listing could not say): only a known one is compared. The device
    // is widened the way the listing widens it (macOS's dev_t is signed: never sign-extended).
    const auto device = static_cast<std::uint64_t>(
        static_cast<std::make_unsigned_t<decltype(before.st_dev)>>(before.st_dev));
    if ((req.expected_dev != 0 && device != req.expected_dev) ||
        (req.expected_id != 0 && static_cast<std::uint64_t>(before.st_ino) != req.expected_id))
        return outcome_only(bv::Outcome::changed);

    const yuzu::shared::binary_header::Source src{
        [fd, until](std::uint64_t offset, std::size_t len) { return pread_range(fd, until, offset, len); },
        static_cast<std::uint64_t>(before.st_size)};
    return bv::extract_if_unchanged(src, [fd, &before] {
        struct stat after {};
        return ::fstat(fd, &after) == 0 && same_stamp(before, after);
    });
}

#else

// ---- Windows ----

namespace cfs = yuzu::agent::confined_fs;

constexpr std::uint32_t kErrorFileNotFound = 2;
constexpr std::uint32_t kErrorPathNotFound = 3;
constexpr std::uint32_t kErrorAccessDenied = 5;
constexpr std::uint32_t kErrorDirectory = 267;
constexpr std::uint32_t kErrorCloudProviderNotRunning = 362;

[[nodiscard]] bool is_hex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/// Exactly `C:\` (a letter) or `\\?\Volume{<36 characters of GUID>}\`.
[[nodiscard]] bool plain_root(std::string_view r) noexcept {
    if (r.size() == 3)
        return ((r[0] >= 'A' && r[0] <= 'Z') || (r[0] >= 'a' && r[0] <= 'z')) && r[1] == ':' && r[2] == '\\';
    constexpr std::string_view kPrefix = "\\\\?\\Volume{";
    if (r.size() != kPrefix.size() + 36 + 2 || !r.starts_with(kPrefix) || r[r.size() - 2] != '}' || r.back() != '\\')
        return false;
    return std::ranges::all_of(r.substr(kPrefix.size(), 36), [](char c) { return is_hex(c) || c == '-'; });
}

[[nodiscard]] bv::Outcome outcome_of(cfs::Reason reason, int os_error, std::uint32_t reparse_tag) noexcept {
    switch (reason) {
    case cfs::Reason::ReparseRejected:
        return cfs::is_cloud_reparse_tag(reparse_tag) ? bv::Outcome::placeholder : bv::Outcome::not_regular;
    case cfs::Reason::DeviceBoundary:
        return bv::Outcome::changed;
    case cfs::Reason::InvalidName:
        return bv::Outcome::absent;
    case cfs::Reason::OsError:
        switch (static_cast<std::uint32_t>(os_error)) {
        case kErrorFileNotFound:
        case kErrorPathNotFound:
            return bv::Outcome::absent;
        case kErrorAccessDenied:
            return bv::Outcome::denied;
        case kErrorDirectory:
            return bv::Outcome::not_regular;
        case kErrorCloudProviderNotRunning:
            return bv::Outcome::placeholder;
        default:
            return bv::Outcome::unreadable;
        }
    default:
        return bv::Outcome::unreadable;
    }
}

/// What a handle that is not a clean regular file says, in the facts' own words; ok when it is clean.
[[nodiscard]] bv::Outcome judge_attributes(std::uint32_t attributes) noexcept {
    if ((attributes & (cfs::kAttrDirectory | cfs::kAttrReparsePoint)) != 0)
        return bv::Outcome::not_regular;
    if ((attributes & cfs::kAttrRecallOrOffline) != 0)
        return bv::Outcome::placeholder;
    return bv::Outcome::ok;
}

struct Stamp {
    std::uint64_t size{0};
    std::uint64_t last_write{0};
    bool operator==(const Stamp&) const = default;
};

[[nodiscard]] std::optional<Stamp> stamp_of(HANDLE h) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (::GetFileInformationByHandle(h, &info) == 0)
        return std::nullopt;
    return Stamp{(static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow,
                 (static_cast<std::uint64_t>(info.ftLastWriteTime.dwHighDateTime) << 32) |
                     info.ftLastWriteTime.dwLowDateTime};
}

/// ReadFile of exactly `len` bytes at `offset`, fewer only at end of file (the OVERLAPPED offset as
/// component_fs_win.cpp does); nullopt on an error or once `until` passed.
[[nodiscard]] std::optional<std::string> read_range(HANDLE h, Clock::time_point until, std::uint64_t offset,
                                                     std::size_t len) {
    std::string buf(len, '\0');
    std::size_t got = 0;
    while (got < len) {
        if (Clock::now() >= until)
            return std::nullopt;
        const std::uint64_t at = offset + got;
        OVERLAPPED where{};
        where.Offset = static_cast<DWORD>(at & 0xFFFFFFFFu);
        where.OffsetHigh = static_cast<DWORD>(at >> 32);
        DWORD n = 0;
        if (::ReadFile(h, buf.data() + got, static_cast<DWORD>(std::min<std::size_t>(len - got, 1u << 20)), &n,
                       &where) == 0) {
            if (::GetLastError() == ERROR_HANDLE_EOF)
                break;
            return std::nullopt;
        }
        if (n == 0)
            break;
        got += n;
    }
    buf.resize(got);
    return buf;
}

[[nodiscard]] bv::BinaryVersionFacts read_os(const BinaryVersionRequest& req, Clock::time_point until) {
    if (!plain_root(req.volume_root) || req.components.size() >= kMaxComponents ||
        cfs::is_invalid_component(req.leaf, true) ||
        std::ranges::any_of(req.components,
                            [](const std::string& c) { return cfs::is_invalid_component(c, true); }))
        return outcome_only(bv::Outcome::absent);

    // The volume root, then every directory parent-handle-relative with the populated-cloud policy: a hop that
    // carries a recall or offline bit is a placeholder and is closed unread.
    cfs::OpenRootResult root = cfs::open_root(std::filesystem::path(yuzu::win::to_wide(req.volume_root)));
    if (!root.root)
        return outcome_only(outcome_of(root.reason, root.os_error, 0));
    const cfs::FileIdentity volume = root.root->identity();
    HANDLE parent = root.root->h_.get();
    cfs::WinHandle held; // the hop just opened; the previous hop closes when it is replaced
    for (const std::string& hop : req.components) {
        cfs::OpenDirResult dir = cfs::open_dir_at(parent, hop, volume, cfs::ReparseDirs::allow_populated_cloud);
        if (dir.reason != cfs::Reason::None)
            return outcome_only(outcome_of(dir.reason, dir.os_error, dir.reparse_tag));
        if ((dir.attributes & cfs::kAttrRecallOrOffline) != 0)
            return outcome_only(bv::Outcome::placeholder);
        held = std::move(dir.h);
        parent = held.get();
    }

    // The leaf, judged from a handle with NO data right before any data-right open exists.
    cfs::OpenFileResult judged = cfs::open_file_attributes_at(parent, req.leaf, volume);
    if (!judged.h.valid())
        return outcome_only(outcome_of(judged.reason, judged.os_error, 0));
    if (const bv::Outcome bad = judge_attributes(judged.attributes); bad != bv::Outcome::ok)
        return outcome_only(bad);
    const auto first = cfs::capture_identity(judged.h.get());
    if (!first || (req.expected_id != 0 && first->file_index != req.expected_id))
        return outcome_only(first ? bv::Outcome::changed : bv::Outcome::unreadable);

    // The one data open. Its handle must be the same object and still clean before its first read.
    cfs::OpenFileResult data = cfs::open_file_read_at(parent, req.leaf, volume);
    if (!data.h.valid())
        return outcome_only(outcome_of(data.reason, data.os_error, 0));
    if (const bv::Outcome bad = judge_attributes(data.attributes); bad != bv::Outcome::ok)
        return outcome_only(bad);
    const auto second = cfs::capture_identity(data.h.get());
    if (!second || !(*second == *first))
        return outcome_only(bv::Outcome::changed);
    const auto before = stamp_of(data.h.get());
    if (!before)
        return outcome_only(bv::Outcome::unreadable);

    const HANDLE file = data.h.get();
    const yuzu::shared::binary_header::Source src{
        [file, until](std::uint64_t offset, std::size_t len) { return read_range(file, until, offset, len); },
        before->size};
    return bv::extract_if_unchanged(src, [file, &before] { return stamp_of(file) == before; });
}

#endif

/// The worker's whole job: its own thread environment, then the open and the parse. Never throws.
[[nodiscard]] bv::BinaryVersionFacts read_in_environment(const BinaryVersionRequest& req, Clock::time_point until) noexcept {
    try {
        const ReaderEnvironment environment;
        if (!environment.ok())
            return outcome_only(bv::Outcome::unreadable);
        return read_os(req, until);
    } catch (...) {
        return outcome_only(bv::Outcome::unreadable);
    }
}

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

BinaryVersionRead read_binary_version(const BinaryVersionRequest& request, std::chrono::milliseconds deadline) {
    const auto until = Clock::now() + deadline; // the worker's own clock: the wait for the slot spends it too
    return win::detail::run_bounded_read<BinaryVersionRead>(
        g_slot, deadline, "binary_version", [req = request, until] {
            BinaryVersionRead out;
            out.facts = read_in_environment(req, until);
            return out;
        });
}

BinaryVersionRead read_binary_version_for_test(
    const BinaryVersionRequest& request, std::chrono::milliseconds deadline,
    const std::function<yuzu::shared::binary_version::BinaryVersionFacts(const BinaryVersionRequest&)>& reader) {
    // An init-capture, so the copy the worker owns is not const (the lambda stays nothrow movable).
    return win::detail::run_bounded_read<BinaryVersionRead>(
        g_slot, deadline, "binary_version", [owned = reader, req = request] {
            BinaryVersionRead out;
            out.facts = owned(req);
            return out;
        });
}

} // namespace yuzu::agent
