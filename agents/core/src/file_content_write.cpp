/**
 * file_content_write.cpp -- write_file_content() (yuzu/agent/file_content_write.hpp): the bounded shell, with its
 * own single-flight slot, around one write. The worker runs entirely on the agent-core thread: it owns the
 * request and every descriptor or handle it opens, and returns copied data only.
 */

#include <yuzu/agent/file_content_write.hpp>

#include "win_bounded_run.hpp"

#include <spdlog/spdlog.h>

#if defined(_WIN32)
#include <fs_walk_win.hpp> // the walker's directory open and content_stamp
#include <win_no_reparse_open.hpp>
#else
#include <fs_walk_posix.hpp>
#endif
#if defined(__APPLE__)
#include <macos_dataless_off.hpp>
#endif

#include <atomic>
#include <expected>
#include <filesystem>
#include <system_error>
#include <utility>

namespace yuzu::agent {

namespace {

// Process-wide: one write in flight.
SingleFlightSlot& g_write_slot = win::detail::new_slot();

std::atomic<detail::FileWriteFn> g_test_write{nullptr};
std::atomic<void (*)(std::chrono::steady_clock::time_point&)> g_test_setup{nullptr};

using yuzu::shared::WriteOutcome;

[[nodiscard]] FileWrite answer(WriteOutcome outcome) {
    FileWrite out;
    out.outcome = outcome;
    return out;
}

namespace fsw = yuzu::shared::fs_walk;

#if defined(_WIN32)

using Held = yuzu::win::NoReparseHandle;
[[nodiscard]] void* native(const Held& held) { return held.get(); }

/// A walk path the opener takes as written (no stream, `.`, `..` or trailing dot) on a local fixed disk, or the
/// outcome that refuses it. The drive class is the mount rule here.
[[nodiscard]] std::optional<WriteOutcome> refused_spelling(const std::string& walk, const FileWriteRequest&) {
    const auto wide = fsw::native_path_from_walk(walk);
    if (!fsw::is_drive_root_walk_path(walk) &&
        (!wide || !yuzu::win::drive_relative_name(fsw::win_detail::to_wstring(*wide))))
        return WriteOutcome::invalid;
    if (!fsw::volume_is_fixed(walk, fsw::live_drive_class))
        return WriteOutcome::mount_refused;
    return std::nullopt;
}

/// The directory a write happens in, held: opened relative to the volume root, no reparse point at any component.
[[nodiscard]] std::expected<Held, WriteOutcome> hold_directory(const std::string& dir,
                                                               const std::vector<std::string>&) {
    const fsw::DirOpen kind = fsw::dir_open_of(dir, fsw::live_drive_class);
    if (kind == fsw::DirOpen::refused)
        return std::unexpected(WriteOutcome::invalid);
    const bool root = kind == fsw::DirOpen::volume_root;
    auto opened = root ? yuzu::win::open_drive_root_no_reparse(static_cast<wchar_t>(dir[0]))
                       : yuzu::win::open_dir_no_reparse(
                             fsw::win_detail::to_wstring(*fsw::native_path_from_walk(dir)));
    if (opened.status == yuzu::win::NoReparseOpen::ok)
        return std::move(opened.file);
    if (opened.status == yuzu::win::NoReparseOpen::absent)
        return std::unexpected(WriteOutcome::not_found);
    if (opened.status == yuzu::win::NoReparseOpen::unsupported)
        return std::unexpected(WriteOutcome::unsupported);
    if (root)
        return std::unexpected(WriteOutcome::io);
    const auto status = static_cast<unsigned long>(opened.nt_status);
    if (status == 0) // opened, then refused by its attributes: the leaf is a reparse point
        return std::unexpected(WriteOutcome::link);
    if (status == 0xC0000103UL) // not a directory
        return std::unexpected(WriteOutcome::not_found);
    return std::unexpected(yuzu::shared::detail::outcome_of_status(opened.nt_status));
}

#else

namespace lp = yuzu::shared::local_path;

using Held = yuzu::shared::ScopedFile;
[[nodiscard]] int native(const Held& held) { return held.fd(); }

/// An absolute path on or under no refused mount, judged whole before anything is opened (the walker's rule), or
/// the outcome that refuses it.
[[nodiscard]] std::optional<WriteOutcome> refused_spelling(const std::string& walk, const FileWriteRequest& q) {
    const std::string spelled = lp::posix_spelling(walk, {}, /*resolve_dotdot=*/false);
    if (spelled.empty())
        return WriteOutcome::invalid;
    if (lp::posix_under_mount(fsw::posix_detail::judged_spelling(spelled),
                              fsw::posix_detail::judged_mounts(q.refused_mounts)))
        return WriteOutcome::mount_refused;
    return std::nullopt;
}

[[nodiscard]] WriteOutcome outcome_of(yuzu::shared::fs_read::ReadStatus status) {
    using yuzu::shared::fs_read::ReadStatus;
    switch (status) {
    case ReadStatus::mount_refused:
        return WriteOutcome::mount_refused;
    case ReadStatus::link:
        return WriteOutcome::link;
    case ReadStatus::not_found:
        return WriteOutcome::not_found;
    case ReadStatus::permission_denied:
        return WriteOutcome::permission_denied;
    case ReadStatus::invalid:
        return WriteOutcome::invalid;
    default:
        return WriteOutcome::io;
    }
}

/// The directory a write happens in, held: the walker's confinement (no link at any component, the refused
/// mounts and the pseudo filesystems), then checked on the descriptor to be a directory.
[[nodiscard]] std::expected<Held, WriteOutcome> hold_directory(const std::string& dir,
                                                               const std::vector<std::string>& refused_mounts) {
    Held held;
    if (dir == "/") { // no component to follow, and the walker's open takes a leaf
        held = Held{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
        if (!held.valid())
            return std::unexpected(WriteOutcome::io);
    } else {
        auto opened = fsw::PosixFs{refused_mounts}.open_checked_detail(dir, {.path_only = true,
                                                                            .refuse_pseudo_paths = true});
        if (!opened)
            return std::unexpected(outcome_of(opened.error().status));
        held = std::move(opened->file);
    }
    struct stat st {};
    if (::fstat(held.fd(), &st) != 0)
        return std::unexpected(WriteOutcome::io);
    if (!S_ISDIR(st.st_mode))
        return std::unexpected(WriteOutcome::not_found);
    return held;
}

#endif

/// The system's temporary directory in the walker's form, resolved since no link is followed below; empty on
/// failure.
[[nodiscard]] std::string system_temp_directory() {
    std::error_code ec;
    const auto resolved = std::filesystem::canonical(std::filesystem::temp_directory_path(ec), ec);
    if (ec)
        return {};
    const auto utf8 = resolved.generic_u8string();
    return {utf8.begin(), utf8.end()};
}

[[nodiscard]] FileWrite write_os(const FileWriteRequest& q, std::chrono::steady_clock::time_point stop_at) {
    namespace sh = yuzu::shared;
    const bool temp = q.op == FileWriteOp::make_temp_file || q.op == FileWriteOp::make_temp_dir;
#if defined(__APPLE__)
    // A dataless file or directory then fails (EDEADLK) instead of downloading.
    const sh::DatalessMaterializationOff guard;
    if (!guard.engaged())
        return answer(WriteOutcome::io);
#endif
#if defined(_WIN32)
    std::string dir = fsw::walk_path_from_native(q.path);
#else
    std::string dir = q.path;
#endif
    if (temp && dir.empty()) {
        dir = system_temp_directory();
        if (dir.empty())
            return answer(WriteOutcome::io);
    }
#if defined(_WIN32)
    if (temp && dir.size() == 2) // a drive root named without its slash
        dir += '/';
#endif
    if (const auto refused = refused_spelling(dir, q))
        return answer(*refused);
    std::string leaf;
    if (!temp) {
        const std::size_t slash = dir.rfind('/'); // present: the spelling is absolute
        leaf = dir.substr(slash + 1);
        dir.resize(slash);
        while (dir.size() > 1 && dir.back() == '/')
            dir.pop_back();
#if defined(_WIN32)
        if (dir.size() == 2) // the drive designator alone: the volume root
            dir += '/';
#else
        if (dir.empty())
            dir = "/";
#endif
    }
    const auto held = hold_directory(dir, q.refused_mounts);
    if (!held)
        return answer(held.error());

    const auto parent = native(*held);
    sh::HeldWriteOptions opts{
        .expect = q.expect, .create = q.create, .stop_at = stop_at};
#if defined(_WIN32)
    opts.stamp = &fsw::content_stamp;
#endif
    sh::HeldWrite done;
    switch (q.op) {
    case FileWriteOp::replace:
        done = sh::write_file_atomic_at(parent, leaf, q.bytes, opts);
        break;
    case FileWriteOp::create_exclusive:
        done = sh::create_file_exclusive_at(parent, leaf, q.bytes, opts);
        break;
    case FileWriteOp::append:
        done = sh::append_at(parent, leaf, q.bytes, q.newline, opts);
        break;
    case FileWriteOp::make_temp_file:
    case FileWriteOp::make_temp_dir:
        done = sh::make_temp_at(parent, q.prefix, q.suffix, q.op == FileWriteOp::make_temp_dir, q.keep, opts);
        break;
    }
    FileWrite out = answer(done.outcome);
    out.warnings = std::move(done.warning);
    out.bytes_written = done.bytes_written;
    out.size = done.size;
    if (!done.name.empty()) {
        out.created_path = dir;
        if (!out.created_path.ends_with('/'))
            out.created_path += '/';
        out.created_path += done.name;
    }
    return out;
}

} // namespace

namespace detail {

void set_file_write_for_test(FileWriteFn fn, bool enable) noexcept {
    g_test_write.store(enable ? fn : nullptr);
}

void set_file_write_setup_for_test(void (*setup)(std::chrono::steady_clock::time_point&)) noexcept {
    g_test_setup.store(setup);
}

} // namespace detail

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

FileWrite write_file_content(FileWriteRequest request, std::chrono::milliseconds deadline) {
    // On the calling thread, contained (ADR-3008 D2): a setup that throws is Rejected and starts no worker.
    auto worker = win::detail::contained_setup([&request, deadline] {
        auto stop_at = std::chrono::steady_clock::now() + deadline * 3 / 4;
        if (const auto hook = g_test_setup.load())
            hook(stop_at);
        // By value only: after the caller returns, the worker touches nothing but its own copies and the slot.
        return [q = std::move(request), stop_at, fn = g_test_write.load()] {
            return fn ? fn(q, stop_at) : write_os(q, stop_at);
        };
    });
    if (!worker)
        return {};
    auto flight = detail::bounded_single_flight(g_write_slot, deadline, SlotWait::none, std::move(*worker));
    FileWrite out = flight.value ? std::move(*flight.value) : FileWrite{};
    out.status = flight.status;
    if (flight.status == BoundedStatus::TimedOut) // never the path or the bytes
        spdlog::warn("file_write: no answer (deadline {} ms); no other write starts until this one returns, and if "
                     "it never does, restart the agent",
                     deadline.count());
    return out;
}

} // namespace yuzu::agent
