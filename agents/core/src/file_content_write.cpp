/**
 * file_content_write.cpp -- write_file_content() (yuzu/agent/file_content_write.hpp): the bounded shell, with its
 * own single-flight slot, around one write. The worker runs entirely on the agent-core thread: it owns the
 * request and every descriptor or handle it opens, and returns copied data only.
 */

#include <yuzu/agent/file_content_write.hpp>

#include "win_bounded_run.hpp"

#include <spdlog/spdlog.h>

#if !defined(_WIN32)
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

#if defined(_WIN32)

[[nodiscard]] FileWrite write_os(const FileWriteRequest&, std::chrono::steady_clock::time_point) {
    return answer(WriteOutcome::unsupported);
}

#else

namespace fsw = yuzu::shared::fs_walk;
namespace lp = yuzu::shared::local_path;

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
[[nodiscard]] std::expected<yuzu::shared::ScopedFile, WriteOutcome>
hold_directory(const std::string& dir, const std::vector<std::string>& refused_mounts) {
    yuzu::shared::ScopedFile held;
    if (dir == "/") { // no component to follow, and the walker's open takes a leaf
        held = yuzu::shared::ScopedFile{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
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

[[nodiscard]] FileWrite write_os(const FileWriteRequest& q, std::chrono::steady_clock::time_point stop_at) {
    namespace sh = yuzu::shared;
    const bool temp = q.op == FileWriteOp::make_temp_file || q.op == FileWriteOp::make_temp_dir;
    std::string dir = q.path;
    std::string leaf;
#if defined(__APPLE__)
    // A dataless file or directory then fails (EDEADLK) instead of downloading.
    const sh::DatalessMaterializationOff guard;
    if (!guard.engaged())
        return answer(WriteOutcome::io);
#endif
    if (temp && dir.empty()) { // resolved, since no link is followed below
        std::error_code ec;
        const auto system_temp = std::filesystem::canonical(std::filesystem::temp_directory_path(ec), ec);
        if (ec)
            return answer(WriteOutcome::io);
        dir = system_temp.string();
    }
    // The whole target is judged against the refused mounts before anything is opened (the walker's rule).
    const std::string spelled = lp::posix_spelling(temp ? dir : q.path, {}, /*resolve_dotdot=*/false);
    if (spelled.empty())
        return answer(WriteOutcome::invalid);
    if (lp::posix_under_mount(fsw::posix_detail::judged_spelling(spelled),
                              fsw::posix_detail::judged_mounts(q.refused_mounts)))
        return answer(WriteOutcome::mount_refused);
    if (!temp) {
        const std::size_t slash = q.path.rfind('/'); // present: the spelling is absolute
        leaf = q.path.substr(slash + 1);
        dir = q.path.substr(0, slash);
        while (dir.size() > 1 && dir.back() == '/')
            dir.pop_back();
        if (dir.empty())
            dir = "/";
    }
    const auto held = hold_directory(dir, q.refused_mounts);
    if (!held)
        return answer(held.error());

    const int parent = held->fd();
    const sh::HeldWriteOptions opts{
        .expect = q.expect, .create = q.create, .carry_mode = q.carry_mode, .stop_at = stop_at};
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
    if (!done.name.empty())
        out.created_path = (dir == "/" ? std::string{} : dir) + '/' + done.name;
    return out;
}

#endif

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
        spdlog::warn("file_write: no answer (deadline {} ms)", deadline.count());
    return out;
}

} // namespace yuzu::agent
