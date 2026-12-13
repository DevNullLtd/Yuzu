/**
 * file_content_read.cpp -- read_file_content_chunk() (yuzu/agent/file_content_read.hpp): the bounded shell, with
 * its own single-flight slot, around one open through the walker's legs and one stamped, ranged read. The worker
 * runs entirely on the agent-core thread: it owns copies of the path, the refused mounts and the request, owns
 * every descriptor or handle it opens, and returns copied bytes only.
 */

#include <yuzu/agent/file_content_read.hpp>

#include "win_bounded_run.hpp"

#include <fs_read.hpp>
#if defined(_WIN32)
#include <fs_walk_win.hpp>
#else
#include <fs_walk_posix.hpp>
#include <local_path_policy.hpp>
#endif
#if defined(__APPLE__)
#include <macos_dataless_off.hpp>
#endif

#include <algorithm>
#include <atomic>
#include <limits>
#include <utility>

namespace yuzu::agent {

namespace {

namespace fr = yuzu::shared::fs_read;
namespace fsw = yuzu::shared::fs_walk;

// Process-wide: one chunk in flight.
SingleFlightSlot& g_content_slot = win::detail::new_slot();

std::atomic<detail::FileContentFn> g_test_content{nullptr};
std::atomic<bool> g_dataless_guard_failure{false};

[[nodiscard]] fr::Chunk refusal(fr::ReadStatus status) {
    fr::Chunk c;
    c.status = status;
    return c;
}

/// One chunk, read on the worker. `asked` is already bounded by the caller of this function.
/// `dataless_guard_failed`: macOS only, the worker's dataless guard could not be engaged (the caller holds it).
[[nodiscard]] fr::Chunk read_chunk_os([[maybe_unused]] const std::string& path,
                                      [[maybe_unused]] const std::vector<std::string>& refused_mounts,
                                      std::uint64_t offset, std::size_t asked,
                                      [[maybe_unused]] bool dataless_guard_failed) {
#if defined(_WIN32)
    auto opened = fsw::open_for_content(path, fsw::live_drive_class);
    if (!opened)
        return refusal(opened.error());
    const HANDLE h = opened->get();
    return fr::stamped_chunk([h] { return fsw::content_stamp(h); },
                             [&] { return fsw::read_range(offset, asked, fsw::read_file_once(h)); }, asked);
#else
#if defined(__APPLE__)
    if (dataless_guard_failed) // nothing is opened: a dataless file could be downloaded inside a read the deadline cannot interrupt
        return refusal(fr::ReadStatus::refused);
#endif
    auto opened = fsw::PosixFs{refused_mounts}.open_checked(path);
    if (!opened)
        return refusal(opened.error());
    const int fd = opened->file.fd();
    // The refused-mount list is a test of spelling. The filesystem the OPEN file lives on is judged too, before
    // any stamp or read: a network, FUSE or pseudo filesystem is refused whatever path text reached it.
    int fs_err = 0;
    if (const auto r = yuzu::shared::local_path::posix_fd_refusal(fd, fs_err);
        r != yuzu::shared::local_path::Refusal::none)
        return refusal(r == yuzu::shared::local_path::Refusal::unresolvable ? fr::ReadStatus::io
                                                                              : fr::ReadStatus::mount_refused);
    return fr::stamped_chunk([fd] { return fsw::content_stamp(fd); },
                             [&] { return fsw::pread_range(fd, offset, asked); }, asked);
#endif
}

} // namespace

namespace detail {

void set_file_content_for_test(FileContentFn fn, bool enable) noexcept {
    g_test_content.store(enable ? fn : nullptr);
}

void set_dataless_guard_failure_for_test(bool fail) noexcept {
    g_dataless_guard_failure.store(fail);
}

} // namespace detail

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

FileContentRead read_file_content_chunk(const std::string& path, const std::vector<std::string>& refused_mounts,
                                        std::uint64_t offset, std::size_t max_bytes,
                                        std::chrono::milliseconds deadline) {
    // By value only: after the caller returns, the worker touches nothing but its own copies and the slot.
    return win::detail::run_bounded_read<FileContentRead>(
        g_content_slot, deadline, "file_content",
        [file = path, mounts = refused_mounts, offset, max_bytes, fn = g_test_content.load(),
         guard_fails = g_dataless_guard_failure.load()]() {
            FileContentRead out;
            // The OS offset type must hold the offset with the request added, and a request must ask for
            // something: both are refused before any open.
            constexpr auto kMaxOffset = static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)());
            if (max_bytes == 0 || offset > kMaxOffset || max_bytes > kMaxOffset - offset) {
                out.chunk = refusal(fr::ReadStatus::invalid);
                return out;
            }
            const std::size_t asked = (std::min)(max_bytes, fr::kMaxChunkBytes);
#if defined(__APPLE__)
            // Held on this worker thread from before the open until after the read, whatever runs inside it (the
            // OS read, or a seam function): a dataless file then fails its open (EDEADLK) instead of downloading.
            const yuzu::shared::DatalessMaterializationOff guard;
            const bool guard_failed = !guard.engaged() || guard_fails;
#else
            static_cast<void>(guard_fails);
            constexpr bool guard_failed = false;
#endif
            out.chunk = fn ? fn(file, offset, asked) : read_chunk_os(file, mounts, offset, asked, guard_failed);
            return out;
        });
}

} // namespace yuzu::agent
