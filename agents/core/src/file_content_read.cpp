/**
 * file_content_read.cpp -- read_file_content_chunk() (yuzu/agent/file_content_read.hpp): the bounded shell, with
 * its own single-flight slot, around one open through the walker's legs and one stamped, ranged read. The worker
 * runs entirely on the agent-core thread: it owns copies of the path and the request, shares the prepared
 * refused-mount set (immutable, held by a shared_ptr), owns every descriptor or handle it opens, and returns copied
 * bytes only.
 */

#include <yuzu/agent/file_content_read.hpp>

#include "bounded_run.hpp"

#include <fs_read.hpp>
#if defined(_WIN32)
#include <fs_walk_win.hpp>
#else
#include <fs_walk_posix.hpp>
#endif
#if defined(__APPLE__)
#include <macos_dataless_off.hpp>
#endif

#include <algorithm>
#include <atomic>
#include <limits>
#include <utility>

namespace yuzu::agent {

/// What prepare_refused_mounts holds. Windows reads fixed local volumes only and keeps nothing.
class RefusedMounts {
public:
#if !defined(_WIN32)
    yuzu::shared::fs_walk::posix_detail::PreparedMounts set;
#endif
};

namespace {

namespace fr = yuzu::shared::fs_read;
namespace fsw = yuzu::shared::fs_walk;

// Process-wide: one chunk in flight.
SingleFlightSlot& g_content_slot = bounded_run::new_slot();

std::atomic<detail::FileContentFn> g_test_content{nullptr};
std::atomic<bool> g_dataless_guard_failure{false};
std::atomic<std::size_t> g_prepared{0};

[[nodiscard]] fr::Chunk refusal(fr::ReadStatus status) {
    fr::Chunk c;
    c.status = status;
    return c;
}

/// One chunk, read on the worker. `asked` is already bounded by the caller of this function.
/// `dataless_guard_failed`: macOS only, the worker's dataless guard could not be engaged (the caller holds it).
[[nodiscard]] fr::Chunk read_chunk_os([[maybe_unused]] const std::string& path,
                                      [[maybe_unused]] const std::shared_ptr<const RefusedMounts>& refused,
                                      std::uint64_t offset, std::size_t asked,
                                      [[maybe_unused]] bool dataless_guard_failed) {
#if defined(_WIN32)
    auto opened = fsw::open_for_content(path, fsw::live_drive_class);
    if (!opened)
        return refusal(opened.error());
    const HANDLE h = opened->get();
    fr::ReadStatus why = fr::ReadStatus::io; // what a failed ReadFile says (fs_walk_win.hpp content_read_failure)
    fr::Chunk c = fr::stamped_chunk([h] { return fsw::content_stamp(h); },
                                    [&] { return fsw::read_range<yuzu::shared::SecretBytes>(offset, asked, fsw::read_file_once(h, &why)); },
                                    asked);
    if (c.status == fr::ReadStatus::io) // a failed stamp leaves `why` at io too
        c.status = why;
    return c;
#else
#if defined(__APPLE__)
    if (dataless_guard_failed) // nothing is opened: a dataless file could be downloaded inside a read the deadline cannot interrupt
        return refusal(fr::ReadStatus::refused);
#endif
    const fsw::PosixFs posix{fsw::FromPrepared{},
                             std::shared_ptr<const fsw::posix_detail::PreparedMounts>(refused, &refused->set)};
    auto opened = posix.open_checked(path);
    if (!opened)
        return refusal(opened.error());
    const int fd = opened->file.fd();
    return fr::stamped_chunk([fd] { return fsw::content_stamp(fd); },
                             [&] { return fsw::pread_range<yuzu::shared::SecretBytes>(fd, offset, asked); }, asked);
#endif
}

} // namespace

namespace detail {

std::size_t refused_mounts_prepared_for_test() noexcept {
    return g_prepared.load();
}

void set_file_content_for_test(FileContentFn fn, bool enable) noexcept {
    g_test_content.store(enable ? fn : nullptr);
}

void set_dataless_guard_failure_for_test(bool fail) noexcept {
    g_dataless_guard_failure.store(fail);
}

void set_secret_wipe_hook_for_test(yuzu::shared::detail::WipedHook hook) noexcept {
    yuzu::shared::detail::wiped_hook.store(hook);
}

} // namespace detail

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

std::shared_ptr<const RefusedMounts> prepare_refused_mounts([[maybe_unused]] std::vector<std::string> mounts) {
    auto out = std::make_shared<RefusedMounts>();
#if !defined(_WIN32)
    out->set = fsw::posix_detail::prepare_mounts(mounts);
#endif
    g_prepared.fetch_add(1);
    return out;
}

FileContentRead read_file_content_chunk(const std::string& path, const std::vector<std::string>& refused_mounts,
                                        std::uint64_t offset, std::size_t max_bytes,
                                        std::chrono::milliseconds deadline) {
    return read_file_content_chunk(prepare_refused_mounts(refused_mounts), path, offset, max_bytes, deadline);
}

FileContentRead read_file_content_chunk(std::shared_ptr<const RefusedMounts> refused, const std::string& path,
                                        std::uint64_t offset, std::size_t max_bytes,
                                        std::chrono::milliseconds deadline) {
    // By value only: after the caller returns, the worker touches nothing but its own copies and the slot.
    return bounded_run::run_bounded_read<FileContentRead>(
        g_content_slot, deadline, "file_content",
        [file = path, mounts = std::move(refused), offset, max_bytes, fn = g_test_content.load(),
         guard_fails = g_dataless_guard_failure.load()]() {
            FileContentRead out;
            // The OS offset type must hold the offset with the request added, and a request must ask for
            // something: both are refused before any open.
            constexpr auto kMaxOffset = static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)());
            if (!mounts || max_bytes == 0 || offset > kMaxOffset || max_bytes > kMaxOffset - offset) {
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
