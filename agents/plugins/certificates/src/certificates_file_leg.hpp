// certificates_file_leg.hpp -- the POSIX construction of a FileLeg (certificates_discover.hpp), shared by the
// `discover` and `scan` shells: the ordered walker over PosixFs (links never followed, a refused-mount list), the
// bounded one-call content reader with the same list, and the monotonic clock. The shell supplies the mounts it
// refuses (Linux: /proc/self/mountinfo) and the action's stop predicate. The same reader serves the one small file the
// plugin reads outside a leg (read_small_file: the Linux account list).
#pragma once

#if !defined(_WIN32)

#include "certificates_discover.hpp"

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
/// POSIX leg and of every small file the plugin reads outside one.
[[nodiscard]] inline ChunkReadFn bounded_chunk_reader(std::vector<std::string> mounts) {
    return [mounts = std::move(mounts)](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        return yuzu::agent::chunk_of(yuzu::agent::read_file_content_chunk(path, mounts, offset, max_bytes,
                                                                          yuzu::agent::kFileContentDeadline));
    };
}

struct SmallFileRead {
    std::optional<std::string> text; ///< the whole file; nullopt for every read that did not reach its end within the cap
    /// Why a read that did not answer did not (a bounded call's cause token); empty for every other end.
    std::string cause;
};

/// A file of at most `cap` bytes read whole through `read_chunk`, one deadline over all its chunks. A read that is
/// partial, over the cap or failed returns no text: a part of the file is never an answer.
[[nodiscard]] inline SmallFileRead read_small_file(const std::string& path, std::size_t cap, const ChunkReadFn& read_chunk,
                                                   const std::function<std::chrono::steady_clock::time_point()>& now) {
    rd::ReadBudget budget;
    budget.max_bytes = cap + 1; // one byte past the cap: its arrival proves the file is over it
    budget.chunk_bytes = kFileChunkBytes;
    budget.deadline = now() + kFileReadDeadline;
    const rd::ReadResult r = rd::read_bounded(
        [&](std::uint64_t offset, std::size_t n) { return read_chunk(path, offset, n); }, 0, budget, now);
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
    case rd::ReadStop::budget_time: out.cause = "deadline_exceeded"; break;
    case rd::ReadStop::budget_bytes:
    case rd::ReadStop::stopped: break;
    }
    return out;
}

[[nodiscard]] inline FileLeg make_posix_file_leg(std::vector<std::string> mounts, std::function<bool()> stop) {
    namespace fsw = ::yuzu::shared::fs_walk;
    const auto posix = std::make_shared<const fsw::PosixFs>(mounts);
    FileLeg leg;
    leg.fs.list = [posix](const std::string& dir, std::size_t cap) { return posix->list(dir, cap); };
    leg.fs.list_page = [posix](const std::string& dir, const fsw::ListFloor& floor, std::size_t cap,
                               const std::function<bool()>& page_stop) {
        return posix->list_page(dir, floor, cap, page_stop);
    };
    leg.fs.open_file = [posix](const std::string& path) { return posix->open_file(path); };
    leg.fs.now = [] { return std::chrono::steady_clock::now(); };
    leg.root_state = [posix](const std::string& path) { return posix->root_state(path); };
    leg.read_chunk = bounded_chunk_reader(std::move(mounts));
    leg.now = [] { return std::chrono::steady_clock::now(); };
    leg.stop = std::move(stop);
    return leg;
}

} // namespace yuzu::certificates_discover

#else // _WIN32

#include "certificates_discover.hpp"

#include <functional>
#include <optional>
#include <string>

namespace yuzu::certificates_discover {

/// The Windows file leg and the ProgramData known folder, defined in certificates_scan_win.cpp (the one file that holds the
/// bounded content read and the known-folder lookups); the `discover` shell reads the machine's SSH directory through them.
/// The leg is the shared no-reparse listing of fixed drives only, the bounded content read, and the root-state answer that
/// judges a bare drive root as well as a path below one; the `scan` plan and the `walk` shell (certificates_walk_win.cpp)
/// build their legs from it too.
[[nodiscard]] FileLeg make_win_file_leg(std::function<bool()> stop);
[[nodiscard]] std::optional<std::string> known_folder_program_data();

} // namespace yuzu::certificates_discover

#endif // !_WIN32
