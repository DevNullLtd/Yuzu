// certificates_file_leg.hpp -- the POSIX construction of a FileLeg (certificates_discover.hpp), shared by the
// `discover` and `scan` shells: the ordered walker over PosixFs (links never followed, a refused-mount list), the
// bounded one-call content reader with the same list, and the monotonic clock. The shell supplies the mounts it
// refuses (Linux: /proc/self/mountinfo) and the action's stop predicate.
#pragma once

#if !defined(_WIN32)

#include "certificates_discover.hpp"

#include <fs_walk_posix.hpp>

#include <yuzu/agent/file_content_read.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <vector>

namespace yuzu::certificates_discover {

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
    leg.read_chunk = [mounts = std::move(mounts)](const std::string& path, std::uint64_t offset, std::size_t max_bytes) {
        return yuzu::agent::chunk_of(yuzu::agent::read_file_content_chunk(path, mounts, offset, max_bytes,
                                                                          yuzu::agent::kFileContentDeadline));
    };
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
