#pragma once

/**
 * mapped_file_read.hpp -- the files one process, or every process, has mapped as code, in one
 * bounded call (ADR-3008, ADR-3012). Agent-core runs the read on its own slot; a plugin calls the
 * function and gets copied rows: the row model of the open descriptor list with kind `mapped`, one
 * row per distinct file per process, never an address. The per-OS rules are in
 * agents/shared/mapped_files_linux.hpp, mapped_files_macos.hpp and mapped_files_win.hpp.
 *
 * hash_mapped_file is the digest of the file one row names. It opens the listed path again and hashes
 * only the file of the listed identity: the digest is of that file on disk, never of pages in memory.
 *
 * Reading the result is as for read_open_descriptors: the list is meaningful only when status ==
 * Completed, a `failed` list outcome has no entries, `cut_*` outcomes keep the entries read and
 * count the processes not reached, and each entry ends in one ProcessOutcome. A process the OS
 * refuses is `refused`, never an empty complete answer. There are no endpoints.
 */

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>

#include <yuzu/agent/open_descriptor_hash.hpp>
#include <yuzu/agent/open_descriptor_read.hpp>
#include <yuzu/plugin.h> // YUZU_EXPORT

namespace yuzu::agent {

/// The longest a listing may take, the wait for the one slot included.
inline constexpr std::chrono::milliseconds kMappedFilesDeadline{30000};

/// `pid` names one process; without it every process is read, up to kMaxProcessDetailRows. The
/// deadline is held to [0, kMappedFilesDeadline]: a zero or negative one starts nothing and answers
/// TimedOut. The worker takes no new process or region after three quarters of it.
[[nodiscard]] YUZU_EXPORT OpenDescriptorRead read_mapped_files(std::optional<std::uint32_t> pid,
                                                               std::chrono::milliseconds deadline);

/// The mapped row to hash, as the listing named it.
struct MappedFileHashRequest {
    std::string path; ///< the row's name as read (not the shown text): a path, on Windows an NT name
    std::uint64_t expected_object_id = 0;  ///< the listing's object_id; 0 names no file
    std::uint64_t expected_object_dev = 0; ///< the listing's object_dev; 0 names no file
    std::uint64_t max_bytes = kDescriptorHashByteCeiling; ///< clamped to the ceiling
    std::uint64_t action_token = 0; ///< new_descriptor_hash_action_token(); 0 = no cache
};

/// The SHA-256 of the file at `request.path` while it is still the listed file, on the descriptor
/// hash's slot and under its deadline and byte clamps. `path_unavailable`: an identity of 0 (nothing
/// is opened), a path that is gone or goes through a link, or a file of another identity. The other
/// outcomes are those of hash_open_descriptor over a regular file.
[[nodiscard]] YUZU_EXPORT DescriptorHashRead hash_mapped_file(const MappedFileHashRequest& request,
                                                              std::chrono::milliseconds deadline);

} // namespace yuzu::agent
