/**
 * imprint_fs.hpp -- the operating system's half of the baseline: the one function that fills a Boundary.
 *
 * imprint_fs_posix.cpp defines it for Linux and macOS and imprint_fs_win.cpp for Windows; each file is empty
 * on the other family. Everything the baseline asks of the device goes through the Boundary this returns:
 * the volume plan, a unit's listings, stamps and hashes, the device load and the filesystem scope. The
 * files here and nowhere else name the shared walker's OS legs and the bounded hashers
 * (tests/test_imprint_source_tripwire.py).
 */
#pragma once

#include "imprint_baseline.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace yuzu::imprint {

/// The Boundary of this device. `store_dir` is the directory holding imprint.db in the walk's spelling.
/// `nap` waits (the worker passes a wait that a stop request ends), `free_disk` probes the volume holding the
/// store, and `cancel` is the plugin's flag that a shutdown sets: a hash in flight stops at its next read.
/// Nothing here is held between ticks except the device-load reader's own baseline.
[[nodiscard]] Boundary make_boundary(std::string store_dir, std::function<void(std::chrono::milliseconds)> nap,
                                     std::function<std::optional<int64_t>()> free_disk,
                                     std::shared_ptr<std::atomic<bool>> cancel);

/// The filesystem of one unit, and the guard held around its filesystem work: exposed so the shell's own
/// tests drive them over a real directory with an injected access log (every path the leg opens).
[[nodiscard]] UnitFs make_unit_fs(const ImprintUnit& unit, std::shared_ptr<std::atomic<bool>> cancel,
                                  std::function<void(const std::string&)> on_access = {});
[[nodiscard]] ScopeGuard make_fs_scope();

} // namespace yuzu::imprint
