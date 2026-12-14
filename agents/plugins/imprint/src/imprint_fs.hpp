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

#include <device_load_read.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace yuzu::agent::win {
struct HandleHashResult;
}

namespace yuzu::imprint {

/// What a bounded handle hash's answer means for the file's row: a status that is not Completed, or one of the
/// outcomes. Defined in imprint_fs_win.cpp (Windows only); declared here for the Windows shell's test.
[[nodiscard]] HashKind hash_kind_of(const yuzu::agent::win::HandleHashResult& r) noexcept;

/// The 32 bytes a 64-character hex digest names; nullopt when the text is not 64 characters long. The
/// callers pass a bounded hasher's own lower-case hex, so the characters themselves are not checked.
[[nodiscard]] inline std::optional<Sha256Digest> digest_of_hex(const std::string& hex) noexcept {
    if (hex.size() != 2 * std::tuple_size_v<Sha256Digest>)
        return std::nullopt;
    const auto nibble = [](char c) { return c >= 'a' ? c - 'a' + 10 : c - '0'; };
    Sha256Digest out{};
    for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<std::uint8_t>(nibble(hex[2 * i]) << 4 | nibble(hex[2 * i + 1]));
    return out;
}

// ---- the three things each OS shell defines ----

/// The plan of this device: its mount table or volume list through plan_posix or plan_windows.
[[nodiscard]] ImprintPlan plan_of_host();

/// The filesystem of one unit, for the length of one slice or batch: listing, stamping and hashing through
/// the OS leg. `cancel` is the plugin's flag that a shutdown sets (null: none); `on_access` is told every path
/// the leg opens, for the shell's own tests (POSIX only; ignored elsewhere).
[[nodiscard]] UnitFs make_unit_fs(const ImprintUnit& unit, std::shared_ptr<std::atomic<bool>> cancel,
                                  std::function<void(const std::string&)> on_access = {});

/// The guard held around a walk or a hash: the thread's disk priority and cloud-file view, put back on release.
[[nodiscard]] ScopeGuard make_fs_scope();

/// The Boundary of this device. `store_dirs` are the directory holding imprint.db in the walk's spelling,
/// once per spelling the store is reached by.
/// `nap` waits (the worker passes a wait that a stop request ends), `free_disk` probes the volume holding the
/// store, and `cancel` is the plugin's flag that a shutdown sets: a hash in flight stops at its next read.
/// Nothing here is held between ticks: each tick copies the load reader and takes a fresh device-load baseline.
[[nodiscard]] inline Boundary make_boundary(std::vector<std::string> store_dirs, std::function<void(std::chrono::milliseconds)> nap,
                                            std::function<std::optional<int64_t>()> free_disk,
                                            std::shared_ptr<std::atomic<bool>> cancel) {
    Boundary b;
    b.plan = &plan_of_host;
    b.open_unit = [cancel = std::move(cancel)](const ImprintUnit& unit) { return make_unit_fs(unit, cancel); };
    b.load = [baseline = yuzu::agent::DeviceLoadBaseline{}]() mutable {
        return yuzu::agent::keep_load_read(
            baseline, yuzu::agent::read_device_load(baseline, yuzu::agent::kDeviceLoadDeadline));
    };
    b.now = [] { return yuzu::shared::file_search::Clock::now(); };
    b.nap = std::move(nap);
    b.free_disk = std::move(free_disk);
    b.fs_scope = &make_fs_scope;
    b.store_dirs = std::move(store_dirs);
    return b;
}

} // namespace yuzu::imprint
