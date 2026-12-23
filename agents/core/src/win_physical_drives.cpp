// win_physical_drives.cpp -- bounded read of the physical drives' bus and seek penalty. See
// yuzu/agent/win_physical_drives.hpp for why this lives in agent-core.

#include <yuzu/agent/win_physical_drives.hpp>

#include "bounded_run.hpp"

#ifdef _WIN32

#include "win_storage_identity.hpp"   // zero-access PhysicalDrive open + storage property read
#include "win_thread_error_mode.hpp" // thread-scoped error mode (agents/shared)

#endif

#include <cstddef>
#include <functional>
#include <utility>

namespace yuzu::agent::win {

namespace {

// Process-wide: one read in flight.
SingleFlightSlot& g_drives_slot = bounded_run::new_slot();

#ifdef _WIN32

static_assert(static_cast<int>(kMaxPhysicalDrives) == yuzu::win::kMaxPhysicalDrives);

/// Bus and seek penalty of \\.\PhysicalDrive<index>; nullopt when it cannot be opened or queried.
/// Runs on the bounded worker, so the error mode is set here, and it owns the handle it opens.
std::optional<DriveIdentity> read_drive_raw(std::uint32_t index) {
    const yuzu::win::ThreadErrorModeGuard errors(SEM_FAILCRITICALERRORS);
    DWORD err = 0;
    const auto h = yuzu::win::open_physical_drive(static_cast<int>(index), err);
    if (!h.valid())
        return std::nullopt;
    const auto id = yuzu::win::query_storage_identity(h.get(), err);
    if (!id)
        return std::nullopt;
    return DriveIdentity{static_cast<std::uint32_t>(id->bus_type), id->seek_penalty};
}

#else

std::optional<DriveIdentity> read_drive_raw(std::uint32_t) {
    return std::nullopt; // no physical drives to read on this OS
}

#endif

/// The one loop: each present index below the limit, in order. A drive whose read throws keeps no
/// answer; the others still do.
PhysicalDrives read_each(const std::vector<std::optional<std::uint32_t>>& indices,
                         const std::function<std::optional<DriveIdentity>(std::uint32_t)>& read) {
    PhysicalDrives out;
    out.identities.resize(indices.size());
    for (std::size_t i = 0; i < indices.size(); ++i) {
        if (!indices[i] || *indices[i] >= kMaxPhysicalDrives)
            continue;
        try {
            out.identities[i] = read(*indices[i]);
        } catch (...) { // NOLINT(bugprone-empty-catch): no answer is kept for this drive
        }
    }
    return out;
}

// The driver is instantiated here so every byte the detached thread runs is agent-core text.
PhysicalDrives run(std::chrono::milliseconds deadline,
                   const std::vector<std::optional<std::uint32_t>>& indices,
                   std::function<std::optional<DriveIdentity>(std::uint32_t)> read) {
    // The worker owns its own copies (`own` is a non-const copy, so the closure moves without
    // throwing): it can outlive this call.
    auto out = bounded_run::run_bounded_read<PhysicalDrives>(
        g_drives_slot, deadline, "physical_drives",
        [own = indices, read = std::move(read)] { return read_each(own, read); });
    if (out.status != BoundedStatus::Completed)
        out.identities.assign(indices.size(), std::nullopt); // one entry per index, none kept
    return out;
}

} // namespace

PhysicalDrives read_physical_drives(std::chrono::milliseconds deadline,
                                    const std::vector<std::optional<std::uint32_t>>& indices) {
    return run(deadline, indices, read_drive_raw);
}

PhysicalDrives read_physical_drives_for_test(
    std::chrono::milliseconds deadline, const std::vector<std::optional<std::uint32_t>>& indices,
    const std::function<std::optional<DriveIdentity>(std::uint32_t)>& read_drive) {
    return run(deadline, indices, read_drive);
}

} // namespace yuzu::agent::win
