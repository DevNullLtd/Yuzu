#pragma once

/**
 * volume_slots.hpp -- the single-flight slots of the per-volume walk reads (walk_read.cpp, ADR-3008 D6): one slot
 * per (read, root) pair, so a read that never returns holds its own volume's slot and no other's. Internal to
 * agent-core. Portable, so the sharing rule is tested on every OS.
 */

#include "win_bounded_run.hpp" // new_slot, contained_setup

#include <yuzu/agent/bounded_single_flight.hpp>

#include <cstddef>
#include <map>
#include <mutex>
#include <string>
#include <utility>

namespace yuzu::agent::detail {

/// The distinct (read, root) pairs that get a slot of their own.
inline constexpr std::size_t kMaxVolumeSlots = 384;

/// The slots, keyed by read and root. Past `cap` pairs a later root shares the one slot of its read (the empty
/// root), so the table, and the abandoned workers it can hold, stay bounded. A slot is never destroyed, so an
/// abandoned worker's release never touches a destroyed mutex.
class VolumeSlots {
public:
    explicit VolumeSlots(std::size_t cap) : cap_(cap) {}

    /// nullptr when the slot could not be made (the caller's read is then Rejected).
    [[nodiscard]] SingleFlightSlot* get(unsigned read, const std::string& root) noexcept {
        const auto made = win::detail::contained_setup([&] {
            const std::lock_guard lock{mtx_};
            std::pair<unsigned, std::string> key{read, root};
            if (!slots_.contains(key) && slots_.size() >= cap_)
                key.second.clear();
            SingleFlightSlot*& slot = slots_[key];
            if (slot == nullptr)
                slot = &win::detail::new_slot();
            return slot;
        });
        return made.value_or(nullptr);
    }

private:
    std::size_t cap_;
    std::mutex mtx_;
    std::map<std::pair<unsigned, std::string>, SingleFlightSlot*> slots_;
};

} // namespace yuzu::agent::detail
