// fs_walk_kept.hpp -- one walk leg a plugin keeps between two of its dispatches.
//
// A walker leg that holds a directory pass between slices (PosixFs, WinDirLeg: a cut pass keeps its open stream or
// handle) only helps a caller whose leg outlives the slice. KeptLeg is that holder: the leg built for one plan is
// handed back to the next call of the same plan, and is destroyed, descriptor or handle released with it, when the
// plan changes, when it has sat unused past the idle limit, or when the owner drops it. The holder starts no thread
// and owns no lock: its owner calls it only inside the one-walk-at-a-time slot it already holds, and ADR-3008
// forbids a plugin timer, so an unused leg is released by the next call that finds it expired, by a plan change or at
// shutdown, never by the clock alone.
#pragma once

#include <chrono>
#include <optional>
#include <string>
#include <utility>

namespace yuzu::shared::fs_walk {

template <class Leg>
class KeptLeg {
public:
    using Clock = std::chrono::steady_clock;

    explicit KeptLeg(Clock::duration idle_limit) : idle_limit_(idle_limit) {}

    /// The leg for `key`: the held one when it was built for the same key and was last taken no more than the idle
    /// limit before `now`; otherwise the held one is destroyed FIRST (what it holds is released before the new leg
    /// opens anything) and `make()` builds a new one. A leg that `make` returns is held until the next call.
    template <class Make>
    [[nodiscard]] Leg& take(const std::string& key, Clock::time_point now, Make&& make) {
        if (leg_ && (key_ != key || expired(now)))
            leg_.reset();
        if (!leg_) {
            leg_.emplace(std::forward<Make>(make)());
            key_ = key;
        }
        taken_ = now;
        return *leg_;
    }

    /// Whether a held leg has sat unused past the idle limit at `now`.
    [[nodiscard]] bool expired(Clock::time_point now) const { return leg_ && now - taken_ > idle_limit_; }

    /// Destroys the held leg, if any.
    void drop() { leg_.reset(); }

    [[nodiscard]] bool holds() const noexcept { return leg_.has_value(); }

private:
    Clock::duration idle_limit_;
    std::optional<Leg> leg_;
    std::string key_;
    Clock::time_point taken_{};
};

} // namespace yuzu::shared::fs_walk
