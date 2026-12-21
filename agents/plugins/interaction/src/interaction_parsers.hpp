#pragma once

/**
 * interaction_parsers.hpp — pure helpers for the interaction plugin: the answer of the notification
 * legs (Windows icon, macOS panel, Linux notify-send) and the do-not-disturb rule every OS shares.
 *
 * Header-only and OS-free so the parsing is unit-tested on every host
 * (test_interaction_parsers.cpp — the licensing_parsers.hpp pattern); the OS shells are the impure
 * part, and the operator-supplied text they show is already run through sanitize() in
 * interaction_plugin.cpp, so nothing attacker-controlled reaches these helpers.
 */

#include <charconv>
#include <cstdint>
#include <format>
#include <string>
#include <string_view>
#include <system_error>

namespace yuzu::interaction {

/// What a notification leg answers, from whether the OS showed it (the Windows shell accepted the icon,
/// the macOS panel was made, notify-send exited 0): a notification that was never added shows nothing,
/// so it is never reported as shown.
struct NotifyDecision {
    std::string output_line;
    int rc = 0;
    bool unavailable = false; ///< also report the typed status UNAVAILABLE
    std::string_view provenance{}; ///< the typed result's provenance when `unavailable` and the leg has no reason of its own
};

[[nodiscard]] inline NotifyDecision classify_notify_add(bool added) {
    if (added)
        return {"status|ok", 0, false};
    return {"status|error|notification could not be shown", 1, true};
}

/// What a notification leg answers when the call has no time left to show one (the wait is under
/// kFormMinShow): nothing is shown, and the answer says why.
[[nodiscard]] inline NotifyDecision classify_notify_no_time() {
    return {"status|error|no time left to show the notification", 1, true, "interaction:notify_no_time"};
}

/// The one storage key that holds do-not-disturb: the flag and its expiry in a single value.
inline constexpr char kDndStateKey[] = "dnd_state";

/// The value stored under kDndStateKey: "false", or "true <expires_at>" with `expires_at` in
/// decimal epoch seconds, 0 meaning no end.
[[nodiscard]] inline std::string dnd_state_value(bool enabled, std::int64_t expires_at) {
    return enabled ? std::format("true {}", expires_at) : std::string{"false"};
}

/// Whether do-not-disturb is on, from the stored value and the time in seconds since the epoch.
/// Read from storage on every call, so a toggle made in the daemon reaches a running helper.
/// On only for a value dnd_state_value writes with `enabled` true: "true " and a complete decimal
/// number. An expiry of 0 or less means no end. Nothing stored, "false" and any other text are off.
[[nodiscard]] inline bool dnd_active(std::string_view state, std::int64_t now) {
    constexpr std::string_view kOn = "true ";
    if (!state.starts_with(kOn))
        return false;
    const auto rest = state.substr(kOn.size());
    std::int64_t expires = 0;
    const auto [end, ec] = std::from_chars(rest.data(), rest.data() + rest.size(), expires);
    if (ec != std::errc{} || end != rest.data() + rest.size())
        return false;
    return expires <= 0 || now < expires;
}

} // namespace yuzu::interaction
