// certificates_governor.hpp -- what the certificates actions share about running at all: whether a call is admitted,
// before any plan is built and before any read is made. Pure: STL only; the slot's answer and the device-load check are
// handed in, so no OS call, clock, lock or file lives here and every OS runs the same cases.
//
// ONE ADMISSION RULE, for `discover`, `scan`, `walk` and `protocols` alike: the action's family slot first (agent-core's
// action slot, yuzu/agent/action_slot.hpp: a family runs one action at a time per process), the device-load check
// second. A call the slot refuses reads no load, because the action that holds the slot is the one the load belongs to.
// A call the load check refuses reads nothing else. Either answer is `busy` with the cursor the call was given.
//
// ONE LOG LINE PER GOVERNED EVENT: a call's start, its answer when it is not a plain `ok`, and a load check that refused,
// slowed or ended a slice. Every line is `certificates: <action> <token>` (or the load text below): the action is one of
// the four action names and the token is the trailer's status and reason, both closed vocabularies. A path, a cursor, a
// row, a certificate name or an exception's text is never an argument, and a token that is not plain lower-case words is
// logged as `unlisted`, so a caller cannot put one in.
#pragma once

#include <file_search_load.hpp>

#include <spdlog/spdlog.h>

#include <functional>
#include <string>
#include <string_view>

namespace yuzu::certificates_governor {

/// The `busy` reasons of an admission, a closed pair: another action of the family holds the slot, or the device reads busy.
namespace busy {
inline constexpr std::string_view kCallInProgress = "call_in_progress";
inline constexpr std::string_view kDevice = "device_busy";
} // namespace busy

/// The admission of one call. `slot_admitted` is the family slot's answer (the hold is true); `device_busy` runs the load
/// check and answers true when it refuses the call, and is asked only of a call the slot admitted. Empty `device_busy`:
/// the load is never checked. Returns the `busy` reason, or empty when the call runs.
[[nodiscard]] inline std::string_view admit(bool slot_admitted, const std::function<bool()>& device_busy) {
    if (!slot_admitted)
        return busy::kCallInProgress;
    if (device_busy && device_busy())
        return busy::kDevice;
    return {};
}

namespace detail {

/// A token a log line may carry: 1 to 64 of lower-case letters, digits, underscore and the bar that joins a trailer's
/// status to its reason.
[[nodiscard]] constexpr bool is_log_token(std::string_view s) noexcept {
    if (s.empty() || s.size() > 64)
        return false;
    for (const char c : s)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '|'))
            return false;
    return true;
}

/// The level of a token: a failure and a secret the server did not deliver are warnings, a call's start and a plain
/// `ok` answer are debug lines, every other answer (busy, invalid) is information.
[[nodiscard]] constexpr spdlog::level::level_enum level_of(std::string_view token) noexcept {
    if (token == "start" || token == "ok")
        return spdlog::level::debug;
    if (token.starts_with("internal_error") || token.starts_with("invalid|secret_not_delivered"))
        return spdlog::level::warn;
    return spdlog::level::info;
}

} // namespace detail

/// One line for one governed event of a call. Never throws: a log that cannot be written is not worth ending a call.
inline void log_event(std::string_view action, std::string_view token) noexcept {
    try {
        if (!detail::is_log_token(action))
            action = "unlisted";
        if (!detail::is_log_token(token))
            token = "unlisted";
        spdlog::log(detail::level_of(token), "certificates: {} {}", action, token);
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
}

/// The line for a call's answer: the trailer's status, then its reason when it has one.
inline void log_answer(std::string_view action, std::string_view status, std::string_view reason) noexcept {
    try {
        std::string token(status);
        if (!reason.empty() && reason != "-") {
            token += '|';
            token += reason;
        }
        log_event(action, token);
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
}

/// The line for a slice the device-load check refused, ended early or slowed: which of the three, the status the slice
/// answered with, then the signals and the values of the last reading judged busy. Nothing when no reading was busy.
inline void log_load(std::string_view action, const yuzu::shared::file_search::LoadReport& report,
                     std::string_view answer) noexcept {
    try {
        if (!detail::is_log_token(action))
            action = "unlisted";
        const std::string text = yuzu::shared::file_search::load_log_text(report, detail::is_log_token(answer) ? answer : "unlisted");
        if (!text.empty())
            spdlog::info("certificates: {} device busy, {}", action, text);
    } catch (...) { // NOLINT(bugprone-empty-catch)
    }
}

} // namespace yuzu::certificates_governor
