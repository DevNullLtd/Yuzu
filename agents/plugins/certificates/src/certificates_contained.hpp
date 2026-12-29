#pragma once

// certificates_contained.hpp -- the containment of the paged actions (`discover`, `scan`, `walk`, `protocols` and `delete`) at
// the plugin ABI seam: nothing leaves `execute` through the C boundary. An action parses its request before its
// slice's own catch, and its slice writes coverage, cursor and trailer rows outside the source loop's catch, so
// an allocation failure or a throwing output callback could otherwise cross. The recovery is itself no-throw, each step on its own: the
// trailer (`internal_error`, reason `action_failed`), the typed result status and a fixed log line that names the
// action and carries no exception text (what() can carry a path or a certificate subject), written by the governor's
// log function. If even the
// trailer cannot be written the call ends with exit code 1 and no row, which reads as a failure, never as an
// empty sweep. Exit code 1 here (as for `invalid`) means the call did not produce an answer.
//
// All five actions run under this one route (`run_action_contained`, called by the plugin's `run_action`). The writer,
// the counter and the status setter are parameters, so a test can throw through it with a throwing writer and capture
// its log line.

#include "certificates_governor.hpp"

#include <cert_rows.hpp>

#include <optional>
#include <string>
#include <string_view>

namespace yuzu::certificates {

/// Runs `run()` and returns its exit code untouched; when it throws, calls `trailer()` then `status()` then logs
/// `log_label`, each recovery step no-throw on its own, and returns 1.
template <class Run, class Trailer, class Status>
int run_contained(Run&& run, Trailer&& trailer, Status&& status, std::string_view log_label) noexcept {
    const auto recover = [&]() noexcept {
        const auto quietly = [](auto&& step) noexcept {
            try {
                step();
            } catch (...) { // NOLINT(bugprone-empty-catch): a failed recovery step leaves the exit code alone
            }
        };
        quietly([&] { trailer(); });
        quietly([&] { status(); });
        // fixed text through the governor's one log function: what() can carry a path or a certificate subject
        quietly([&] { certificates_governor::log_event(log_label, "internal_error|action_failed"); });
        return 1;
    };
    try {
        return run();
    } catch (...) {
        return recover();
    }
}

/// The containment of one paged action: `body()` is run and its exit code returned untouched. When it throws, the recovery
/// calls `on_failure()` (the plugin's counter), writes the one trailer of the action's kind (`internal_error`, reason
/// `action_failed`) through `write`, and calls `set_status` with the typed result status
/// `certificates:<action>:internal_error`, then logs and returns 1. `write` may be the writer that threw: each step is
/// no-throw on its own.
template <class Write, class Failed, class Status, class Body>
int run_action_contained(std::string_view action, std::string_view trailer_kind, Write&& write, Failed&& on_failure,
                         Status&& set_status, Body&& body) noexcept {
    return run_contained(
        std::forward<Body>(body),
        [&] {
            on_failure();
            write(::yuzu::shared::cert::trailer_row(trailer_kind, "internal_error", "action_failed", 0, "00000000", std::nullopt, {}));
        },
        [&] { set_status("certificates:" + std::string(action) + ":internal_error"); }, action);
}

} // namespace yuzu::certificates
