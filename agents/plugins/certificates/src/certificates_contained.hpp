#pragma once

// certificates_contained.hpp -- the containment of the paged actions (`discover`, `scan`, `walk` and `protocols`) at
// the plugin ABI seam: nothing leaves `execute` through the C boundary. An action parses its request before its
// slice's own catch, and its slice writes coverage, cursor and trailer rows outside the source loop's catch, so
// an allocation failure or a throwing output callback could otherwise cross. The recovery is itself no-throw, each step on its own: the
// trailer (`internal_error`, reason `action_failed`), the typed result status and a fixed log line that names the
// action and carries no exception text (what() can carry a path or a certificate subject), written by the governor's
// log function. If even the
// trailer cannot be written the call ends with exit code 1 and no row, which reads as a failure, never as an
// empty sweep. Exit code 1 here (as for `invalid`) means the call did not produce an answer.
//
// All four actions run under this one template (`run_slice_contained` and `run_protocols_contained` in
// certificates_plugin.cpp). It is a template so a test can throw through it and capture its log line.

#include "certificates_governor.hpp"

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

} // namespace yuzu::certificates
