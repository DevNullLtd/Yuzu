#pragma once

// certificates_contained.hpp -- the ONE containment of a certificates action at the plugin ABI seam: nothing
// leaves `execute` through the C boundary. An action parses its request before its slice's own catch, and its
// slice writes coverage, cursor and trailer rows outside the source loop's catch, so an allocation failure or a
// throwing output callback could otherwise cross. The recovery is itself no-throw, each step on its own: the
// trailer (`internal_error`, reason `action_failed`), the typed result status and a log line. If even the
// trailer cannot be written the call ends with exit code 1 and no row, which reads as a failure, never as an
// empty sweep. Exit code 1 here (as for `invalid`) means the call did not produce an answer.
//
// Two actions use it (discover and protocols), so the seam is one text and a test can throw through it.

#include <spdlog/spdlog.h>

#include <string_view>

namespace yuzu::certificates {

/// Runs `run()` and returns its exit code untouched; when it throws, calls `trailer()` then `status()` then logs
/// `log_label`, each recovery step no-throw on its own, and returns 1.
template <class Run, class Trailer, class Status>
int run_contained(Run&& run, Trailer&& trailer, Status&& status, std::string_view log_label) noexcept {
    try {
        return run();
    } catch (...) {
        const auto quietly = [](auto&& step) noexcept {
            try {
                step();
            } catch (...) { // NOLINT(bugprone-empty-catch): a failed recovery step leaves the exit code alone
            }
        };
        quietly([&] { trailer(); });
        quietly([&] { status(); });
        quietly([&] { spdlog::warn("certificates: {} ended with an escaping exception (internal_error)", log_label); });
        return 1;
    }
}

} // namespace yuzu::certificates
