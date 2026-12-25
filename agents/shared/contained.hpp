/**
 * contained.hpp — run a body so that nothing it throws escapes.
 *
 * Shared by agent-core (the XPC blocks and handlers of the macOS session bridge) and the interaction
 * plugin (its AppKit blocks and action methods). Header-only, standard library only, no dependency on
 * agent-core or on a plugin.
 */
#pragma once

namespace yuzu::shared {

/// Run `body`; if it throws, run `on_fail`; nothing escapes. The body of every block and handler a
/// system library calls goes through this: an exception that reached the library's frames would end the
/// process. An Objective-C exception is caught by catch (...) as well.
template <typename Body, typename OnFail>
void contained(Body&& body, OnFail&& on_fail) noexcept {
    try {
        body();
    } catch (...) {
        try {
            on_fail();
        } catch (...) { // NOLINT(bugprone-empty-catch) -- the failure action itself failed: nothing left to do
        }
    }
}

} // namespace yuzu::shared
