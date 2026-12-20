#pragma once

// mac_session_watch.hpp -- the macOS console-user watch: a change of the console user pokes the user-session
// bridge, so a survey member waiting for a sign-in starts at once and the 300 s relist is only the backstop
// (session_stream_state.hpp). Internal to agent-core (not a plugin header).
//
// This header holds the portable part: the gate between the system's notification and the function it
// calls. It names no Apple type, so its rules run on every OS. The Apple part is MacSessionWatch.

#include <mutex>

namespace yuzu::agent {

/// The function a notification calls. A plain pointer: no std::function crosses an exported seam (ADR-3008).
using SessionWatchFn = void (*)() noexcept;

/// Lets a notification call `fn` only while the watch is live, and lets the watch's owner end that for good.
/// fire() calls the function with the lock held, so close() returns only after a fire in flight has
/// returned and no later fire calls the function. The function must not call close().
class SessionWatchGate {
public:
    explicit SessionWatchGate(SessionWatchFn fn) : fn_{fn} {}
    SessionWatchGate(const SessionWatchGate&) = delete;
    SessionWatchGate& operator=(const SessionWatchGate&) = delete;

    void fire() {
        const std::lock_guard lock{mu_};
        if (live_)
            fn_();
    }
    void close() {
        const std::lock_guard lock{mu_};
        live_ = false;
    }

private:
    std::mutex mu_;
    const SessionWatchFn fn_;
    bool live_{true};
};

} // namespace yuzu::agent
