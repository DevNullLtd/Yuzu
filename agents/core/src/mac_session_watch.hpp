#pragma once

// mac_session_watch.hpp -- the macOS console-user watch: a change of the console user pokes the user-session
// bridge, so a survey member waiting for a sign-in starts at once and the 300 s relist is only the backstop
// (session_stream_state.hpp). Internal to agent-core (not a plugin header).
//
// This header holds the portable part: the gate between the system's notification and the function it
// calls. It names no Apple type, so its rules run on every OS. The Apple part is MacSessionWatch.

#include <yuzu/plugin.h> // YUZU_EXPORT

#include <memory>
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

#if defined(__APPLE__)
/// A subscription to the console user of the SystemConfiguration dynamic store (`State:/Users/ConsoleUser`). // personal-data-ok: a SystemConfiguration key name, not a home path
/// Every change calls `fn` on the watch's own serial queue, through a SessionWatchGate. The constructor only
/// queues the set-up and the destructor only queues the teardown, so a configd that does not answer costs
/// the queue and no agent thread; a failed set-up logs once and the watch stays quiet (the 300 s relist is the
/// backstop). The destructor returns only after a call of `fn` in flight has returned, and `fn` is never
/// called after it. No default arguments (ADR-3008).
class YUZU_EXPORT MacSessionWatch {
public:
    explicit MacSessionWatch(SessionWatchFn fn);
    ~MacSessionWatch();
    MacSessionWatch(const MacSessionWatch&) = delete;
    MacSessionWatch& operator=(const MacSessionWatch&) = delete;

    /// Test seam: the store's own callback, enqueued on the watch's queue with the watch's gate, as a
    /// change would deliver it. A change of the console user cannot be raised in a test.
    void deliver_for_test();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
#endif

} // namespace yuzu::agent
