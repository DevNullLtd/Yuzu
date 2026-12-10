// session_helper_mac_main.mm -- yuzu-session-helper: the program launchd starts in a signed-in user's
// session (the LaunchAgent the package installs). It takes no argument. Its work is the session loop
// (run_mac_session_helper, session_bridge_mac.mm), which runs on a thread this program owns, while the
// main thread runs NSApplication's event loop: a bare CoreFoundation run loop services the main queue
// but dispatches no mouse or keyboard event to a panel, and the forms the interaction plugin draws take
// input only under [NSApp run].
//
// The loop ends the program: when it returns its exit code, it asks the main thread to stop the
// application and waits a bounded time for the main thread to say it has; past the bound it ends the
// process itself (hard_exit), so a main thread that never returns costs the exit nothing. AppKit links
// into this executable only, never into agent-core.

#import <AppKit/AppKit.h>

#include "hard_exit.hpp"
#include "session_bridge_mac_state.hpp" // contained()
#include "session_helper.hpp"

#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

namespace {

using yuzu::agent::contained;

constexpr int kExitBadArguments = 2; // as the Windows helper's
constexpr int kExitLoopLost = 6;     // [NSApp run] returned with no exit code from the loop

/// How long the loop waits for the main thread to leave [NSApp run] before it ends the process. The
/// stop and a posted event returned [NSApp run] in 9.9 ms at worst over 20 runs (stand-in measurement,
/// one Mac); the bound is hundreds of times that.
constexpr std::chrono::seconds kMacMainStopBound{5};

/// What the two threads tell each other: the loop's exit code, and that [NSApp run] has returned.
struct Handoff {
    std::mutex mu;
    std::condition_variable cv;
    std::optional<int> code;
    bool main_returned{false};
};

/// A thread that is joined when its owner goes. Built before the thread starts, so no path leaves a
/// joinable std::thread behind.
class JoiningThread {
public:
    JoiningThread() = default;
    JoiningThread(const JoiningThread&) = delete;
    JoiningThread& operator=(const JoiningThread&) = delete;
    ~JoiningThread() {
        if (thread_.joinable())
            thread_.join();
    }
    template <typename Body> void start(Body&& body) { thread_ = std::thread{std::forward<Body>(body)}; }

private:
    std::thread thread_;
};

/// The session loop, then the stop of the main thread's event loop.
void run_loop(const std::shared_ptr<Handoff>& handoff) {
    const int code = yuzu::agent::run_mac_session_helper();
    {
        const std::lock_guard lock{handoff->mu};
        handoff->code = code;
    }
    // [NSApp stop:] takes effect only after an event, so one is posted at the front of the queue.
    dispatch_async(dispatch_get_main_queue(), ^{
        contained(
            [] {
                [NSApp stop:nil];
                NSEvent* wake = [NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                                   location:NSZeroPoint
                                              modifierFlags:0
                                                  timestamp:0
                                               windowNumber:0
                                                    context:nil
                                                    subtype:0
                                                      data1:0
                                                      data2:0];
                [NSApp postEvent:wake atStart:YES];
            },
            [] {});
    });
    std::unique_lock lock{handoff->mu};
    if (!handoff->cv.wait_for(lock, kMacMainStopBound, [&] { return handoff->main_returned; }))
        yuzu::agent::hard_exit(code);
}

} // namespace

int main(int argc, char** argv) {
    (void)argv;
    if (argc != 1)
        return kExitBadArguments;
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];

        const auto handoff = std::make_shared<Handoff>();
        JoiningThread loop;
        loop.start([handoff] { run_loop(handoff); });

        [NSApp run];

        std::optional<int> code;
        {
            const std::lock_guard lock{handoff->mu};
            handoff->main_returned = true;
            code = handoff->code;
        }
        handoff->cv.notify_all();
        if (!code)
            yuzu::agent::hard_exit(kExitLoopLost); // the loop thread is still running: nothing can join it
        return *code;
    }
}
