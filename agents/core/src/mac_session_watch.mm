// mac_session_watch.mm -- the macOS console-user watch (mac_session_watch.hpp): the thin OS shell.
//
// A SystemConfiguration dynamic-store notification on State:/Users/ConsoleUser is delivered on the watch's own // personal-data-ok: a SystemConfiguration key name, not a home path
// serial queue and calls SessionWatchGate::fire(). Every store call, set-up and teardown alike, runs on that
// queue, so a configd that does not answer blocks the queue and never an agent thread.
//
//   * The store's context retain and release callbacks hold a reference to the gate, so the callback's info
//     is alive for as long as the store can call back, whatever the watch's owner has done.
//   * The subscription is a guard built straight after the subscribe succeeded: its destructor unsubscribes
//     with SCDynamicStoreSetDispatchQueue(store, nullptr), the documented way to stop notifications, and its
//     ScopedCFRef member then releases the store. Nothing unsubscribes or releases outside a destructor or
//     the context's release callback.
//   * The queue is serial and first-in first-out, so the set-up block always runs before the teardown block.
//
// ARC owns every Objective-C and dispatch object. Every block body and the C callback start with contained():
// nothing thrown reaches the library's frames.

#include "mac_session_watch.hpp"

#include <yuzu/agent/scoped_cfref.hpp>

#include <spdlog/spdlog.h>

#include <SystemConfiguration/SystemConfiguration.h>
#include <dispatch/dispatch.h>

#include <memory>
#include <utility>

#include <contained.hpp>

namespace yuzu::agent {

namespace {

using shared::contained;

/// The key whose change is the console user changing. A SystemConfiguration key name, not a home path.
#define YUZU_CONSOLE_USER_KEY CFSTR("State:/Users/ConsoleUser") // personal-data-ok: a SystemConfiguration key name, not a home path

/// What the store's callback receives as `info`: a reference to the gate.
struct GateBox {
    std::shared_ptr<SessionWatchGate> gate;
};

const void* retain_box(const void* info) {
    return new GateBox{*static_cast<const GateBox*>(info)}; // the store owns this copy until release_box
}

void release_box(const void* info) {
    const std::unique_ptr<GateBox> adopted{static_cast<GateBox*>(const_cast<void*>(info))};
}

/// The store's callback, and the one thing a delivery does: fire the gate.
void on_change(SCDynamicStoreRef, CFArrayRef, void* info) {
    contained([&] { static_cast<GateBox*>(info)->gate->fire(); }, [&] {});
}

/// A live subscription: the store, notifying on a queue. Built only after the subscribe succeeded.
class Subscription {
public:
    explicit Subscription(ScopedCFRef<SCDynamicStoreRef> store) : store_{std::move(store)} {}
    Subscription(const Subscription&) = delete;
    Subscription& operator=(const Subscription&) = delete;
    ~Subscription() { SCDynamicStoreSetDispatchQueue(store_.get(), nullptr); } // then store_ releases the store

private:
    ScopedCFRef<SCDynamicStoreRef> store_;
};

/// The subscription, touched only by the watch's queue.
struct SubscriptionSlot {
    std::unique_ptr<Subscription> subscription;
};

void set_up(const std::shared_ptr<SessionWatchGate>& gate, const std::shared_ptr<SubscriptionSlot>& slot,
            dispatch_queue_t queue) {
    GateBox box{gate};
    SCDynamicStoreContext context{0, &box, retain_box, release_box, nullptr};
    ScopedCFRef<SCDynamicStoreRef> store{
        SCDynamicStoreCreate(kCFAllocatorDefault, CFSTR("yuzu-session-watch"), on_change, &context)};
    if (!store) {
        spdlog::warn("session bridge: the console-user watch could not open the dynamic store");
        return;
    }
    const void* keys[] = {YUZU_CONSOLE_USER_KEY};
    ScopedCFRef<CFArrayRef> watched{CFArrayCreate(kCFAllocatorDefault, keys, 1, &kCFTypeArrayCallBacks)};
    if (!watched || !SCDynamicStoreSetNotificationKeys(store.get(), watched.get(), nullptr)) {
        spdlog::warn("session bridge: the console-user watch could not name its key");
        return;
    }
    if (!SCDynamicStoreSetDispatchQueue(store.get(), queue)) {
        spdlog::warn("session bridge: the console-user watch could not subscribe");
        return;
    }
    slot->subscription = std::make_unique<Subscription>(std::move(store));
}

} // namespace

struct MacSessionWatch::Impl {
    explicit Impl(SessionWatchFn fn)
        : gate{std::make_shared<SessionWatchGate>(fn)}, slot{std::make_shared<SubscriptionSlot>()},
          queue{dispatch_queue_create("com.yuzu.session-watch", DISPATCH_QUEUE_SERIAL)} {}
    const std::shared_ptr<SessionWatchGate> gate;
    const std::shared_ptr<SubscriptionSlot> slot;
    dispatch_queue_t const queue;
};

MacSessionWatch::MacSessionWatch(SessionWatchFn fn) : impl_{std::make_unique<Impl>(fn)} {
    const auto gate = impl_->gate;
    const auto slot = impl_->slot;
    const dispatch_queue_t queue = impl_->queue;
    dispatch_async(queue, ^{
        contained([&] { set_up(gate, slot, queue); }, [&] { spdlog::warn("session bridge: the console-user watch failed to start"); });
    });
}

MacSessionWatch::~MacSessionWatch() {
    impl_->gate->close(); // no store call: returns once a fire in flight has returned
    const auto slot = impl_->slot;
    dispatch_async(impl_->queue, ^{
        contained([&] { slot->subscription.reset(); }, [&] {});
    });
}

void MacSessionWatch::deliver_for_test() {
    const auto gate = impl_->gate;
    dispatch_async(impl_->queue, ^{
        contained(
            [&] {
                GateBox box{gate};
                on_change(nullptr, nullptr, &box);
            },
            [&] {});
    });
}

} // namespace yuzu::agent
