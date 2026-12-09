/**
 * test_session_bridge_mac_state.cpp -- the concurrency core of the macOS session channel
 * (session_bridge_mac_state.hpp): FrameInbox, AckWaiter, PeerWaiters and contained(). No XPC type is
 * used, so every case runs on every OS. Every wait in a test is bounded and FAILS when it expires; no
 * test sleeps to let another thread get ahead.
 */

#include <catch2/catch_test_macros.hpp>

#include "session_bridge_mac_state.hpp"

#include <chrono>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::agent;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

constexpr auto kTestBound = 10s; // a wait that should return at once; expiry is a failure

template <typename T> bool ready_in_time(std::future<T>& f) {
    return f.wait_for(kTestBound) == std::future_status::ready;
}

std::string drain(FrameInbox& inbox, std::size_t buffer_size, std::size_t total) {
    std::string out;
    std::vector<std::byte> buffer(buffer_size);
    while (out.size() < total) {
        const auto r = inbox.pop_into(buffer, Clock::now() + kTestBound);
        REQUIRE(r.status == ChannelStatus::ok);
        out.append(reinterpret_cast<const char*>(buffer.data()), r.bytes);
    }
    return out;
}

} // namespace

TEST_CASE("FrameInbox: bytes of two frames come out in order across partial reads",
          "[session_bridge][mac_state]") {
    FrameInbox inbox{64};
    REQUIRE(inbox.push_wait("AAAAAAAAAA", Clock::now() + kTestBound) == PushResult::pushed);
    REQUIRE(inbox.push_wait("BBBBBBBBBB", Clock::now() + kTestBound) == PushResult::pushed);
    CHECK(drain(inbox, 4, 20) == "AAAAAAAAAABBBBBBBBBB");
}

TEST_CASE("FrameInbox: close wakes a blocked pop, which answers closed", "[session_bridge][mac_state]") {
    auto inbox = std::make_shared<FrameInbox>(64);
    std::promise<void> started;
    auto reader = std::async(std::launch::async, [&] {
        std::byte buffer[8];
        started.set_value();
        return inbox->pop_into(buffer, Clock::time_point::max()); // no deadline: only close ends it
    });
    started.get_future().wait();
    inbox->close();
    REQUIRE(ready_in_time(reader));
    CHECK(reader.get().status == ChannelStatus::closed);
}

TEST_CASE("FrameInbox: frames queued before close are returned before closed",
          "[session_bridge][mac_state]") {
    FrameInbox inbox{64};
    REQUIRE(inbox.push_wait("hello", Clock::now() + kTestBound) == PushResult::pushed);
    inbox.close();
    inbox.close(); // idempotent
    CHECK(drain(inbox, 16, 5) == "hello");
    std::byte buffer[4];
    CHECK(inbox.pop_into(buffer, Clock::now() + kTestBound).status == ChannelStatus::closed);
}

TEST_CASE("FrameInbox: a push_wait on a full inbox returns only after a pop makes room",
          "[session_bridge][mac_state]") {
    auto inbox = std::make_shared<FrameInbox>(20);
    REQUIRE(inbox->push_wait("AAAAAAAAAA", Clock::now() + kTestBound) == PushResult::pushed);
    REQUIRE(inbox->push_wait("BBBBBBBBBB", Clock::now() + kTestBound) == PushResult::pushed);

    // Full: a push that may not wait is not taken.
    CHECK(inbox->push_wait("CCCCCCCCCC", Clock::now()) == PushResult::timeout);

    std::promise<void> started;
    auto pusher = std::async(std::launch::async, [&] {
        started.set_value();
        return inbox->push_wait("CCCCCCCCCC", Clock::now() + kTestBound);
    });
    started.get_future().wait();
    CHECK(drain(*inbox, 10, 10) == "AAAAAAAAAA"); // room
    REQUIRE(ready_in_time(pusher));
    CHECK(pusher.get() == PushResult::pushed);
    CHECK(drain(*inbox, 10, 20) == "BBBBBBBBBBCCCCCCCCCC");
}

TEST_CASE("FrameInbox: close releases a blocked push_wait, and a push_wait after close is refused",
          "[session_bridge][mac_state]") {
    auto inbox = std::make_shared<FrameInbox>(10);
    REQUIRE(inbox->push_wait("AAAAAAAAAA", Clock::now() + kTestBound) == PushResult::pushed);
    std::promise<void> started;
    auto pusher = std::async(std::launch::async, [&] {
        started.set_value();
        return inbox->push_wait("BBBBBBBBBB", Clock::time_point::max());
    });
    started.get_future().wait();
    inbox->close();
    REQUIRE(ready_in_time(pusher));
    CHECK(pusher.get() == PushResult::closed);
    CHECK(inbox->push_wait("C", Clock::now() + kTestBound) == PushResult::closed);
}

TEST_CASE("FrameInbox: pop answers timeout at the deadline", "[session_bridge][mac_state]") {
    FrameInbox inbox{64};
    std::byte buffer[4];
    const auto r = inbox.pop_into(buffer, Clock::now());
    CHECK(r.status == ChannelStatus::timeout);
    CHECK(r.bytes == 0);
}

TEST_CASE("FrameInbox: the last owner may go while a pusher still holds the shared state",
          "[session_bridge][mac_state]") {
    auto inbox = std::make_shared<FrameInbox>(10);
    REQUIRE(inbox->push_wait("AAAAAAAAAA", Clock::now() + kTestBound) == PushResult::pushed);
    std::promise<void> started;
    auto pusher = std::async(std::launch::async, [held = inbox, &started] {
        started.set_value();
        return held->push_wait("BBBBBBBBBB", Clock::time_point::max());
    });
    started.get_future().wait();
    inbox->close();
    inbox.reset(); // the owner is gone; the pusher's copy keeps the state alive
    REQUIRE(ready_in_time(pusher));
    CHECK(pusher.get() == PushResult::closed);
}

TEST_CASE("AckWaiter: an ack releases the waiter with ok; a closed settle with closed; the first wins",
          "[session_bridge][mac_state]") {
    SECTION("ack") {
        AckWaiter w;
        w.settle(AckResult::ok);
        CHECK(w.wait(Clock::now() + kTestBound) == AckResult::ok);
    }
    SECTION("closed") {
        AckWaiter w;
        w.settle(AckResult::closed);
        CHECK(w.wait(Clock::now() + kTestBound) == AckResult::closed);
    }
    SECTION("the first settle wins") {
        AckWaiter w;
        w.settle(AckResult::closed);
        w.settle(AckResult::ok);
        CHECK(w.wait(Clock::now() + kTestBound) == AckResult::closed);
    }
    SECTION("a settle from another thread releases a blocked wait") {
        auto w = std::make_shared<AckWaiter>();
        std::promise<void> started;
        auto waiting = std::async(std::launch::async, [w, &started] {
            started.set_value();
            return w->wait(Clock::time_point::max());
        });
        started.get_future().wait();
        w->settle(AckResult::ok);
        REQUIRE(ready_in_time(waiting));
        CHECK(waiting.get() == AckResult::ok);
    }
}

TEST_CASE("AckWaiter: wait answers timeout at the deadline when no reply comes, and a late settle is "
          "harmless",
          "[session_bridge][mac_state]") {
    auto waiter = std::make_shared<AckWaiter>();
    const auto reply_block = waiter; // the reply block holds the state
    CHECK(waiter->wait(Clock::now()) == AckResult::timeout);
    waiter.reset(); // the sender has returned and let go of it
    reply_block->settle(AckResult::ok); // the reply arrives after the wait: nothing to wake
    reply_block->settle(AckResult::closed);
    SUCCEED();
}

namespace {

/// A peer that counts how many exist, so a test sees one destroyed.
struct CountedPeer {
    int* alive;
    explicit CountedPeer(int* counter) : alive{counter} { ++*alive; }
    CountedPeer(CountedPeer&& other) noexcept : alive{std::exchange(other.alive, nullptr)} {}
    CountedPeer(const CountedPeer&) = delete;
    CountedPeer& operator=(const CountedPeer&) = delete;
    CountedPeer& operator=(CountedPeer&&) = delete;
    ~CountedPeer() {
        if (alive != nullptr)
            --*alive;
    }
};

} // namespace

TEST_CASE("PeerWaiters: a delivery for the waiting uid is returned; one for another uid is refused",
          "[session_bridge][mac_state]") {
    int alive = 0;
    PeerWaiters<CountedPeer> waiters;
    auto slot = waiters.expect(501);
    REQUIRE(slot.has_value());

    CountedPeer other{&alive};
    CHECK_FALSE(waiters.deliver(502, other)); // nobody expects 502
    CHECK(other.alive == &alive);             // and the peer is still the caller's

    CountedPeer mine{&alive};
    CHECK(waiters.deliver(501, mine));
    CHECK(mine.alive == nullptr); // moved to the slot
    auto arrived = slot->wait(Clock::now() + kTestBound);
    REQUIRE(arrived.has_value());
    CHECK(arrived->alive == &alive);
}

TEST_CASE("PeerWaiters: wait returns at the deadline when no peer comes, and the slot is gone afterwards",
          "[session_bridge][mac_state]") {
    int alive = 0;
    PeerWaiters<CountedPeer> waiters;
    {
        auto slot = waiters.expect(501);
        REQUIRE(slot.has_value());
        CHECK_FALSE(waiters.expect(501).has_value()); // two starts for one user
        CHECK_FALSE(slot->wait(Clock::now()).has_value());
    }
    CountedPeer late{&alive};
    CHECK_FALSE(waiters.deliver(501, late)); // the slot went with its start
    CHECK(late.alive == &alive);
    CHECK(waiters.expect(501).has_value()); // and the user may be expected again
}

TEST_CASE("PeerWaiters: a peer that arrived and was never taken goes with its slot",
          "[session_bridge][mac_state]") {
    int alive = 0;
    PeerWaiters<CountedPeer> waiters;
    {
        auto slot = waiters.expect(501);
        REQUIRE(slot.has_value());
        CountedPeer arrived{&alive};
        REQUIRE(waiters.deliver(501, arrived));
        CHECK(alive == 1);
    }
    CHECK(alive == 0);
}

TEST_CASE("PeerWaiters: a delivery from another thread releases a blocked wait",
          "[session_bridge][mac_state]") {
    int alive = 0;
    PeerWaiters<CountedPeer> waiters;
    auto slot = waiters.expect(501);
    REQUIRE(slot.has_value());
    std::promise<void> started;
    auto waiting = std::async(std::launch::async, [&] {
        started.set_value();
        return slot->wait(Clock::time_point::max()).has_value();
    });
    started.get_future().wait();
    CountedPeer peer{&alive};
    REQUIRE(waiters.deliver(501, peer));
    REQUIRE(ready_in_time(waiting));
    CHECK(waiting.get());
}

TEST_CASE("contained: a throwing body runs the failure action and nothing escapes",
          "[session_bridge][mac_state]") {
    SECTION("a throwing body") {
        bool failed = false;
        contained([] { throw std::runtime_error{"boom"}; }, [&] { failed = true; });
        CHECK(failed);
    }
    SECTION("a throw of a type that is not an exception") {
        bool failed = false;
        contained([] { throw 42; }, [&] { failed = true; });
        CHECK(failed);
    }
    SECTION("a failure action that throws too") {
        contained([] { throw std::runtime_error{"boom"}; }, [] { throw std::runtime_error{"again"}; });
        SUCCEED();
    }
    SECTION("a body that returns does not run the failure action") {
        bool ran = false;
        bool failed = false;
        contained([&] { ran = true; }, [&] { failed = true; });
        CHECK(ran);
        CHECK_FALSE(failed);
    }
}
