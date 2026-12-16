/**
 * test_fs_walk_kept.cpp -- KeptLeg (agents/shared/fs_walk_kept.hpp): the holder that keeps one walk leg between two
 * dispatches of a plugin. A fake clock and a leg that records its own destruction; nothing real is opened.
 *
 * MUTATION NOTES (each assertion below FAILS if the named wiring is removed):
 *  - returning the held leg without comparing the key fails the key-change case: a plan for another root would
 *    continue the first plan's pass.
 *  - building the new leg ahead of destroying the old one fails the order case: both would hold their descriptors at
 *    once.
 *  - comparing the age with >= instead of > (or not at all) fails the boundary and expiry cases.
 *  - taking the time stamp only when a leg is built fails the sliding-window case: a leg used every four minutes
 *    would be dropped after five.
 */
#include <catch2/catch_test_macros.hpp>

#include <fs_walk_kept.hpp>

#include <chrono>
#include <string>
#include <vector>

using namespace std::chrono_literals;
using yuzu::shared::fs_walk::KeptLeg;

namespace {

using Clock = KeptLeg<int>::Clock;

// A leg that writes its birth and death to a shared log.
struct Leg {
    std::vector<std::string>* log;
    int id;
    Leg(std::vector<std::string>* l, int i) : log(l), id(i) { log->push_back("make " + std::to_string(id)); }
    Leg(Leg&& o) noexcept : log(o.log), id(o.id) { o.log = nullptr; }
    Leg(const Leg&) = delete;
    Leg& operator=(const Leg&) = delete;
    Leg& operator=(Leg&&) = delete;
    ~Leg() {
        if (log != nullptr)
            log->push_back("free " + std::to_string(id));
    }
};

struct Rig {
    std::vector<std::string> log;
    int made{0};
    Clock::time_point now{Clock::time_point{} + 1h};
    KeptLeg<Leg> held{5min};

    Leg& take(const std::string& key) {
        return held.take(key, now, [this] { return Leg{&log, ++made}; });
    }
};

} // namespace

TEST_CASE("KeptLeg: the same key within the idle limit returns the held leg", "[fs_walk][kept]") {
    Rig r;
    CHECK_FALSE(r.held.holds());
    const Leg* first = &r.take("plan");
    CHECK(r.held.holds());
    r.now += 4min;
    CHECK(&r.take("plan") == first);
    r.now += 4min; // 4 minutes since the last take, not 8 since the first: the window slides with use
    CHECK(&r.take("plan") == first);
    CHECK(r.made == 1);
    r.now += 5min; // exactly the limit still holds
    CHECK(&r.take("plan") == first);
    CHECK(r.made == 1);
}

TEST_CASE("KeptLeg: a changed key destroys the old leg first and then builds the new one", "[fs_walk][kept]") {
    Rig r;
    (void)r.take("a");
    CHECK(r.take("b").id == 2);
    CHECK(r.log == std::vector<std::string>{"make 1", "free 1", "make 2"});
    CHECK(r.take("a").id == 3); // and back: the first plan's leg is gone, not parked
    CHECK(r.log.back() == "make 3");
}

TEST_CASE("KeptLeg: a leg unused past the idle limit is replaced, and expired() says so before any take", "[fs_walk][kept]") {
    Rig r;
    CHECK_FALSE(r.held.expired(r.now)); // nothing held is never expired
    (void)r.take("plan");
    r.now += 5min;
    CHECK_FALSE(r.held.expired(r.now));
    r.now += 1s;
    CHECK(r.held.expired(r.now));
    CHECK(r.take("plan").id == 2);
    CHECK(r.log == std::vector<std::string>{"make 1", "free 1", "make 2"});
    CHECK_FALSE(r.held.expired(r.now));
}

TEST_CASE("KeptLeg: drop releases the leg and the holder is empty and reusable", "[fs_walk][kept]") {
    Rig r;
    (void)r.take("plan");
    r.held.drop();
    CHECK_FALSE(r.held.holds());
    CHECK(r.log == std::vector<std::string>{"make 1", "free 1"});
    r.held.drop(); // nothing held: a no-op
    CHECK(r.log.size() == 2);
    CHECK(r.take("plan").id == 2);
}

TEST_CASE("KeptLeg: destroying the holder releases the held leg", "[fs_walk][kept]") {
    std::vector<std::string> log;
    {
        KeptLeg<Leg> held{5min};
        (void)held.take("plan", Clock::time_point{} + 1h, [&log] { return Leg{&log, 1}; });
    }
    CHECK(log == std::vector<std::string>{"make 1", "free 1"});
}
