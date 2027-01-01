/**
 * test_macos_firmlinks_read.cpp -- yuzu::agent::read_macos_firmlinks_for_test.
 *
 * Load-bearing cases: a completed reader's verified pairs come back as copies; a reader that throws, or that
 * answers no list, leaves no list (never an empty verified one); a reader that NEVER returns still gives the caller
 * its thread back inside the deadline (TimedOut), a second call while it is blocked is Abandoned without a second
 * reader being started, and once the reader returns the next call completes; a second call while a HEALTHY reader
 * is in flight waits for it inside its own deadline (ADR-3008 D2), answers Busy only when that deadline passes, and
 * reads normally once the first finishes; the worker is handed a copy of the mount points.
 *
 * The reader is injected, so nothing here opens a file or names a host path. No sleep is used as synchronisation:
 * ordering comes from promises, and recovery is awaited with yuzu::test::spin_until. Anything an abandonable reader
 * touches is captured BY VALUE.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/macos_firmlinks_read.hpp>

#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::read_macos_firmlinks_for_test;
using yuzu::shared::Firmlink;

namespace {

using Pairs = std::optional<std::vector<Firmlink>>;

const std::vector<std::string> kMounts{"/", "/System/Volumes/Data"};

/// A healthy read held in flight on the test slot until release(). The destructor releases and joins, so a failing
/// REQUIRE never leaves a worker wedged. Everything the abandonable reader touches is captured BY VALUE.
class HeldRead {
public:
    HeldRead() : gate_f_(gate_.get_future().share()), finished_(std::make_shared<std::atomic<bool>>(false)) {
        auto entered = std::make_shared<std::promise<void>>();
        running_ = entered->get_future();
        thread_ = std::thread([this, entered] {
            result = read_macos_firmlinks_for_test(
                kMounts, kMounts, 30000ms, [gate = gate_f_, entered, done = finished_](const std::vector<std::string>&, const std::vector<std::string>&) -> Pairs {
                    entered->set_value();
                    gate.wait();
                    done->store(true);
                    return std::vector<Firmlink>{};
                });
        });
        const bool entered_in_time = running_.wait_for(5s) == std::future_status::ready;
        if (!entered_in_time)
            release(); // a throwing constructor never runs the destructor, and a joinable thread member would terminate
        REQUIRE(entered_in_time);
    }
    ~HeldRead() { release(); }
    HeldRead(const HeldRead&) = delete;
    HeldRead& operator=(const HeldRead&) = delete;

    void release() {
        if (!open_) {
            open_ = true;
            gate_.set_value();
        }
        if (thread_.joinable())
            thread_.join();
    }
    /// True once the held reader has returned (set before the slot is released).
    std::shared_ptr<std::atomic<bool>> finished() const { return finished_; }

    yuzu::agent::FirmlinksRead result;

private:
    std::promise<void> gate_;
    std::shared_future<void> gate_f_;
    std::future<void> running_;
    std::shared_ptr<std::atomic<bool>> finished_;
    std::thread thread_;
    bool open_ = false;
};

} // namespace

TEST_CASE("read_macos_firmlinks returns a completed reader's pairs", "[firmlinks][agent]") {
    auto seen = std::make_shared<std::vector<std::string>>(); // by value: the reader is abandonable
    auto filter = std::make_shared<std::vector<std::string>>();
    const std::vector<std::string> pair_mounts{"/"};
    const auto r = read_macos_firmlinks_for_test(
        kMounts, pair_mounts, 5000ms,
        [seen, filter](const std::vector<std::string>& mounts, const std::vector<std::string>& pairs) -> Pairs {
            *seen = mounts;
            *filter = pairs;
            return std::vector<Firmlink>{{"/Applications", "Applications"}, {"/Users", "Users"}};
        });
    REQUIRE(r.status == BoundedStatus::Completed);
    REQUIRE(r.verified.has_value());
    REQUIRE(r.verified->size() == 2);
    CHECK((*r.verified)[0].system == "/Applications");
    CHECK((*r.verified)[0].data == "Applications");
    CHECK((*r.verified)[1].system == "/Users");
    CHECK(*seen == kMounts);
    CHECK(*filter == pair_mounts);
}

TEST_CASE("a verified list that is empty stays an answer, a list not read stays no answer", "[firmlinks][agent]") {
    const auto verified_none = read_macos_firmlinks_for_test(
        kMounts, kMounts, 5000ms, [](const std::vector<std::string>&, const std::vector<std::string>&) -> Pairs { return std::vector<Firmlink>{}; });
    REQUIRE(verified_none.status == BoundedStatus::Completed);
    REQUIRE(verified_none.verified.has_value());
    CHECK(verified_none.verified->empty());

    const auto unread = read_macos_firmlinks_for_test(
        kMounts, kMounts, 5000ms, [](const std::vector<std::string>&, const std::vector<std::string>&) -> Pairs { return std::nullopt; });
    CHECK(unread.status == BoundedStatus::Completed);
    CHECK_FALSE(unread.verified.has_value());
}

TEST_CASE("a reader that throws leaves no list", "[firmlinks][agent]") {
    const auto r = read_macos_firmlinks_for_test(
        kMounts, kMounts, 5000ms, [](const std::vector<std::string>&, const std::vector<std::string>&) -> Pairs { throw std::runtime_error("boom"); });
    CHECK_FALSE(r.verified.has_value());
}

TEST_CASE("the worker owns its mount points", "[firmlinks][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    yuzu::test::ScopeExit opener{release};
    auto gate_f = gate.get_future().share();
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto seen_after = std::make_shared<std::pair<std::vector<std::string>, std::vector<std::string>>>();

    const std::vector<std::string> pairs{"/", "/pairs-only"}; // unlike kMounts: one list copied for both shows
    std::vector<std::string> caller_mounts = kMounts;
    std::vector<std::string> caller_pairs = pairs;
    const auto r = read_macos_firmlinks_for_test(
        caller_mounts, caller_pairs, 200ms,
        [gate_f, entered, seen_after](const std::vector<std::string>& m, const std::vector<std::string>& p) -> Pairs {
            entered->set_value();
            gate_f.wait();
            *seen_after = {m, p}; // read after the caller has returned and mutated its own vectors
            return std::nullopt;
        });
    CHECK(r.status == BoundedStatus::TimedOut);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);
    caller_mounts.assign(3, "/changed"); // the worker still holds the mount points it was given
    caller_pairs.assign(3, "/changed");
    release();
    CHECK(yuzu::test::spin_until([&] {
        const auto next = read_macos_firmlinks_for_test(
            kMounts, kMounts, 5000ms, [](const std::vector<std::string>&, const std::vector<std::string>&) -> Pairs { return std::nullopt; });
        return next.status == BoundedStatus::Completed;
    }));
    CHECK(seen_after->first == kMounts);
    CHECK(seen_after->second == pairs);
}

TEST_CASE("a blocked reader times out, blocks a second call (Abandoned), then recovers", "[firmlinks][agent]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it would hold the slot and turn every later test into
    // Busy/Abandoned. Declared AFTER the promise it opens.
    yuzu::test::ScopeExit opener{release};
    auto gate_f = gate.get_future().share();
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto readers_started = std::make_shared<std::atomic<int>>(0);

    const auto t0 = std::chrono::steady_clock::now();
    const auto r1 = read_macos_firmlinks_for_test(
        kMounts, kMounts, 300ms, [gate_f, entered, readers_started](const std::vector<std::string>&, const std::vector<std::string>&) -> Pairs {
            ++*readers_started;
            entered->set_value();
            gate_f.wait();
            return std::nullopt;
        });
    const auto took = std::chrono::steady_clock::now() - t0;
    CHECK(r1.status == BoundedStatus::TimedOut); // the caller got its thread back
    CHECK_FALSE(r1.verified.has_value());
    CHECK(took < 5s);
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    // The worker is still blocked past a deadline: a second call is told so, and no reader is started.
    const auto r2 = read_macos_firmlinks_for_test(kMounts, kMounts, 300ms,
                                                  [readers_started](const std::vector<std::string>&, const std::vector<std::string>&) -> Pairs {
                                                      ++*readers_started;
                                                      return std::nullopt;
                                                  });
    CHECK(r2.status == BoundedStatus::Abandoned);
    CHECK_FALSE(r2.verified.has_value());
    CHECK(readers_started->load() == 1);

    // The worker returns and releases the slot itself: the next call reads normally.
    release();
    BoundedStatus st = BoundedStatus::Abandoned;
    std::size_t count = 0;
    CHECK(yuzu::test::spin_until([&] {
        const auto r3 = read_macos_firmlinks_for_test(
            kMounts, kMounts, 5000ms, [](const std::vector<std::string>&, const std::vector<std::string>&) -> Pairs {
                return std::vector<Firmlink>{{"/Library", "Library"}};
            });
        st = r3.status;
        count = r3.verified ? r3.verified->size() : 0;
        return st != BoundedStatus::Abandoned && st != BoundedStatus::Busy;
    }));
    CHECK(st == BoundedStatus::Completed);
    CHECK(count == 1);
}

TEST_CASE("a second caller waits behind a healthy read for its own deadline", "[firmlinks][agent]") {
    HeldRead held;
    const auto began = std::chrono::steady_clock::now();
    const auto second = read_macos_firmlinks_for_test(
        kMounts, kMounts, 100ms, [](const std::vector<std::string>&, const std::vector<std::string>&) -> Pairs { return std::nullopt; });
    // Busy, not Abandoned (the holder is healthy), and only after this caller's own deadline: a lower bound, which
    // a loaded host cannot fail. A call that answered at once would be the degraded answer D2 rules out.
    CHECK(second.status == BoundedStatus::Busy);
    CHECK_FALSE(second.verified.has_value());
    CHECK(std::chrono::steady_clock::now() - began >= 100ms);
    held.release();
    CHECK(held.result.status == BoundedStatus::Completed);
}

TEST_CASE("a second caller is answered once the healthy read before it finishes", "[firmlinks][agent]") {
    HeldRead held;
    auto first_done_when_run = std::make_shared<std::atomic<bool>>(false);
    yuzu::agent::FirmlinksRead second;
    std::thread caller([&second, first_done = held.finished(), first_done_when_run] {
        second = read_macos_firmlinks_for_test(
            kMounts, kMounts, 30000ms, [first_done, first_done_when_run](const std::vector<std::string>&, const std::vector<std::string>&) -> Pairs {
                first_done_when_run->store(first_done->load());
                return std::vector<Firmlink>{{"/Library", "Library"}};
            });
    });
    held.release();
    caller.join();
    REQUIRE(second.status == BoundedStatus::Completed);
    REQUIRE(second.verified.has_value());
    CHECK(second.verified->size() == 1);
    // The second reader ran only after the first had returned: it never overlapped it.
    CHECK(first_done_when_run->load());
}
