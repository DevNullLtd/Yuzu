/**
 * test_mac_gui_sessions.cpp -- the bounded read of the macOS graphical sessions
 * (agents/core/src/mac_gui_sessions.hpp).
 *
 * The injected-reader cases run on every OS and share the production process-wide slot, so the one
 * that blocks a reader opens its gate with a ScopeExit and waits for the slot to recover. Ordering
 * comes from promises; anything an abandonable reader touches is captured BY VALUE.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on a clock and thread creation): the deadline on a
 * detached worker is the property under test (one 200 ms wait, as in test_win_session_task.cpp).
 */

#include <catch2/catch_test_macros.hpp>

#include "mac_gui_sessions.hpp"

#include "test_helpers.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <vector>

#ifdef __APPLE__
#include <yuzu/agent/scoped_cfref.hpp>

#include <sys/stat.h>
#endif

using namespace std::chrono_literals;
using yuzu::agent::BoundedStatus;
using yuzu::agent::GuiSession;
using yuzu::agent::GuiSessionsRead;
using yuzu::agent::kGuiSessionsDeadline;
using yuzu::agent::parse_gui_sessions_for_test;
using yuzu::agent::read_gui_sessions;
using yuzu::agent::read_gui_sessions_for_test;

TEST_CASE("read_gui_sessions_for_test returns the injected rows", "[bounded_os_call][agent][mac_gui]") {
    const auto r = read_gui_sessions_for_test(5000ms, [] {
        GuiSessionsRead out;
        out.well_formed = true;
        out.sessions.push_back(GuiSession{501, 100015, "kim", true, true});
        return out;
    });
    REQUIRE(r.status == BoundedStatus::Completed);
    CHECK(r.well_formed);
    REQUIRE(r.sessions.size() == 1);
    CHECK(r.sessions[0].uid == 501);
    CHECK(r.sessions[0].asid == 100015);
    CHECK(r.sessions[0].user == "kim");
}

TEST_CASE("a never-returning reader times out, then Abandoned, then recovers",
          "[bounded_os_call][agent][mac_gui]") {
    std::promise<void> gate;
    bool gate_open = false;
    const auto release = [&] {
        if (!gate_open) {
            gate_open = true;
            gate.set_value();
        }
    };
    // A failing REQUIRE must not leave a worker wedged: it holds the process-wide slot.
    yuzu::test::ScopeExit opener{release};
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto calls = std::make_shared<std::atomic<int>>(0);
    const std::function<GuiSessionsRead()> stalled = [opened = gate.get_future().share(), entered,
                                                      calls] {
        if (++*calls == 1)
            entered->set_value();
        opened.wait();
        return GuiSessionsRead{};
    };

    const auto first = read_gui_sessions_for_test(200ms, stalled);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK_FALSE(first.well_formed); // no answer is never an empty usable list
    REQUIRE(entered_f.wait_for(5s) == std::future_status::ready);

    const auto second = read_gui_sessions_for_test(5000ms, stalled);
    CHECK(second.status == BoundedStatus::Abandoned);
    CHECK(calls->load() == 1);

    release();
    CHECK(yuzu::test::spin_until([] {
        return read_gui_sessions_for_test(5000ms, [] { return GuiSessionsRead{}; }).status ==
               BoundedStatus::Completed;
    }));
}

#ifdef __APPLE__
namespace {

using yuzu::agent::ScopedCFRef;

ScopedCFRef<CFNumberRef> cf_number(std::int64_t n) {
    return ScopedCFRef<CFNumberRef>{CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &n)};
}

/// A SessionInfo row from five values (borrowed: the dictionary retains them).
ScopedCFRef<CFDictionaryRef> cf_row(CFTypeRef uid, CFTypeRef asid, CFTypeRef user, CFTypeRef console,
                                    CFTypeRef done) {
    const void* keys[] = {CFSTR("kCGSSessionUserIDKey"), CFSTR("kCGSSessionAuditIDKey"),
                          CFSTR("kCGSSessionUserNameKey"), CFSTR("kCGSSessionOnConsoleKey"),
                          CFSTR("kCGSessionLoginDoneKey")};
    const void* values[] = {uid, asid, user, console, done};
    return ScopedCFRef<CFDictionaryRef>{CFDictionaryCreate(kCFAllocatorDefault, keys, values, 5,
                                                           &kCFTypeDictionaryKeyCallBacks,
                                                           &kCFTypeDictionaryValueCallBacks)};
}

ScopedCFRef<CFDictionaryRef> good_row(std::int64_t uid = 501) {
    const auto id = cf_number(uid);
    const auto asid = cf_number(100015);
    return cf_row(id.get(), asid.get(), CFSTR("kim"), kCFBooleanTrue, kCFBooleanTrue);
}

ScopedCFRef<CFArrayRef> cf_rows(const std::vector<ScopedCFRef<CFDictionaryRef>>& rows) {
    std::vector<const void*> items;
    for (const auto& row : rows)
        items.push_back(row.get());
    return ScopedCFRef<CFArrayRef>{CFArrayCreate(kCFAllocatorDefault, items.data(),
                                                 static_cast<CFIndex>(items.size()),
                                                 &kCFTypeArrayCallBacks)};
}

} // namespace

TEST_CASE("parse_gui_sessions_for_test: a good row parses", "[bounded_os_call][agent][mac_gui]") {
    std::vector<ScopedCFRef<CFDictionaryRef>> rows;
    rows.push_back(good_row());
    const auto r = parse_gui_sessions_for_test(cf_rows(rows).get());
    REQUIRE(r.well_formed);
    REQUIRE(r.sessions.size() == 1);
    CHECK(r.sessions[0].uid == 501);
    CHECK(r.sessions[0].asid == 100015);
    CHECK(r.sessions[0].user == "kim");
    CHECK(r.sessions[0].on_console);
    CHECK(r.sessions[0].login_done);
}

TEST_CASE("parse_gui_sessions_for_test: a wrong-typed value is not well formed",
          "[bounded_os_call][agent][mac_gui]") {
    const auto asid = cf_number(100015);
    std::vector<ScopedCFRef<CFDictionaryRef>> rows;
    rows.push_back(good_row());
    rows.push_back(cf_row(CFSTR("501"), asid.get(), CFSTR("lee"), kCFBooleanTrue, kCFBooleanFalse));
    const auto r = parse_gui_sessions_for_test(cf_rows(rows).get());
    CHECK_FALSE(r.well_formed);
    CHECK(r.sessions.empty()); // the good row before it is not kept
}

TEST_CASE("parse_gui_sessions_for_test: a negative uid is not well formed",
          "[bounded_os_call][agent][mac_gui]") {
    std::vector<ScopedCFRef<CFDictionaryRef>> rows;
    rows.push_back(good_row(-1));
    CHECK_FALSE(parse_gui_sessions_for_test(cf_rows(rows).get()).well_formed);
}

TEST_CASE("parse_gui_sessions_for_test: a uid above uint32 is not well formed",
          "[bounded_os_call][agent][mac_gui]") {
    std::vector<ScopedCFRef<CFDictionaryRef>> rows;
    rows.push_back(good_row(std::int64_t{4294967295} + 1));
    CHECK_FALSE(parse_gui_sessions_for_test(cf_rows(rows).get()).well_formed);
    rows.clear();
    rows.push_back(good_row(4294967295)); // the largest uint32 is accepted
    CHECK(parse_gui_sessions_for_test(cf_rows(rows).get()).well_formed);
}

TEST_CASE("parse_gui_sessions_for_test: 257 rows is not well formed, 256 is",
          "[bounded_os_call][agent][mac_gui]") {
    std::vector<ScopedCFRef<CFDictionaryRef>> rows;
    for (std::size_t i = 0; i < yuzu::agent::kMaxGuiRows; ++i)
        rows.push_back(good_row());
    CHECK(parse_gui_sessions_for_test(cf_rows(rows).get()).well_formed);
    rows.push_back(good_row());
    const auto r = parse_gui_sessions_for_test(cf_rows(rows).get());
    CHECK_FALSE(r.well_formed);
    CHECK(r.sessions.empty());
}

TEST_CASE("parse_gui_sessions_for_test: what is not an array answers unknown",
          "[bounded_os_call][agent][mac_gui]") {
    CHECK_FALSE(parse_gui_sessions_for_test(nullptr).well_formed);
    CHECK_FALSE(parse_gui_sessions_for_test(CFSTR("not an array")).well_formed);
}
#else
TEST_CASE("parse_gui_sessions_for_test answers unknown off macOS", "[bounded_os_call][agent][mac_gui]") {
    const auto r = parse_gui_sessions_for_test(nullptr);
    CHECK_FALSE(r.well_formed);
    CHECK(r.sessions.empty());
}
#endif

#ifdef __APPLE__
// The one automated run of the Core Foundation path: the real SystemConfiguration read and the row parse,
// on the real driver and the real slot, with the production deadline (ADR-3008 D3: the worker owns and
// frees every value it takes). It answers in microseconds and spawns no process.
//
// The reader cannot say why a list is unknown: a missing store and malformed data both answer the default
// struct, which the driver stamps Completed. So the condition for "someone is signed in" comes from
// outside it: /dev/console is owned by the console user, or by root at the login window. With a console
// user the read must be well formed and name that user on the console; with root the case skips by name.
namespace {

/// The bar a live read meets when `console_uid` is on the console.
bool live_read_meets_the_bar(const GuiSessionsRead& r, std::uint32_t console_uid) {
    if (r.status != BoundedStatus::Completed || !r.well_formed)
        return false;
    return std::ranges::any_of(r.sessions, [&](const GuiSession& session) {
        return session.uid == console_uid && session.on_console && !session.user.empty();
    });
}

} // namespace

TEST_CASE("read_gui_sessions against the real dynamic store names the console user on macOS",
          "[bounded_os_call][agent][mac_gui]") {
    struct stat console{};
    if (::stat("/dev/console", &console) != 0)
        SKIP("/dev/console cannot be read");
    if (console.st_uid == 0)
        SKIP("no console user: /dev/console is owned by root");
    const auto r = read_gui_sessions(kGuiSessionsDeadline);
    CHECK(r.status == BoundedStatus::Completed);
    CHECK(r.well_formed);
    CHECK(live_read_meets_the_bar(r, console.st_uid));
}

TEST_CASE("the live-read bar refuses an unknown answer and a list without the console user",
          "[bounded_os_call][agent][mac_gui]") {
    // The answer of a reader that could not read: the default struct, stamped Completed by the driver.
    const auto unknown = read_gui_sessions_for_test(5000ms, [] { return GuiSessionsRead{}; });
    REQUIRE(unknown.status == BoundedStatus::Completed);
    CHECK_FALSE(live_read_meets_the_bar(unknown, 501));

    const auto other_user = read_gui_sessions_for_test(5000ms, [] {
        GuiSessionsRead out;
        out.well_formed = true;
        out.sessions.push_back(GuiSession{502, 100016, "lee", false, true});
        return out;
    });
    REQUIRE(other_user.status == BoundedStatus::Completed);
    CHECK_FALSE(live_read_meets_the_bar(other_user, 501)); // well formed, but not the console user

    const auto console_user = read_gui_sessions_for_test(5000ms, [] {
        GuiSessionsRead out;
        out.well_formed = true;
        out.sessions.push_back(GuiSession{501, 100015, "kim", true, true});
        return out;
    });
    CHECK(live_read_meets_the_bar(console_user, 501));
}
#endif

#ifndef __APPLE__
TEST_CASE("read_gui_sessions answers Rejected off macOS", "[bounded_os_call][agent][mac_gui]") {
    const auto r = read_gui_sessions(5000ms);
    CHECK(r.status == BoundedStatus::Rejected);
    CHECK_FALSE(r.well_formed);
    CHECK(r.sessions.empty());
}
#endif
