/**
 * test_account_name_read.cpp -- yuzu::agent::read_account_names (account_name_read.hpp). Every case
 * but the last injects the lookup and the clock through the seam.
 *
 * TEST-EFFICIENCY JUSTIFICATION (runtime depends on the host's account database): no fixture stands
 * in for the OS call itself, so one case asks it for this process's own id.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/account_name_read.hpp>

#include "account_name_read_seam.hpp" // agents/core/src

#include "test_helpers.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>

#include <sddl.h> // ConvertSidToStringSidA
#else
#include <unistd.h>
#endif

using namespace std::chrono_literals;
using yuzu::agent::AccountNameRead;
using yuzu::agent::BoundedStatus;
using yuzu::agent::kAccountNameDeadline;
using yuzu::agent::kMaxAccountNameIds;
using yuzu::agent::read_account_names;
using yuzu::shared::AccountName;
using Cause = yuzu::shared::AccountNameCause;

namespace {

using Lookup = std::function<AccountName(const std::string&)>;

const std::function<bool()> never = [] { return false; };

/// A well-formed owner id on this OS.
std::string id_text(int n) {
#ifdef _WIN32
    return "S-1-5-21-1-2-3-" + std::to_string(n);
#else
    return std::to_string(n);
#endif
}

AccountName named(std::string name) { return {std::move(name), 0}; }

AccountNameRead batch(const std::vector<std::string>& ids, const Lookup& lookup,
                      std::chrono::milliseconds deadline = 1h) {
    return yuzu::agent::read_account_names_for_test(ids, deadline, lookup, never);
}

/// The production slot is free again once the worker that held it has returned.
bool slot_recovers() {
    return yuzu::test::spin_until([] {
        return batch({}, [](const std::string&) { return AccountName{}; }).status ==
               BoundedStatus::Completed;
    });
}

} // namespace

TEST_CASE("a default AccountNameRead is not an answer",
          "[account_names][bounded_os_call][agent]") {
    const AccountNameRead read;
    CHECK(read.status != BoundedStatus::Completed);
    CHECK(read.list.names.empty());
}

TEST_CASE("account names: a spent deadline answers TimedOut and leaves the slot free",
          "[account_names][bounded_os_call][agent]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    const Lookup counting = [calls](const std::string&) {
        ++*calls;
        return named("a");
    };
    const auto spent = batch({id_text(1)}, counting, 0ms);
    CHECK(spent.status == BoundedStatus::TimedOut);
    CHECK(spent.list.names.empty());
    CHECK(batch({id_text(1)}, counting).status == BoundedStatus::Completed);
    CHECK(calls->load() == 1);
}

TEST_CASE("account names: a stalled lookup times out, is then abandoned, and its late answer "
          "reaches no caller",
          "[account_names][bounded_os_call][agent]") {
    auto gate = std::make_shared<std::promise<void>>();
    const std::shared_future<void> opened = gate->get_future().share();
    bool released = false;
    const auto release = [&] {
        if (!released) {
            released = true;
            gate->set_value();
        }
    };
    yuzu::test::ScopeExit opener{release};
    const Lookup stalled = [opened](const std::string&) {
        opened.wait();
        return named("late");
    };
    const auto first = batch({id_text(1)}, stalled, 50ms);
    CHECK(first.status == BoundedStatus::TimedOut);
    CHECK(first.list.names.empty());
    CHECK(batch({id_text(1)}, stalled).status == BoundedStatus::Abandoned);
    release();
    REQUIRE(slot_recovers());
    const auto after = batch({id_text(1)}, [](const std::string&) { return named("fresh"); });
    REQUIRE(after.status == BoundedStatus::Completed);
    REQUIRE(after.list.names.size() == 1);
    CHECK(after.list.names[0].name == "fresh");
}

TEST_CASE("account names: a call beside a healthy one waits inside its deadline, and is Busy when "
          "that ends first",
          "[account_names][bounded_os_call][agent]") {
    auto entered = std::make_shared<std::promise<void>>();
    auto entered_f = entered->get_future();
    auto gate = std::make_shared<std::promise<void>>();
    const std::shared_future<void> opened = gate->get_future().share();
    bool released = false;
    const auto release = [&] {
        if (!released) {
            released = true;
            gate->set_value();
        }
    };
    auto first = std::async(std::launch::async, [entered, opened] {
        return batch({id_text(1)}, [entered, opened](const std::string&) {
            entered->set_value();
            opened.wait();
            return named("first");
        });
    });
    yuzu::test::ScopeExit opener{release}; // runs before `first`'s destructor waits on the call
    REQUIRE(entered_f.wait_for(30s) == std::future_status::ready);
    const Lookup second = [](const std::string&) { return named("second"); };
    CHECK(batch({id_text(2)}, second, 50ms).status == BoundedStatus::Busy);
    auto waiting = std::async(std::launch::async, [second] { return batch({id_text(2)}, second); });
    release();
    CHECK(first.get().status == BoundedStatus::Completed);
    const auto waited = waiting.get();
    REQUIRE(waited.status == BoundedStatus::Completed);
    REQUIRE(waited.list.names.size() == 1);
    CHECK(waited.list.names[0].name == "second");
}

TEST_CASE("account names: ids past the cap are not_attempted and none is dropped",
          "[account_names][bounded_os_call][agent]") {
    auto calls = std::make_shared<std::atomic<std::size_t>>(0);
    const std::vector<std::string> ids(kMaxAccountNameIds + 3, id_text(7));
    const auto read = batch(ids, [calls](const std::string&) {
        ++*calls;
        return named("a");
    });
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.names.size() == ids.size());
    CHECK(calls->load() == kMaxAccountNameIds);
    CHECK(read.list.names[kMaxAccountNameIds - 1].name.has_value());
    for (std::size_t i = kMaxAccountNameIds; i < ids.size(); ++i)
        CHECK(read.list.names[i].name == std::unexpected(Cause::not_attempted));
    CHECK_FALSE(read.list.cut_time_budget);
}

TEST_CASE("account names: a spent time budget stops the batch and says so",
          "[account_names][bounded_os_call][agent]") {
    auto asked = std::make_shared<std::atomic<int>>(0);
    const auto read = yuzu::agent::read_account_names_for_test(
        std::vector<std::string>(5, id_text(1)), 1h,
        [](const std::string&) { return named("a"); }, [asked] { return ++*asked > 2; });
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.names.size() == 5);
    CHECK(read.list.cut_time_budget);
    CHECK(read.list.names[1].name == "a");
    for (std::size_t i = 2; i < 5; ++i)
        CHECK(read.list.names[i].name == std::unexpected(Cause::not_attempted));
}

TEST_CASE("account names: a lookup that throws fails its own id only",
          "[account_names][bounded_os_call][agent]") {
    const auto read = batch({id_text(1), id_text(2), id_text(3)}, [](const std::string& id) {
        if (id == id_text(2))
            throw std::runtime_error("lookup");
        return named("a");
    });
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.names.size() == 3);
    CHECK(read.list.names[0].name == "a");
    CHECK(read.list.names[1].name == std::unexpected(Cause::lookup_failed));
    CHECK(read.list.names[2].name == "a");
}

TEST_CASE("account names: a text that is not an id makes no lookup call",
          "[account_names][bounded_os_call][agent]") {
    auto calls = std::make_shared<std::atomic<int>>(0);
    const auto read = batch({"", "not an id", id_text(1)}, [calls](const std::string&) {
        ++*calls;
        return named("a");
    });
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.names.size() == 3);
    CHECK(calls->load() == 1);
    CHECK(read.list.names[0].name == std::unexpected(Cause::invalid_id));
    CHECK(read.list.names[1].name == std::unexpected(Cause::invalid_id));
    CHECK(read.list.names[2].name == "a");
}

TEST_CASE("account names: not_found, lookup_failed with its code and oversized stay distinct",
          "[account_names][bounded_os_call][agent]") {
    const auto read = batch({id_text(1), id_text(2), id_text(3), id_text(4), id_text(5)},
                            [](const std::string& id) -> AccountName {
                                if (id == id_text(1))
                                    return {std::unexpected(Cause::not_found), 0};
                                if (id == id_text(2))
                                    return {std::unexpected(Cause::lookup_failed), 13};
                                if (id == id_text(3))
                                    return {std::unexpected(Cause::oversized), 0};
                                return named(std::string(id == id_text(4) ? 256 : 257, 'a'));
                            });
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.names.size() == 5);
    CHECK(read.list.names[0].name == std::unexpected(Cause::not_found));
    CHECK(read.list.names[1].name == std::unexpected(Cause::lookup_failed));
    CHECK(read.list.names[1].os_error == 13);
    CHECK(read.list.names[2].name == std::unexpected(Cause::oversized));
    CHECK(read.list.names[3].name == std::string(256, 'a'));
    CHECK(read.list.names[4].name == std::unexpected(Cause::oversized));
}

#ifndef _WIN32
TEST_CASE("account names: the real lookup answers for this process's own uid",
          "[account_names][account_names_real][bounded_os_call][agent]") {
    const auto read = read_account_names({std::to_string(::getuid())}, kAccountNameDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.names.size() == 1);
    // A uid without a passwd entry is a real answer too (a container can run as one).
    if (read.list.names[0].name)
        CHECK_FALSE(read.list.names[0].name->empty());
    else
        CHECK(read.list.names[0].name.error() == Cause::not_found);
}
#else
TEST_CASE("account names: the real lookup answers for this process's own SID",
          "[account_names][account_names_real][bounded_os_call][agent]") {
    HANDLE raw = nullptr;
    REQUIRE(::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw));
    const std::unique_ptr<void, decltype(&::CloseHandle)> token{raw, &::CloseHandle};
    alignas(TOKEN_USER) unsigned char user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
    DWORD size = 0;
    REQUIRE(::GetTokenInformation(token.get(), TokenUser, user, sizeof user, &size));
    LPSTR text = nullptr;
    REQUIRE(::ConvertSidToStringSidA(reinterpret_cast<const TOKEN_USER*>(user)->User.Sid, &text));
    const std::unique_ptr<char, decltype(&::LocalFree)> sid{text, &::LocalFree};
    const auto read = read_account_names({std::string(sid.get())}, kAccountNameDeadline);
    REQUIRE(read.status == BoundedStatus::Completed);
    REQUIRE(read.list.names.size() == 1);
    REQUIRE(read.list.names[0].name.has_value());
    CHECK_FALSE(read.list.names[0].name->empty());
}
#endif
