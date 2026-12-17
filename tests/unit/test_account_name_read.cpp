/**
 * test_account_name_read.cpp -- yuzu::agent::read_account_names (account_name_read.hpp), with the
 * lookup and the clock injected through the seam.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/account_name_read.hpp>

#include "account_name_read_seam.hpp" // agents/core/src

#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std::chrono_literals;
using yuzu::agent::AccountNameRead;
using yuzu::agent::BoundedStatus;
using yuzu::agent::kMaxAccountNameIds;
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

} // namespace

TEST_CASE("a default AccountNameRead is not an answer",
          "[account_names][bounded_os_call][agent]") {
    const AccountNameRead read;
    CHECK(read.status != BoundedStatus::Completed);
    CHECK(read.list.names.empty());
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

