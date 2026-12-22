/**
 * test_device_identity_win.cpp -- the pure Windows `domain` decision
 * (device_identity_win.hpp). Runs on every host.
 */

#include "device_identity_win.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <string>
#include <vector>

using yuzu::agent::BoundedStatus;
using yuzu::agent::win::JoinInfoRead;
using yuzu::device_identity::win::domain_answer;
using Rows = std::vector<std::string>;

namespace {

JoinInfoRead answered(std::string name, std::uint32_t join_status) {
    return {BoundedStatus::Completed, 0, true, std::move(name), join_status};
}

} // namespace

TEST_CASE("domain_answer: joined is true only for a domain join",
          "[device_identity][win][bounded_os_call]") {
    for (std::uint32_t join_status = 0; join_status <= 4; ++join_status) {
        const auto a = domain_answer(answered("corp.example.com", join_status));
        CHECK(a.rc == 0);
        CHECK(a.rows ==
              Rows{"domain|corp.example.com", join_status == 3 ? "joined|true" : "joined|false"});
    }
}

TEST_CASE("domain_answer: an empty name reads N/A", "[device_identity][win][bounded_os_call]") {
    const auto a = domain_answer(answered("", 3));
    CHECK(a.rc == 0);
    CHECK(a.rows == Rows{"domain|N/A", "joined|true"});
}

TEST_CASE("domain_answer: a nameless answer reads N/A and false at rc 0",
          "[device_identity][win][bounded_os_call]") {
    const JoinInfoRead nameless{BoundedStatus::Completed, 0, false, "ignored", 3};
    const auto a = domain_answer(nameless);
    CHECK(a.rc == 0);
    CHECK(a.rows == Rows{"domain|N/A", "joined|false"});
    CHECK_FALSE(a.status);
}

TEST_CASE("domain_answer: an answered failure writes no row and names the Win32 code (#8801)",
          "[device_identity][win][bounded_os_call]") {
    const JoinInfoRead failed{BoundedStatus::Completed, 1717, true, "ignored", 3};
    const auto a = domain_answer(failed);
    CHECK(a.rc == 1);
    CHECK(a.rows.empty());
    REQUIRE(a.status);
    CHECK(a.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.status->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(a.status->provenance == "windows:device_identity:join_information:win32_1717");
}

TEST_CASE("domain_answer: a workgroup answer reads the name and false at rc 0",
          "[device_identity][win][bounded_os_call]") {
    const auto a = domain_answer(answered("WORKGROUP", 2));
    CHECK(a.rc == 0);
    CHECK(a.rows == Rows{"domain|WORKGROUP", "joined|false"});
    CHECK_FALSE(a.status);
}

TEST_CASE("domain_answer: an unanswered read gives no rows and rc 1",
          "[device_identity][win][bounded_os_call]") {
    for (const auto status : {BoundedStatus::TimedOut, BoundedStatus::Busy,
                              BoundedStatus::Abandoned, BoundedStatus::Rejected}) {
        auto read = answered("corp.example.com", 3);
        read.status = status;
        const auto a = domain_answer(read);
        CHECK(a.rc == 1);
        CHECK(a.rows.empty());
        CHECK_FALSE(a.status); // the shell forwards the bounded cause
    }
}
