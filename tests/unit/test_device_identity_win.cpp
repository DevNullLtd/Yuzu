/**
 * test_device_identity_win.cpp -- the pure Windows `domain`, `ou` and `site` decisions
 * (device_identity_win.hpp). Runs on every host.
 */

#include "device_identity_win.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <string>
#include <vector>

using yuzu::agent::BoundedStatus;
using yuzu::agent::win::JoinInfoRead;
using yuzu::agent::win::ComputerDnRead;
using yuzu::device_identity::win::domain_answer;
using yuzu::agent::win::DirectorySiteRead;
using yuzu::device_identity::win::ou_answer;
using yuzu::device_identity::win::site_answer;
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

TEST_CASE("domain_answer: a pipe or newline in the name is neutralised for the row",
          "[device_identity][win][bounded_os_call]") {
    const auto a = domain_answer(answered("corp|x\ny", 3));
    CHECK(a.rows == Rows{"domain|corp\\|x y", "joined|true"});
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

namespace {

ComputerDnRead dn_read(std::string dn, std::uint32_t win_error = 0,
                       BoundedStatus status = BoundedStatus::Completed) {
    return {status, win_error, std::move(dn)};
}

/// ou_answer over a join read and the DN read it would make; `calls` counts the DN reads.
auto ou_with(const JoinInfoRead& join, const ComputerDnRead& dn, int& calls) {
    return ou_answer(join, [&] {
        ++calls;
        return dn;
    });
}

} // namespace

TEST_CASE("ou_answer: not joined gives ou|N/A without a DN read",
          "[device_identity][win][bounded_os_call]") {
    const JoinInfoRead nameless{BoundedStatus::Completed, 0, false, "", 0};
    for (const auto& join : {answered("WORKGROUP", 2), answered("WORKGROUP", 1), nameless}) {
        int calls = 0;
        const auto a = ou_with(join, dn_read("CN=a,OU=b,DC=c"), calls);
        CHECK(a.rc == 0);
        CHECK(a.rows == Rows{"ou|N/A"});
        CHECK_FALSE(a.status);
        CHECK(calls == 0);
    }
}

TEST_CASE("ou_answer: an unanswered or failed join read gives no row and rc 1",
          "[device_identity][win][bounded_os_call]") {
    int calls = 0;
    auto unanswered = answered("corp.example.com", 3);
    unanswered.status = BoundedStatus::TimedOut;
    const auto a = ou_with(unanswered, dn_read("CN=a,OU=b,DC=c"), calls);
    CHECK(a.rc == 1);
    CHECK(a.rows.empty());
    CHECK_FALSE(a.status); // the shell forwards the bounded cause

    const JoinInfoRead failed{BoundedStatus::Completed, 1355, true, "corp.example.com", 3};
    const auto b = ou_with(failed, dn_read("CN=a,OU=b,DC=c"), calls);
    CHECK(b.rc == 1);
    CHECK(b.rows.empty());
    REQUIRE(b.status);
    CHECK(b.status->provenance == "windows:device_identity:join_information:win32_1355");
    CHECK(calls == 0);
}

TEST_CASE("ou_answer: joined with an unanswered or failed DN read gives no row and rc 1",
          "[device_identity][win][bounded_os_call]") {
    const auto joined = answered("corp.example.com", 3);
    int calls = 0;

    const auto timed_out = ou_with(joined, dn_read("", 0, BoundedStatus::TimedOut), calls);
    CHECK(timed_out.rc == 1);
    CHECK(timed_out.rows.empty());
    CHECK_FALSE(timed_out.status);

    const auto refused = ou_with(joined, dn_read("CN=a,OU=b,DC=c", 1355), calls);
    CHECK(refused.rc == 1);
    CHECK(refused.rows.empty());
    REQUIRE(refused.status);
    CHECK(refused.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(refused.status->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(refused.status->provenance == "windows:device_identity:computer_object_name:win32_1355");

    const auto empty = ou_with(joined, dn_read(""), calls);
    CHECK(empty.rc == 1);
    CHECK(empty.rows.empty());
    REQUIRE(empty.status);
    CHECK(empty.status->provenance == "windows:device_identity:computer_object_name:empty");
    CHECK(calls == 3);
}

TEST_CASE("ou_answer: the OU starts at the first OU= of the DN; none reads N/A",
          "[device_identity][win][bounded_os_call]") {
    const auto joined = answered("corp.example.com", 3);
    int calls = 0;
    const auto a =
        ou_with(joined, dn_read("CN=desk,OU=Workstations,OU=East,DC=corp,DC=example"), calls);
    CHECK(a.rc == 0);
    CHECK(a.rows == Rows{"ou|OU=Workstations,OU=East,DC=corp,DC=example"});

    const auto none = ou_with(joined, dn_read("CN=desk,CN=Computers,DC=corp,DC=example"), calls);
    CHECK(none.rc == 0);
    CHECK(none.rows == Rows{"ou|N/A"});
    CHECK_FALSE(none.status);

    const auto piped = ou_with(joined, dn_read("CN=desk,OU=a|b\nc,DC=x"), calls);
    CHECK(piped.rows == Rows{"ou|OU=a\\|b c,DC=x"}); // the pipe is escaped, the newline folds
}

TEST_CASE("site_answer: a name reads as the site; a pipe or newline is neutralised",
          "[device_identity][win][bounded_os_call]") {
    const auto a = site_answer({BoundedStatus::Completed, 0, "Default-First-Site-Name"});
    CHECK(a.rc == 0);
    CHECK(a.rows == Rows{"site|Default-First-Site-Name"});
    CHECK_FALSE(a.status);

    const auto odd = site_answer({BoundedStatus::Completed, 0, "a|b\nc"});
    CHECK(odd.rows == Rows{"site|a\\|b c"});
}

TEST_CASE("site_answer: no site name and an empty name read N/A",
          "[device_identity][win][bounded_os_call]") {
    for (const DirectorySiteRead& read : {DirectorySiteRead{BoundedStatus::Completed, 1919, ""},
                                          DirectorySiteRead{BoundedStatus::Completed, 1919, "x"},
                                          DirectorySiteRead{BoundedStatus::Completed, 0, ""}}) {
        const auto a = site_answer(read);
        CHECK(a.rc == 0);
        CHECK(a.rows == Rows{"site|N/A"});
        CHECK_FALSE(a.status);
    }
}

TEST_CASE("site_answer: another answered error reads site|- and names its Win32 code",
          "[device_identity][win][bounded_os_call]") {
    const auto a = site_answer({BoundedStatus::Completed, 1355, "ignored"});
    CHECK(a.rc == 0);
    CHECK(a.rows == Rows{"site|-"});
    REQUIRE(a.status);
    CHECK(a.status->status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(a.status->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(a.status->provenance == "windows:device_identity:directory_site:win32_1355");
}

TEST_CASE("site_answer: an unanswered read writes site|- and leaves the bounded cause to the shell",
          "[device_identity][win][bounded_os_call]") {
    for (const auto status : {BoundedStatus::TimedOut, BoundedStatus::Busy,
                              BoundedStatus::Abandoned, BoundedStatus::Rejected}) {
        const auto a = site_answer({status, 0, "ignored"});
        CHECK(a.rc == 0);
        CHECK(a.rows == Rows{"site|-"});
        CHECK_FALSE(a.status);
    }
}
