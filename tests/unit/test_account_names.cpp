/**
 * test_account_names.cpp -- the two id parsers of the account-name lookup, the cause each OS answer
 * without a name is given, and the closed cause tokens. Pure: no OS call, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <account_names.hpp>
#include <process_detail_win.hpp> // format_sid

#include <cerrno>
#include <set>
#include <string>
#include <string_view>
#include <vector>

using yuzu::shared::AccountNameCause;
using yuzu::shared::parse_sid_text;
using yuzu::shared::parse_uid_text;

TEST_CASE("parse_sid_text is the inverse of format_sid", "[account_names][agent]") {
    for (const std::string_view text :
         {"S-1-5", "S-1-5-18", "S-1-1-0", "S-1-16-8192", "S-1-5-21-1-2-3-1001",
          "S-1-5-21-1111111111-2222222222-3333333333-500", "S-1-4294967295-1", "S-1-0x000100000000-7",
          "S-1-0xffffffffffff-1"}) {
        const auto sid = parse_sid_text(text);
        REQUIRE(sid.has_value());
        const auto back = yuzu::shared::format_sid(*sid);
        REQUIRE(back.has_value());
        CHECK(*back == text);
    }
    CHECK(parse_sid_text("S-1-5-18") ==
          std::vector<unsigned char>{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0});
}

TEST_CASE("parse_sid_text: the authority is decimal below 2^32 and hex from there",
          "[account_names][agent]") {
    CHECK(parse_sid_text("S-1-4294967295").has_value());
    CHECK_FALSE(parse_sid_text("S-1-4294967296").has_value());
    CHECK(parse_sid_text("S-1-0x000100000000").has_value());
    CHECK_FALSE(parse_sid_text("S-1-0x0000ffffffff").has_value()); // below 2^32
    CHECK_FALSE(parse_sid_text("S-1-0x100000000").has_value());    // not 12 digits
    CHECK_FALSE(parse_sid_text("S-1-0x0001000000000").has_value());
}

TEST_CASE("parse_sid_text: 15 sub-authorities are accepted and 16 refused",
          "[account_names][agent]") {
    std::string text = "S-1-5";
    for (int i = 0; i < 15; ++i)
        text += "-1";
    const auto fifteen = parse_sid_text(text);
    REQUIRE(fifteen.has_value());
    CHECK(fifteen->size() == 68);
    CHECK_FALSE(parse_sid_text(text + "-1").has_value());
}

TEST_CASE("parse_sid_text: anything that is not one SID is refused", "[account_names][agent]") {
    for (const std::string_view text :
         {"", "S", "S-1", "S-1-", "S-2-5-18", "s-1-5-18", "S-1-x-18", "S-1-5-", "S-1-5--18",
          "S-1-5-18-", "S-1-5-18 ", " S-1-5-18", "S-1-5-18x", "S-1-5-4294967296", "S-1-5-+18",
          "S-1-0x-18", "1001", "root"}) {
        CAPTURE(text);
        CHECK_FALSE(parse_sid_text(text).has_value());
    }
}

TEST_CASE("parse_uid_text: decimal digits from 0 to 2^32-1 only", "[account_names][agent]") {
    CHECK(parse_uid_text("0") == 0u);
    CHECK(parse_uid_text("1001") == 1001u);
    CHECK(parse_uid_text("4294967295") == 4294967295u);
    for (const std::string_view text :
         {"", "4294967296", "-1", "+1", " 1", "1 ", "1a", "0x10", "S-1-5-18"}) {
        CAPTURE(text);
        CHECK_FALSE(parse_uid_text(text).has_value());
    }
}

TEST_CASE("a failed SID lookup: only ERROR_NONE_MAPPED says that no account has the id",
          "[account_names][agent]") {
    using C = AccountNameCause;
    struct Row {
        unsigned long error;
        C cause;
    };
    for (const Row row : {Row{1332, C::not_found},       // ERROR_NONE_MAPPED
                          Row{122, C::oversized},        // ERROR_INSUFFICIENT_BUFFER
                          Row{0, C::lookup_failed},      // no code
                          Row{5, C::lookup_failed},      // ERROR_ACCESS_DENIED
                          Row{1722, C::lookup_failed},   // RPC_S_SERVER_UNAVAILABLE
                          Row{1789, C::lookup_failed}}) { // ERROR_TRUSTED_RELATIONSHIP_FAILURE
        CAPTURE(row.error);
        CHECK(yuzu::shared::account_name_cause_of_win32(row.error) == row.cause);
    }
}

TEST_CASE("a passwd lookup: only an absent entry says that no account has the id",
          "[account_names][agent]") {
    using C = AccountNameCause;
    using yuzu::shared::account_name_cause_of_getpwuid;
    CHECK_FALSE(account_name_cause_of_getpwuid(0, true).has_value());
    CHECK(account_name_cause_of_getpwuid(0, false) == C::not_found);
    CHECK(account_name_cause_of_getpwuid(ENOENT, false) == C::not_found);
    CHECK(account_name_cause_of_getpwuid(ESRCH, false) == C::not_found);
    CHECK(account_name_cause_of_getpwuid(ERANGE, false) == C::oversized);
    for (const int rc : {EIO, EINTR, EMFILE, ENFILE, ENOMEM, EBADF, EPERM}) {
        CAPTURE(rc);
        CHECK(account_name_cause_of_getpwuid(rc, false) == C::lookup_failed);
    }
}

TEST_CASE("every account name cause has its own token", "[account_names][agent]") {
    using C = AccountNameCause;
    std::set<std::string_view> tokens;
    for (const C cause :
         {C::not_attempted, C::invalid_id, C::not_found, C::oversized, C::lookup_failed})
        tokens.insert(yuzu::shared::account_name_cause_token(cause));
    CHECK(tokens == std::set<std::string_view>{"invalid_id", "lookup_failed", "not_attempted",
                                               "not_found", "oversized"});
}
