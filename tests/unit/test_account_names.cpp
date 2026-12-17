/**
 * test_account_names.cpp -- the uid parser of the account-name lookup and its closed cause tokens.
 * Pure: no OS call, so it runs on every host.
 */

#include <catch2/catch_test_macros.hpp>

#include <account_names.hpp>

#include <set>
#include <string>
#include <string_view>
#include <vector>

using yuzu::shared::AccountNameCause;
using yuzu::shared::parse_uid_text;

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

TEST_CASE("every account name cause has its own token", "[account_names][agent]") {
    using C = AccountNameCause;
    std::set<std::string_view> tokens;
    for (const C cause :
         {C::not_attempted, C::invalid_id, C::not_found, C::oversized, C::lookup_failed})
        tokens.insert(yuzu::shared::account_name_cause_token(cause));
    CHECK(tokens == std::set<std::string_view>{"invalid_id", "lookup_failed", "not_attempted",
                                               "not_found", "oversized"});
}
