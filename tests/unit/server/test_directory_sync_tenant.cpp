/**
 * test_directory_sync_tenant.cpp -- #8277: the Entra tenant id shape check
 * (is_valid_entra_tenant_id in server/core/src/directory_sync.hpp). Pure: no store, no network.
 * The tenant id is a path segment of the fixed Microsoft token endpoint, so a value that could end
 * the segment or the request target must be refused. The sync_entra and route behaviour is
 * covered, PG-gated, in test_directory_sync.cpp.
 */

#include "directory_sync.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>

using yuzu::server::is_valid_entra_tenant_id;

TEST_CASE("is_valid_entra_tenant_id: accepted shapes", "[directory_sync][tenant]") {
    for (const char* t : {"11111111-1111-1111-1111-111111111111", "contoso.onmicrosoft.com", "common",
                          "organizations", "consumers", "a", "tenant-test", "A1.b-2.c"}) {
        INFO(t);
        CHECK(is_valid_entra_tenant_id(t));
    }
    CHECK(is_valid_entra_tenant_id(std::string(253, 'a')));
}

TEST_CASE("is_valid_entra_tenant_id: refused shapes", "[directory_sync][tenant][security]") {
    for (const char* t : {"", "a/b", "a?b", "a#b", "a@b", "..", "a..b", "a b", "a%2fb", "a\\b", "a:b",
                          ".a", "a.", "-a", "a-", "a\r\nHost: x", "a\nb", "a\x01", "a\x7f"}) {
        INFO(t);
        CHECK_FALSE(is_valid_entra_tenant_id(t));
    }
    CHECK_FALSE(is_valid_entra_tenant_id(std::string(254, 'a')));
}
