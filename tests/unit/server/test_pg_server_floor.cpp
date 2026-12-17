/// The ONE PostgreSQL server version floor (pg/pg_server_floor.hpp): the pure predicate and the
/// refusal message, no database needed. server.cpp's use (the check sits before the first store is
/// built) is pinned by test_store_wiring_order.cpp.

#include "pg/pg_server_floor.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>

using namespace yuzu::server::pg;

TEST_CASE("pg server floor: the floor is 16.0 in PQserverVersion form", "[pg][pg_server_floor]") {
    STATIC_REQUIRE(kMinPgServerVersion == 160000);
}

TEST_CASE("pg server floor: the predicate at the boundary", "[pg][pg_server_floor]") {
    CHECK_FALSE(pg_server_version_supported(0)); // libpq's answer for a connection that is not usable
    CHECK_FALSE(pg_server_version_supported(-1));
    CHECK_FALSE(pg_server_version_supported(140012));
    CHECK_FALSE(pg_server_version_supported(150000));
    CHECK_FALSE(pg_server_version_supported(150012)); // 15 works today but is below the documented floor
    CHECK_FALSE(pg_server_version_supported(159999));
    CHECK(pg_server_version_supported(160000));
    CHECK(pg_server_version_supported(160001));
    CHECK(pg_server_version_supported(160016));
    CHECK(pg_server_version_supported(180004));
}

TEST_CASE("pg server floor: the message names the floor and tells unreadable from too old",
          "[pg][pg_server_floor]") {
    // A supported version has no message.
    CHECK(pg_server_floor_message(160000).empty());
    CHECK(pg_server_floor_message(180004).empty());

    // Too old: names the version found and the floor.
    const std::string old15 = pg_server_floor_message(150012);
    CHECK(old15.find("15.12") != std::string::npos);
    CHECK(old15.find("older than 16") != std::string::npos);
    CHECK(old15.find("PostgreSQL 16 or newer") != std::string::npos);
    CHECK(old15.find("could not read") == std::string::npos);
    const std::string old14 = pg_server_floor_message(140012);
    CHECK(old14.find("14.12") != std::string::npos);

    // Unreadable (0): not "too old", and still names the floor.
    for (const int v : {0, -1}) {
        const std::string m = pg_server_floor_message(v);
        CHECK(m.find("could not read the PostgreSQL server version") != std::string::npos);
        CHECK(m.find("PostgreSQL 16 or newer") != std::string::npos);
        CHECK(m.find("older than") == std::string::npos);
    }
    CHECK(pg_server_version_text(160004) == "16.4");
    CHECK(pg_server_version_text(0) == "unknown");
    CHECK(pg_server_version_text(90624) == "9.6.24"); // the pre-10 encoding: major.minor.patch
    CHECK(pg_server_version_text(100003) == "10.3");
}
