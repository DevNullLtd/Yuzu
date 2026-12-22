/// The startup warning for a `--response-max-rows-per-agent` below one certificate slice (#9407):
/// a pure function of the configured cap, no store and no server.

#include "response_rows_floor.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>

using namespace yuzu::server;

TEST_CASE("response rows floor: a cap below one certificate slice gives the warning, at or above gives none",
          "[response_rows_floor]") {
    STATIC_REQUIRE(kCertificateSliceMaxRows == 130);
    for (const int cap : {1, 64, 129}) {
        const std::string w = response_rows_floor_warning(cap);
        CHECK(w.find("--response-max-rows-per-agent=" + std::to_string(cap)) != std::string::npos);
        CHECK(w.find("below 130") != std::string::npos);
        CHECK(w.find("no trailer") != std::string::npos);
        CHECK(w.find("130 or more") != std::string::npos);
    }
    for (const int cap : {130, 256, 65536})
        CHECK(response_rows_floor_warning(cap).empty());
}
