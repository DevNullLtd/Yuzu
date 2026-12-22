/**
 * test_wifi_win.cpp -- the pure Windows `list_networks` and `connected` decisions
 * (wifi_win.hpp). Every WLAN read is an injected WlanRead; runs on every host.
 */

#include "wifi_win.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <string>

using namespace yuzu::wifi::win;

TEST_CASE("auth_algorithm_name names each of the eleven values and reads Unknown(42) for 42",
          "[wifi][win]") {
    CHECK(auth_algorithm_name(1) == "Open");
    CHECK(auth_algorithm_name(2) == "WEP-Shared");
    CHECK(auth_algorithm_name(3) == "WPA-Enterprise");
    CHECK(auth_algorithm_name(4) == "WPA-PSK");
    CHECK(auth_algorithm_name(5) == "WPA-None");
    CHECK(auth_algorithm_name(6) == "WPA2-Enterprise");
    CHECK(auth_algorithm_name(7) == "WPA2-PSK");
    CHECK(auth_algorithm_name(8) == "WPA3-Enterprise-192");
    CHECK(auth_algorithm_name(9) == "WPA3-SAE");
    CHECK(auth_algorithm_name(10) == "OWE");
    CHECK(auth_algorithm_name(11) == "WPA3-Enterprise");
    CHECK(auth_algorithm_name(42) == "Unknown(42)");
    CHECK(auth_algorithm_name(0) == "Unknown(0)");
}

TEST_CASE("bss_type_name names the two BSS types and numbers any other", "[wifi][win]") {
    CHECK(bss_type_name(1) == "Infrastructure");
    CHECK(bss_type_name(2) == "Ad-hoc");
    CHECK(bss_type_name(3) == "Unknown(3)");
}
