/**
 * test_wifi_win.cpp -- the pure Windows `list_networks` and `connected` decisions
 * (wifi_win.hpp). Every WLAN read is an injected WlanRead; runs on every host.
 */

#include "wifi_win.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <string>
#include <vector>

using namespace yuzu::wifi::win;
using yuzu::agent::BoundedStatus;
using yuzu::agent::win::WlanInterface;
using yuzu::agent::win::WlanNetwork;
using yuzu::agent::win::WlanRead;
using Rows = std::vector<std::string>;

namespace {

WlanRead completed() {
    WlanRead r;
    r.status = BoundedStatus::Completed;
    return r;
}

WlanNetwork net(std::string ssid, std::uint32_t signal, std::uint32_t auth, bool connected = false) {
    WlanNetwork n;
    n.ssid = std::move(ssid);
    n.signal_quality = signal;
    n.auth_algorithm = auth;
    n.bss_type = 1;
    n.connected = connected;
    return n;
}

WlanInterface listed(std::vector<WlanNetwork> nets) {
    WlanInterface wi;
    wi.networks = std::move(nets);
    return wi;
}

WlanInterface failing_list(std::uint32_t error) {
    WlanInterface wi;
    wi.read_error = error;
    return wi;
}

} // namespace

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

TEST_CASE("list_networks_answer: rows are the six-cell record with WPA3 named", "[wifi][win]") {
    auto r = completed();
    r.interfaces.push_back(listed({net("home", 80, 9, true), net("", 20, 1), net("x", 5, 42)}));
    const auto a = list_networks_answer(r);
    CHECK(a.rc == 0);
    CHECK_FALSE(a.status.has_value());
    CHECK(a.rows == Rows{"wifi|home|80|WPA3-SAE|Infrastructure|true",
                         "wifi|<hidden>|20|Open|Infrastructure|false",
                         "wifi|x|5|Unknown(42)|Infrastructure|false"});
}

TEST_CASE("list_networks_answer: one failing and one healthy interface gives the healthy rows and "
          "CONSTRAINED wifi:wlan_get_available_network_list_failed",
          "[wifi][win]") {
    auto r = completed();
    r.interfaces.push_back(failing_list(1168));
    r.interfaces.push_back(listed({net("home", 80, 7)}));
    const auto a = list_networks_answer(r);
    CHECK(a.rows == Rows{"wifi|home|80|WPA2-PSK|Infrastructure|false"});
    REQUIRE(a.status.has_value());
    CHECK(a.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.status->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(a.status->provenance == "wifi:wlan_get_available_network_list_failed");
}

TEST_CASE("list_networks_answer: every interface failing is a failure, not an empty airspace",
          "[wifi][win]") {
    auto r = completed();
    r.interfaces.push_back(failing_list(1168));
    const auto a = list_networks_answer(r);
    CHECK(a.rows == Rows{"wifi|error|Wi-Fi scan failed on every wireless interface|0|0|none"});
    REQUIRE(a.status.has_value());
    CHECK(a.status->status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(a.status->provenance == "wifi:wlan_get_available_network_list_failed");
}

TEST_CASE("list_networks_answer: enumeration failure is UNAVAILABLE and differs from zero interfaces",
          "[wifi][win]") {
    auto failed = completed();
    failed.enum_error = 1062; // the WLAN service is not running
    const auto f = list_networks_answer(failed);
    CHECK(f.rows == Rows{"wifi|error|Cannot enumerate wireless interfaces|0|0|none"});
    REQUIRE(f.status.has_value());
    CHECK(f.status->status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(f.status->provenance == "wifi:wlan_enum_interfaces_failed");

    const auto none = list_networks_answer(completed());
    CHECK(none.rows == Rows{"wifi|error|No wireless interfaces found|0|0|none"});
    CHECK_FALSE(none.status.has_value());
    CHECK(none.rc == 0);
}

TEST_CASE("list_networks_answer: open failure and an unanswered read", "[wifi][win]") {
    auto open_failed = completed();
    open_failed.open_error = 1062;
    const auto o = list_networks_answer(open_failed);
    CHECK(o.rc == 0);
    CHECK(o.rows == Rows{"wifi|error|Cannot open WLAN handle|0|0|none"});
    REQUIRE(o.status.has_value());
    CHECK(o.status->status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(o.status->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(o.status->provenance == "wifi:wlan_open_handle_failed");

    for (const auto cause : {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned,
                             BoundedStatus::Rejected}) {
        WlanRead unanswered;
        unanswered.status = cause;
        const auto u = list_networks_answer(unanswered);
        CHECK(u.rows == Rows{"wifi|error|Wi-Fi scan did not complete|0|0|none"});
        CHECK_FALSE(u.status.has_value()); // the plugin forwards the bounded cause
    }
}

TEST_CASE("list_networks_answer: the caps answer CONSTRAINED, the interface cap first",
          "[wifi][win]") {
    auto net_cut = completed();
    net_cut.interfaces.push_back(listed({net("a", 1, 1)}));
    net_cut.interfaces.back().truncated = true;
    const auto n = list_networks_answer(net_cut);
    CHECK(n.rows.size() == 1);
    REQUIRE(n.status.has_value());
    CHECK(n.status->provenance == "wifi:wlan_network_cap");

    auto both = net_cut;
    both.interfaces_truncated = true;
    const auto b = list_networks_answer(both);
    REQUIRE(b.status.has_value());
    CHECK(b.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(b.status->provenance == "wifi:wlan_interface_cap");
}

TEST_CASE("list_networks_answer: an SSID holding a pipe or newline cannot shift a column",
          "[wifi][win]") {
    auto r = completed();
    r.interfaces.push_back(listed({net("a|b\nc\n", 50, 1)}));
    const auto a = list_networks_answer(r);
    // The pipe is escaped (the server decoder undoes `\|`), the newlines fold to spaces.
    CHECK(a.rows == Rows{"wifi|a\\|b c |50|Open|Infrastructure|false"});
}
