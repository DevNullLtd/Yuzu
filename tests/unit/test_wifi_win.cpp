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

WlanInterface connected_iface(std::string description, std::string ssid, std::uint32_t signal,
                              std::uint32_t channel, std::uint32_t channel_error = 0) {
    WlanInterface wi;
    wi.description = std::move(description);
    wi.state = 1; // connected
    wi.has_connection = true;
    wi.connection.ssid = std::move(ssid);
    wi.connection.signal_quality = signal;
    wi.connection.auth_algorithm = 7;
    wi.connection.bssid = {0xAA, 0xBB, 0xCC, 0x0D, 0x0E, 0x0F};
    wi.connection.channel = channel;
    wi.connection.channel_error = channel_error;
    return wi;
}

WlanInterface failed_connected_iface(std::uint32_t error) {
    WlanInterface wi;
    wi.state = 1;
    wi.read_error = error;
    return wi;
}

WlanInterface disconnected_iface() {
    WlanInterface wi;
    wi.state = 4; // disconnected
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
    CHECK(n.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(n.status->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(n.status->provenance == "wifi:wlan_network_cap");

    auto both = net_cut;
    both.interfaces_truncated = true;
    const auto b = list_networks_answer(both);
    REQUIRE(b.status.has_value());
    CHECK(b.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(b.status->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(b.status->provenance == "wifi:wlan_interface_cap");
}

TEST_CASE("list_networks_answer: a failed interface beside a cap names the failure",
          "[wifi][win]") {
    auto r = completed();
    r.interfaces_truncated = true;
    r.interfaces.push_back(failing_list(1168));
    r.interfaces.push_back(listed({net("home", 80, 7)}));
    r.interfaces.back().truncated = true;
    const auto a = list_networks_answer(r);
    CHECK(a.rows == Rows{"wifi|home|80|WPA2-PSK|Infrastructure|false"});
    REQUIRE(a.status.has_value());
    CHECK(a.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.status->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(a.status->provenance == "wifi:wlan_get_available_network_list_failed");
}

TEST_CASE("list_networks_answer: an SSID holding a pipe or newline cannot shift a column",
          "[wifi][win]") {
    auto r = completed();
    r.interfaces.push_back(listed({net("a|b", 50, 1), net("a|b\nc\n", 40, 1)}));
    const auto a = list_networks_answer(r);
    // The pipe is escaped (the server decoder undoes `\|`); a control byte makes the name hex.
    CHECK(a.rows == Rows{"wifi|a\\|b|50|Open|Infrastructure|false",
                         "wifi|<hex:617c620a630a>|40|Open|Infrastructure|false"});
}

TEST_CASE("an SSID holding a NUL or a non-UTF-8 byte is written whole, as hex, in both actions",
          "[wifi][win]") {
    const std::string nul("ab\0cd", 5);
    auto r = completed();
    r.interfaces.push_back(listed({net(nul, 50, 1), net("\xff", 40, 1)}));
    CHECK(list_networks_answer(r).rows ==
          Rows{"wifi|<hex:6162006364>|50|Open|Infrastructure|false",
               "wifi|<hex:ff>|40|Open|Infrastructure|false"});

    auto c = completed();
    c.interfaces.push_back(connected_iface("Intel AX200", nul, 80, 36));
    CHECK(connected_answer(c).rows ==
          Rows{"connected|<hex:6162006364>|80|WPA2-PSK|AA:BB:CC:0D:0E:0F|Intel AX200|36|-"});
}

// ── connected_answer ────────────────────────────────────────────────────

TEST_CASE("connected_answer: channel 36 with signal 80 fills cell 6; an unread channel is `-` and partial",
          "[wifi][win]") {
    auto r = completed();
    r.interfaces.push_back(connected_iface("Intel AX200", "home", 80, 36));
    const auto a = connected_answer(r);
    CHECK(a.rc == 0);
    CHECK_FALSE(a.status.has_value());
    CHECK(a.rows == Rows{"connected|home|80|WPA2-PSK|AA:BB:CC:0D:0E:0F|Intel AX200|36|-"});

    // A non-zero channel_error never reads the (unset) channel; unequal channel and signal
    // values keep a swapped field visible.
    auto failed = completed();
    failed.interfaces.push_back(connected_iface("Intel AX200", "home", 80, 36, 50));
    const auto f = connected_answer(failed);
    CHECK(f.rows == Rows{"connected|home|80|WPA2-PSK|AA:BB:CC:0D:0E:0F|Intel AX200|-|-"});
    REQUIRE(f.status.has_value());
    CHECK(f.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(f.status->provenance == "wifi:channel_unavailable");

    // A zero channel is no observation.
    auto zero = completed();
    zero.interfaces.push_back(connected_iface("Intel AX200", "home", 80, 0));
    const auto z = connected_answer(zero);
    CHECK(z.rows == Rows{"connected|home|80|WPA2-PSK|AA:BB:CC:0D:0E:0F|Intel AX200|-|-"});
    REQUIRE(z.status.has_value());
    CHECK(z.status->provenance == "wifi:channel_unavailable");
}

TEST_CASE("connected_answer: zero interfaces gives the No wireless interface row; a disconnected "
          "adapter gives Not connected",
          "[wifi][win]") {
    const auto none = connected_answer(completed());
    CHECK(none.rows == Rows{"connected|none|No wireless interface|0|none|none|-|-"});
    CHECK_FALSE(none.status.has_value());

    auto idle = completed();
    idle.interfaces.push_back(disconnected_iface());
    const auto d = connected_answer(idle);
    CHECK(d.rows == Rows{"connected|none|Not connected|0|none|none|-|-"});
    CHECK_FALSE(d.status.has_value());
}

TEST_CASE("connected_answer: a failed query on the only connected interface is unknown with "
          "wifi:wlan_query_interface_failed",
          "[wifi][win]") {
    auto r = completed();
    r.interfaces.push_back(disconnected_iface());
    r.interfaces.push_back(failed_connected_iface(5));
    const auto a = connected_answer(r);
    CHECK(a.rc == 0);
    CHECK(a.rows == Rows{"connected|unknown|Wi-Fi connection state could not be determined "
                         "(WlanQueryInterface failed)|0|none|none|-|-"});
    REQUIRE(a.status.has_value());
    CHECK(a.status->status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(a.status->provenance == "wifi:wlan_query_interface_failed");

    // A failed query beside a healthy connected interface keeps the healthy row.
    r.interfaces.push_back(connected_iface("Intel AX200", "home", 80, 6));
    const auto b = connected_answer(r);
    CHECK(b.rows == Rows{"connected|home|80|WPA2-PSK|AA:BB:CC:0D:0E:0F|Intel AX200|6|-"});
    REQUIRE(b.status.has_value());
    CHECK(b.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(b.status->provenance == "wifi:wlan_query_interface_failed");
}

TEST_CASE("connected_answer: open and enumeration failures and an unanswered read stay distinct",
          "[wifi][win]") {
    auto open_failed = completed();
    open_failed.open_error = 1062;
    const auto o = connected_answer(open_failed);
    CHECK(o.rc == 0);
    CHECK(o.rows == Rows{"connected|unknown|Wi-Fi connection state could not be determined "
                         "(WlanOpenHandle failed)|0|none|none|-|-"});
    REQUIRE(o.status.has_value());
    CHECK(o.status->provenance == "wifi:wlan_open_handle_failed");

    auto enum_failed = completed();
    enum_failed.enum_error = 1062;
    const auto e = connected_answer(enum_failed);
    REQUIRE(e.status.has_value());
    CHECK(e.status->status == YUZU_RESULT_STATUS_UNAVAILABLE);
    CHECK(e.status->provenance == "wifi:wlan_enum_interfaces_failed");

    for (const auto cause : {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned,
                             BoundedStatus::Rejected}) {
        WlanRead unanswered;
        unanswered.status = cause;
        const auto u = connected_answer(unanswered);
        CHECK(u.rc == 0);
        CHECK(u.rows == Rows{"connected|unknown|Wi-Fi connection state could not be determined "
                             "(the WLAN read did not complete)|0|none|none|-|-"});
        CHECK_FALSE(u.status.has_value()); // the plugin forwards the bounded cause
    }
}

TEST_CASE("connected_answer: a cut interface list with no connected interface is unknown, never "
          "Not connected",
          "[wifi][win]") {
    auto r = completed();
    r.interfaces.push_back(disconnected_iface());
    r.interfaces_truncated = true;
    const auto a = connected_answer(r);
    CHECK(a.rows == Rows{"connected|unknown|Wi-Fi connection state could not be determined "
                         "(more wireless interfaces than the read keeps)|0|none|none|-|-"});
    REQUIRE(a.status.has_value());
    CHECK(a.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(a.status->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(a.status->provenance == "wifi:wlan_interface_cap");

    // A connected interface found in the kept part is an observation; the cap is still stated.
    r.interfaces.push_back(connected_iface("Intel AX200", "home", 80, 6));
    const auto b = connected_answer(r);
    CHECK(b.rows == Rows{"connected|home|80|WPA2-PSK|AA:BB:CC:0D:0E:0F|Intel AX200|6|-"});
    REQUIRE(b.status.has_value());
    CHECK(b.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(b.status->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(b.status->provenance == "wifi:wlan_interface_cap");

    // A failed query beside the cap names the failure: the failure outranks the cap.
    r.interfaces.push_back(failed_connected_iface(5));
    const auto c = connected_answer(r);
    CHECK(c.rows == Rows{"connected|home|80|WPA2-PSK|AA:BB:CC:0D:0E:0F|Intel AX200|6|-"});
    REQUIRE(c.status.has_value());
    CHECK(c.status->status == YUZU_RESULT_STATUS_CONSTRAINED);
    CHECK(c.status->completeness == YUZU_RESULT_COMPLETENESS_PARTIAL);
    CHECK(c.status->provenance == "wifi:wlan_query_interface_failed");
}

TEST_CASE("connected_answer: an SSID or adapter name holding a pipe or newline cannot shift a "
          "column",
          "[wifi][win]") {
    auto r = completed();
    r.interfaces.push_back(connected_iface("Adapter|1\nx", "a|b c", 80, 36));
    const auto a = connected_answer(r);
    CHECK(a.rows == Rows{"connected|a\\|b c|80|WPA2-PSK|AA:BB:CC:0D:0E:0F|Adapter\\|1 x|36|-"});
}
