/**
 * test_netstat_parsers.cpp -- netstat_parsers.hpp's escape_pipes() (pure,
 * no I/O, no platform dependency -- portable and unguarded, runs on every
 * host).
 *
 * gate-2 (/adversarial-review) NICE finding: escape_pipes()'s CR/LF handling
 * was previously exercised only indirectly, through real process names in
 * test_netstat_attribution.cpp's macOS LocalDispatcher tests (which can
 * never force a process name containing a literal control character). This
 * file pins the '|'-escape and CR/LF-strip behavior directly, hoisted out of
 * netstat_plugin.cpp's former anonymous-namespace copy into
 * netstat_parsers.hpp so it is reachable from a test TU (same shape as
 * test_firewall_parsers.cpp / test_discovery_parsers.cpp).
 */
#include "netstat_parsers.hpp"

#include <catch2/catch_test_macros.hpp>

using namespace yuzu::netstat;

TEST_CASE("escape_pipes: no special characters unchanged", "[agent][netstat_parsers]") {
    CHECK(escape_pipes("chrome") == "chrome");
    CHECK(escape_pipes("") == "");
}

TEST_CASE("escape_pipes: pipe escaped with a backslash", "[agent][netstat_parsers]") {
    CHECK(escape_pipes("a|b") == "a\\|b");
    CHECK(escape_pipes("|||") == "\\|\\|\\|");
}

TEST_CASE("escape_pipes: CR and LF replaced with underscore, not passed through or escaped",
         "[agent][netstat_parsers]") {
    // The adversarial-review gate-2 finding this test exists to pin: a
    // process name/path containing a raw '\n' would otherwise split one
    // attribution row into extra server-visible lines
    // (split_output_lines() trims a trailing '\r' but has no unescape for
    // either control character -- see netstat_parsers.hpp's escape_pipes
    // doc comment).
    CHECK(escape_pipes("evil\nname") == "evil_name");
    CHECK(escape_pipes("evil\rname") == "evil_name");
    CHECK(escape_pipes("evil\r\nname") == "evil__name");
    CHECK(escape_pipes("\n") == "_");
    CHECK(escape_pipes("\r") == "_");
}

TEST_CASE("escape_pipes: pipes and control characters combined in one field",
         "[agent][netstat_parsers]") {
    CHECK(escape_pipes("a|b\nc\rd|e") == "a\\|b_c_d\\|e");
}

// A listener has no peer: whatever the OS left in the row's remote fields, the row answers the zero
// address of its family and port 0. Any other state keeps the row's own peer.
TEST_CASE("windows_peer: a listening row reports no peer, in either family",
          "[agent][netstat_parsers]") {
    constexpr std::uint32_t kListen = 2, kEstablished = 5;
    const auto v4 = windows_peer(kListen, Family::v4, "10.1.2.3", 4433);
    CHECK(v4.addr == "0.0.0.0");
    CHECK(v4.port == 0);
    const auto v6 = windows_peer(kListen, Family::v6, "fe80::1", 4433);
    CHECK(v6.addr == "::");
    CHECK(v6.port == 0);
}

TEST_CASE("windows_peer: any other state passes the row's peer through", "[agent][netstat_parsers]") {
    for (const std::uint32_t state : {0u, 1u, 3u, 5u, 11u, 12u, 99u}) {
        const auto peer = windows_peer(state, Family::v4, "10.1.2.3", 4433);
        CHECK(peer.addr == "10.1.2.3");
        CHECK(peer.port == 4433);
    }
    const auto v6 = windows_peer(5, Family::v6, "fe80::1", 80);
    CHECK(v6.addr == "fe80::1");
    CHECK(v6.port == 80);
}
