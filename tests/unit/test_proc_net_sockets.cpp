/**
 * test_proc_net_sockets.cpp -- the /proc/net address, port and TCP-state helpers
 * (agents/shared/proc_net_sockets.hpp) over fixture strings. The kernel prints an address as hex
 * words in host byte order, so the expectations hold on a little-endian host. No file is read.
 */

#include <catch2/catch_test_macros.hpp>

#if !defined(_WIN32)

#include <proc_net_sockets.hpp>

namespace pn = yuzu::shared::proc_net;

TEST_CASE("proc_net: an IPv4 word, a mapped IPv6 address and a port decode as netstat prints them",
          "[open_descriptors][agent]") {
    CHECK(pn::parse_ipv4("0100007F") == "127.0.0.1");
    CHECK(pn::parse_ipv4("00000000") == "0.0.0.0");
    CHECK(pn::parse_ipv6("00000000000000000000000001000000") == "::1");
    CHECK(pn::parse_ipv6("0000000000000000FFFF00000100007F") == "::ffff:127.0.0.1");
    CHECK(pn::parse_hex_port("1F90") == 8080);
    CHECK(pn::parse_hex_port("0000") == 0);
}

TEST_CASE("proc_net: each TCP state byte names its state", "[open_descriptors][agent]") {
    CHECK(pn::tcp_state_str(0x01) == "ESTABLISHED");
    CHECK(pn::tcp_state_str(0x0A) == "LISTEN");
    CHECK(pn::tcp_state_str(0x0B) == "CLOSING");
    CHECK(pn::tcp_state_str(0x00) == "UNKNOWN");
    CHECK(pn::tcp_state_str(0x0C) == "UNKNOWN");
}

#endif
