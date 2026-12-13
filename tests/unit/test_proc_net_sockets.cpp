/**
 * test_proc_net_sockets.cpp -- the /proc/net address, port and TCP-state helpers
 * (agents/shared/proc_net_sockets.hpp) over fixture strings. The kernel prints an address as hex
 * words in host byte order, so the expectations hold on a little-endian host. No file is read.
 */

#include <catch2/catch_test_macros.hpp>

#if !defined(_WIN32)

#include <proc_net_sockets.hpp>

#include <string>

namespace pn = yuzu::shared::proc_net;

namespace {

// One data line of a table: sl, local, remote, st, tx:rx, tr:tm->when, retrnsmt, uid, timeout, inode.
const std::string kTcpLine = "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 "
                             "00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0";
const std::string kTcp6Line =
    "   3: 00000000000000000000000001000000:0050 0000000000000000FFFF00000100007F:C350 01 "
    "00000000:00000000 02:000A7C2B 00000000     0        0 777 2 0000000000000000 20 4 30 10 -1";
const std::string kUdpLine = "  12: 0100007F:0035 0100007F:9C40 01 00000000:00000000 00:00000000 "
                             "00000000   100        0 5551 2 0000000000000000 0";
const std::string kUdp6Line = "   1: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 "
                              "07 00000000:00000000 00:00000000 00000000     0        0 9 2 0000000000000000 0";
// IPv6 addresses whose upper 64 bits are not zero, as the kernel prints them: fe80::1 and 2001:db8::1.
const std::string kLinkLocal = "000080FE000000000000000001000000";
const std::string kGlobal = "B80D0120000000000000000001000000";
// A TIME_WAIT entry belongs to no socket: uid, timeout and inode are all 0.
const std::string kTimeWaitLine = "   5: 0100007F:1F90 0100007F:D431 06 00000000:00000000 03:000001A9 "
                                  "00000000     0        0 0 3 0000000000000000";

std::string replaced(std::string text, const std::string& from, const std::string& to) {
    text.replace(text.find(from), from.size(), to);
    return text;
}

} // namespace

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

TEST_CASE("proc_net strict line: a tcp, a tcp6, a udp and a udp6 line give inode, endpoints and state",
          "[open_descriptors][agent]") {
    const auto tcp = pn::parse_proc_net_line(kTcpLine, true, false);
    REQUIRE(tcp);
    CHECK(tcp->inode == 12345);
    CHECK(tcp->local_addr == "127.0.0.1");
    CHECK(tcp->local_port == 8080);
    CHECK(tcp->remote_addr == "0.0.0.0");
    CHECK(tcp->remote_port == 0);
    CHECK(tcp->state == "LISTEN");

    const auto tcp6 = pn::parse_proc_net_line(kTcp6Line, true, true);
    REQUIRE(tcp6);
    CHECK(tcp6->inode == 777);
    CHECK(tcp6->local_addr == "::1");
    CHECK(tcp6->local_port == 80);
    CHECK(tcp6->remote_addr == "::ffff:127.0.0.1");
    CHECK(tcp6->remote_port == 0xC350);
    CHECK(tcp6->state == "ESTABLISHED");

    const auto udp = pn::parse_proc_net_line(kUdpLine, false, false);
    REQUIRE(udp);
    CHECK(udp->inode == 5551);
    CHECK(udp->local_port == 53);
    CHECK(udp->remote_addr == "127.0.0.1");
    CHECK(udp->remote_port == 0x9C40);
    CHECK(udp->state.empty()); // UDP carries no state name

    const auto udp6 = pn::parse_proc_net_line(kUdp6Line, false, true);
    REQUIRE(udp6);
    CHECK(udp6->inode == 9);
    CHECK(udp6->remote_addr == "::");
}

TEST_CASE("proc_net strict line: a link-local or global IPv6 address parses in either column",
          "[open_descriptors][agent]") {
    const auto line = [](const std::string& local, const std::string& remote, const char* state) {
        return "   4: " + local + ":01BB " + remote + ":C351 " + state +
               " 00000000:00000000 00:00000000 00000000     0        0 888 2 0000000000000000 20 4 30 10 -1";
    };
    const auto tcp6 = pn::parse_proc_net_line(line(kLinkLocal, kGlobal, "01"), true, true);
    REQUIRE(tcp6);
    CHECK(tcp6->local_addr == "fe80::1");
    CHECK(tcp6->local_port == 0x01BB);
    CHECK(tcp6->remote_addr == "2001:db8::1");
    CHECK(tcp6->remote_port == 0xC351);
    CHECK(tcp6->inode == 888);

    const auto udp6 = pn::parse_proc_net_line(line(kGlobal, kLinkLocal, "07"), false, true);
    REQUIRE(udp6);
    CHECK(udp6->local_addr == "2001:db8::1");
    CHECK(udp6->remote_addr == "fe80::1");
    CHECK(udp6->state.empty());

    // The width and the digits are still exact: a 31-digit address, a non-hex digit in the upper
    // half, a sign and a 0x prefix are refused.
    for (const std::string& bad : {kLinkLocal.substr(1), replaced(kGlobal, "B80D0120", "B80D012G"),
                                  replaced(kGlobal, "B80D0120", "+80D0120"),
                                  replaced(kGlobal, "B80D0120", "0x0D0120")})
        CHECK_FALSE(pn::parse_proc_net_line(line(bad, kGlobal, "01"), true, true));
}

TEST_CASE("proc_net strict line: an off-shape line is refused", "[open_descriptors][agent]") {
    // The column-name header line.
    CHECK_FALSE(pn::parse_proc_net_line(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  "
        "timeout inode",
        true, false));
    CHECK_FALSE(pn::parse_proc_net_line("", true, false));
    // A short hex address, a non-hex port, a port of the wrong width.
    CHECK_FALSE(pn::parse_proc_net_line(replaced(kTcpLine, "0100007F:1F90", "100007F:1F90"), true, false));
    CHECK_FALSE(pn::parse_proc_net_line(replaced(kTcpLine, "0100007F:1F90", "0100007F:1G90"), true, false));
    CHECK_FALSE(pn::parse_proc_net_line(replaced(kTcpLine, "0100007F:1F90", "0100007F:1F9"), true, false));
    // A signed or 0x-prefixed word is not a hex word.
    CHECK_FALSE(pn::parse_proc_net_line(replaced(kTcpLine, "0100007F:1F90", "0x00007F:1F90"), true, false));
    // A state of the wrong width, a missing inode column, a non-numeric inode.
    CHECK_FALSE(pn::parse_proc_net_line(replaced(kTcpLine, " 0A ", " A "), true, false));
    CHECK_FALSE(pn::parse_proc_net_line(
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0",
        true, false));
    CHECK_FALSE(pn::parse_proc_net_line(replaced(kTcpLine, " 12345 ", " 12x45 "), true, false));
    // An IPv4 line read as IPv6 and the reverse.
    CHECK_FALSE(pn::parse_proc_net_line(kTcpLine, true, true));
    CHECK_FALSE(pn::parse_proc_net_line(kTcp6Line, true, false));
}

TEST_CASE("proc_net strict line: a socketless entry parses with inode 0", "[open_descriptors][agent]") {
    const auto entry = pn::parse_proc_net_line(kTimeWaitLine, true, false);
    REQUIRE(entry);
    CHECK(entry->inode == 0);
    CHECK(entry->state == "TIME_WAIT");
}

#endif
