/**
 * test_outbound_sinks_dispatch.cpp -- #8277: the destination guard on network_actions.ping,
 * wol.check and discovery.scan_subnet, against the REAL plugins through LocalDispatcher. Literals
 * only (no DNS, nothing is sent to a refused address). The pure per-class rule is
 * test_outbound_address_policy_agent.cpp; the per-host sweep filter is test_discovery_scan_plan.cpp.
 */
#include <catch2/catch_test_macros.hpp>

#ifndef _WIN32

#include "outbound_sink_test_support.hpp"

#include <string>

using yuzu::test::outbound::LoadedSink;

namespace {
bool has(const std::string& s, const char* needle) { return s.find(needle) != std::string::npos; }
} // namespace

TEST_CASE("network_actions.ping: refused destinations never reach the ping tool",
          "[agent][network_actions][destination][security][8277]") {
    LoadedSink sink("network_actions", /*allow_loopback=*/false);
    for (const char* host :
         {"127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "::1", "100.100.100.200",
          "192.0.0.192", "fd00:ec2::1", "fd20:ce::254", "fd00:c1::a9fe:a9fe"}) {
        INFO(host);
        const auto r = sink.run("ping", {{"host", host}, {"count", "1"}});
        CHECK(r.rc != 0);
        CHECK(has(r.captured, "error|destination_refused"));
        CHECK_FALSE(has(r.captured, "output|")); // no tool output: the tool was never run
    }
}

TEST_CASE("network_actions.ping: the opt-in admits loopback and nothing in the never-allowed tier",
          "[agent][network_actions][destination][security][8277]") {
    LoadedSink sink("network_actions", /*allow_loopback=*/true);
    const auto lo = sink.run("ping", {{"host", "127.0.0.1"}, {"count", "1"}});
    CHECK_FALSE(has(lo.captured, "destination_refused"));
    const auto md = sink.run("ping", {{"host", "169.254.169.254"}, {"count", "1"}});
    CHECK(has(md.captured, "error|destination_refused"));
    const auto oracle = sink.run("ping", {{"host", "192.0.0.192"}, {"count", "1"}});
    CHECK(has(oracle.captured, "error|destination_refused"));
}

TEST_CASE("network_actions.ping: an unresolvable name is a closed unresolved token",
          "[agent][network_actions][destination][8277]") {
    LoadedSink sink("network_actions", /*allow_loopback=*/true);
    const auto r = sink.run("ping", {{"host", "no-such-host.invalid."}, {"count", "1"}});
    CHECK(r.rc != 0);
    CHECK(has(r.captured, "error|destination_unresolved"));
}

TEST_CASE("wol.check: refused destinations answer an error row with no reachability verdict",
          "[agent][wol][destination][security][8277]") {
    LoadedSink sink("wol", /*allow_loopback=*/false);
    for (const char* host : {"127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "::1",
                             "192.0.0.192", "fd00:ec2::1", "fd20:ce::254", "fd00:c1::a9fe:a9fe"}) {
        INFO(host);
        const auto r = sink.run("check", {{"host", host}, {"count", "1"}, {"timeout_ms", "100"}});
        CHECK(r.rc != 0);
        CHECK(has(r.captured, "check|error|destination_refused"));
        CHECK_FALSE(has(r.captured, "reachable"));
        CHECK_FALSE(has(r.captured, "mechanism|"));
    }
}

TEST_CASE("wol.check: the opt-in admits loopback and nothing in the never-allowed tier",
          "[agent][wol][destination][security][8277]") {
    LoadedSink sink("wol", /*allow_loopback=*/true);
    const auto lo = sink.run("check", {{"host", "127.0.0.1"}, {"count", "1"}, {"timeout_ms", "100"}});
    CHECK_FALSE(has(lo.captured, "destination_refused"));
    const auto md = sink.run("check", {{"host", "169.254.169.254"}, {"count", "1"}});
    CHECK(has(md.captured, "check|error|destination_refused"));
}

TEST_CASE("discovery.scan_subnet: a subnet whose every host is refused is an error, never a sweep",
          "[agent][discovery][destination][security][8277]") {
    LoadedSink sink("discovery", /*allow_loopback=*/false);
    for (const char* subnet : {"127.0.0.0/24", "169.254.169.0/24", "224.0.0.0/24", "240.0.0.0/24",
                               "0.0.0.0/24"}) {
        INFO(subnet);
        const auto r = sink.run("scan_subnet", {{"subnet", subnet}, {"timeout_ms", "100"}});
        CHECK(r.rc != 0);
        CHECK(has(r.captured, "status|error|destination_refused"));
        CHECK_FALSE(has(r.captured, "host|"));
    }
}

TEST_CASE("discovery.scan_subnet: the opt-in admits loopback hosts, never link-local",
          "[agent][discovery][destination][security][8277]") {
    LoadedSink sink("discovery", /*allow_loopback=*/true);
    const auto lo = sink.run("scan_subnet", {{"subnet", "127.0.0.0/30"}, {"timeout_ms", "100"}});
    CHECK_FALSE(has(lo.captured, "destination_refused"));
    const auto ll = sink.run("scan_subnet", {{"subnet", "169.254.169.0/30"}, {"timeout_ms", "100"}});
    CHECK(has(ll.captured, "status|error|destination_refused"));
}

#endif // !_WIN32
