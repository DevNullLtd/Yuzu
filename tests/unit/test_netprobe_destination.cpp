/**
 * test_netprobe_destination.cpp -- #8277: netprobe icmp/tcp are the ungated outbound sink
 * (`Infrastructure:Read`, ExecuteGate::None), so the destination guard is exercised against the
 * REAL plugin through LocalDispatcher: a refused destination reports the closed token
 * `refused-destination` with no latency, no loss figure from a probe and no address; loopback is
 * refused by default and accepted only under the endpoint-wide opt-in; the never-allowed classes
 * (link-local/metadata, unspecified, multicast, reserved) are refused under the opt-in too.
 * Literals only: no DNS, no packet leaves the machine for a refused target.
 */
#include <catch2/catch_test_macros.hpp>

#ifndef _WIN32

#include "outbound_sink_test_support.hpp"

#include <string>

using yuzu::test::outbound::LoadedSink;
using yuzu::test::outbound::plugin_present;

// netprobe is a build_examples-only library: a build without it skips these cases (#8277).
// When the build did build it (YUZU_NETPROBE_BUILT), a lookup miss FAILS instead, so a wrong
// working directory cannot turn the guard coverage into a green skip.
#ifdef YUZU_NETPROBE_BUILT
#define REQUIRE_NETPROBE_OR_SKIP() REQUIRE(plugin_present("netprobe"))
#else
#define REQUIRE_NETPROBE_OR_SKIP()                                                              \
    do {                                                                                        \
        if (!plugin_present("netprobe"))                                                        \
            SKIP("netprobe plugin not built (build_examples=false)");                           \
    } while (false)
#endif

namespace {
std::vector<YuzuParam> probe(const char* targets, const char* extra_key = nullptr,
                             const char* extra_val = nullptr) {
    std::vector<YuzuParam> p{{"targets", targets}, {"count", "1"}, {"timeout_ms", "100"}};
    if (extra_key)
        p.push_back({extra_key, extra_val});
    return p;
}
bool has(const std::string& s, const char* needle) { return s.find(needle) != std::string::npos; }
} // namespace

TEST_CASE("netprobe: loopback, metadata, unspecified, multicast and reserved targets are refused by "
          "default",
          "[agent][netprobe][destination][security][8277]") {
    REQUIRE_NETPROBE_OR_SKIP();
    LoadedSink sink("netprobe", /*allow_loopback=*/false);
    for (const char* target : {"127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "240.0.0.1",
                               "168.63.129.16", "100.100.100.200", "192.0.0.192"}) {
        INFO(target);
        for (const char* action : {"tcp", "icmp"}) {
            INFO(action);
            const auto r = sink.run(action, probe(target, "port", "443"));
            CHECK(has(r.captured, "refused-destination"));
            // A refusal is a status, never a probe result: no connect was attempted.
            CHECK_FALSE(has(r.captured, "|ok"));
            CHECK_FALSE(has(r.captured, "resolve-failed"));
        }
    }
}

TEST_CASE("netprobe: the loopback opt-in admits loopback only, never the never-allowed classes",
          "[agent][netprobe][destination][security][8277]") {
    REQUIRE_NETPROBE_OR_SKIP();
    LoadedSink sink("netprobe", /*allow_loopback=*/true);
    // Loopback is vetted (a closed port: the connect is refused by the kernel, a normal probe row).
    const auto lo = sink.run("tcp", probe("127.0.0.1", "port", "1"));
    CHECK_FALSE(has(lo.captured, "refused-destination"));
    CHECK(has(lo.captured, "127.0.0.1|tcp:1"));
    // The never-allowed tier has no switch.
    for (const char* target : {"169.254.169.254", "0.0.0.0", "224.0.0.1", "240.0.0.1",
                               "168.63.129.16", "100.100.100.200", "192.0.0.192"}) {
        INFO(target);
        const auto r = sink.run("tcp", probe(target, "port", "443"));
        CHECK(has(r.captured, "refused-destination"));
    }
}

TEST_CASE("netprobe: an IPv6 literal is not a valid probe target (invalid-target, no lookup)",
          "[agent][netprobe][destination][8277]") {
    REQUIRE_NETPROBE_OR_SKIP();
    LoadedSink sink("netprobe", /*allow_loopback=*/true);
    const auto r = sink.run("tcp", probe("::1", "port", "443"));
    CHECK(has(r.captured, "invalid-target"));
}

TEST_CASE("netprobe: a private (RFC 1918) literal is not refused by the guard",
          "[agent][netprobe][destination][8277]") {
    REQUIRE_NETPROBE_OR_SKIP();
    LoadedSink sink("netprobe", /*allow_loopback=*/false);
    const auto r = sink.run("tcp", probe("10.255.255.1", "port", "443"));
    CHECK_FALSE(has(r.captured, "refused-destination"));
}

TEST_CASE("netprobe: an unresolvable name fails closed as resolve-failed, not as a probe result",
          "[agent][netprobe][destination][8277]") {
    REQUIRE_NETPROBE_OR_SKIP();
    LoadedSink sink("netprobe", /*allow_loopback=*/true);
    const auto r = sink.run("tcp", probe("no-such-host.invalid", "port", "443"));
    CHECK(has(r.captured, "resolve-failed"));
    CHECK_FALSE(has(r.captured, "refused-destination"));
}

#endif // !_WIN32
