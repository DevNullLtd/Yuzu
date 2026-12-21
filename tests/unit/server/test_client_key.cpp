/**
 * test_client_key.cpp — #8307 part A: the pure login client-key resolver, its boot validation,
 * the httplib glue, and real-occupancy checks against the real Pbkdf2Budget and RateLimiter
 * (no mocks; no database). The route-level wiring (AuthRoutes::acquire_pbkdf2 keying the
 * break-glass lane) is covered in test_auth_routes_hardened.cpp.
 */

#include "client_key_http.hpp"
#include "pbkdf2_budget.hpp"
#include "rate_limiter.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdio>
#include <set>
#include <string>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::client_key;

namespace {
TrustedProxyConfig proxies(std::vector<std::string> cidrs, int hops) {
    auto c = TrustedProxyConfig::make(cidrs, hops);
    REQUIRE(c.has_value());
    return *c;
}
const TrustedProxyConfig kNone{};
} // namespace

TEST_CASE("client key: no proxy configured keys on the canonical peer", "[client_key][8307]") {
    CHECK(resolve_client_key("203.0.113.5", "", kNone).key == "203.0.113.5");
    CHECK(resolve_client_key("203.0.113.5", "", kNone).note == Note::kOk);
    // The header is never read when nobody is trusted: a client cannot pick its key.
    CHECK(resolve_client_key("203.0.113.5", "9.9.9.9", kNone).key == "203.0.113.5");
    CHECK(resolve_client_key("203.0.113.5", "9.9.9.9", kNone).note == Note::kOk);
}

TEST_CASE("client key: IPv4-mapped IPv6 collapses to IPv4", "[client_key][8307]") {
    CHECK(resolve_client_key("::ffff:203.0.113.5", "", kNone).key == "203.0.113.5");
    CHECK(resolve_client_key("::FFFF:cb00:7105", "", kNone).key == "203.0.113.5");
    CHECK(resolve_client_key("0:0:0:0:0:ffff:203.0.113.5", "", kNone).key == "203.0.113.5");
}

TEST_CASE("client key: an IPv6 address is keyed on its fixed /64", "[client_key][8307]") {
    const auto a = resolve_client_key("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "", kNone).key;
    const auto b = resolve_client_key("2001:db8:1:2::1", "", kNone).key;
    CHECK(a == b);
    CHECK(a == "2001:db8:1:2::/64");
    CHECK(resolve_client_key("2001:db8:1:3::1", "", kNone).key != a); // the next /64
    CHECK(resolve_client_key("2001:DB8:1:2::1", "", kNone).key == a); // case-insensitive
    // 2^16 addresses of one /64 collapse to ONE key.
    std::set<std::string> keys;
    for (unsigned i = 0; i < 65536; ++i) {
        char buf[64];
        std::snprintf(buf, sizeof buf, "2001:db8:aa:bb:%x:0:0:%x", i, 65535 - i);
        keys.insert(resolve_client_key(buf, "", kNone).key);
    }
    CHECK(keys.size() == 1);
    // An IPv4 key and an IPv6 key never collide.
    CHECK(resolve_client_key("1.2.3.4", "", kNone).key != resolve_client_key("::1", "", kNone).key);
}

TEST_CASE("client key: an unparseable peer is the unattributed bucket", "[client_key][8307]") {
    for (const char* bad : {"", "not-an-ip", "1.2.3", "300.1.1.1", "1.2.3.4:80", "[::1]", "fe80::1%eth0"}) {
        INFO(bad);
        const auto r = resolve_client_key(bad, "", kNone);
        CHECK(r.key == kUnattributed);
        CHECK(r.note == Note::kBadPeer);
    }
}

TEST_CASE("client key: an untrusted peer's X-Forwarded-For is ignored", "[client_key][8307]") {
    const auto cfg = proxies({"10.0.0.0/24"}, 1);
    const auto r = resolve_client_key("203.0.113.9", "198.51.100.1", cfg);
    CHECK(r.key == "203.0.113.9");
    CHECK(r.note == Note::kUntrustedSource);
    // Not the same as a peer one address outside the range.
    CHECK(resolve_client_key("10.0.1.1", "198.51.100.1", cfg).note == Note::kUntrustedSource);
    CHECK(resolve_client_key("10.0.0.1", "198.51.100.1", cfg).note == Note::kOk);
}

TEST_CASE("client key: a trusted peer is keyed on the entry hops places from the right",
          "[client_key][8307]") {
    SECTION("one hop: the last entry") {
        const auto cfg = proxies({"10.0.0.0/24"}, 1);
        CHECK(resolve_client_key("10.0.0.1", "198.51.100.1", cfg).key == "198.51.100.1");
        // Entries to the left are the client's: ignored, whatever they say.
        CHECK(resolve_client_key("10.0.0.1", "6.6.6.6, 198.51.100.1", cfg).key == "198.51.100.1");
        CHECK(resolve_client_key("10.0.0.1", "garbage!!, 6.6.6.6,198.51.100.1", cfg).key ==
              "198.51.100.1");
        CHECK(resolve_client_key("10.0.0.1", "  198.51.100.1  ", cfg).key == "198.51.100.1");
    }
    SECTION("two hops: the second from the right") {
        const auto cfg = proxies({"10.0.0.0/24"}, 2);
        CHECK(resolve_client_key("10.0.0.1", "198.51.100.1, 10.0.0.77", cfg).key == "198.51.100.1");
        CHECK(resolve_client_key("10.0.0.1", "6.6.6.6, 198.51.100.1, 10.0.0.77", cfg).key ==
              "198.51.100.1");
        // Fewer entries than hops: unusable, not "the leftmost".
        const auto r = resolve_client_key("10.0.0.1", "198.51.100.1", cfg);
        CHECK(r.key == kUnattributed);
        CHECK(r.note == Note::kBadClaim);
    }
    SECTION("an IPv6 claim is keyed on its /64 and a mapped one on its IPv4") {
        const auto cfg = proxies({"10.0.0.0/24"}, 1);
        CHECK(resolve_client_key("10.0.0.1", "2001:db8:5:6::9", cfg).key == "2001:db8:5:6::/64");
        CHECK(resolve_client_key("10.0.0.1", "::ffff:198.51.100.1", cfg).key == "198.51.100.1");
    }
    SECTION("an IPv6 proxy range") {
        const auto cfg = proxies({"2001:db8:ffff::/48"}, 1);
        CHECK(resolve_client_key("2001:db8:ffff:1::5", "198.51.100.1", cfg).key == "198.51.100.1");
        CHECK(resolve_client_key("2001:db8:fffe::5", "198.51.100.1", cfg).note ==
              Note::kUntrustedSource);
    }
    SECTION("an IPv4 range trusts the IPv4-mapped spelling of the peer") {
        const auto cfg = proxies({"10.0.0.0/24"}, 1);
        CHECK(resolve_client_key("::ffff:10.0.0.1", "198.51.100.1", cfg).key == "198.51.100.1");
    }
}

TEST_CASE("client key: an unusable claim from a trusted peer is unattributed, never the proxy",
          "[client_key][8307]") {
    const auto cfg = proxies({"10.0.0.0/24"}, 1);
    const auto check = [&](std::string_view xff, Note want) {
        INFO("xff='" << xff << "'");
        const auto r = resolve_client_key("10.0.0.1", xff, cfg);
        CHECK(r.key == kUnattributed);
        CHECK(r.key != "10.0.0.1");
        CHECK(r.note == want);
    };
    check("", Note::kNoClaim);                    // header absent
    check("198.51.100.1,", Note::kBadClaim);      // trailing comma: the last entry is empty
    check("198.51.100.1, ", Note::kBadClaim);     // trailing comma and blank
    check("not-an-address", Note::kBadClaim);
    check("198.51.100.1:443", Note::kBadClaim);   // a port: not a bare address
    check("999.1.1.1", Note::kBadClaim);
    check("010.1.1.1", Note::kBadClaim);          // leading zero: ambiguous, refused
    check("<script>alert(1)</script>", Note::kBadClaim);
    check(",", Note::kBadClaim);
    // Many unattributed requests share ONE key: the key never carries header text.
    CHECK(resolve_client_key("10.0.0.1", "x1", cfg).key == resolve_client_key("10.0.0.1", "x2", cfg).key);
}

TEST_CASE("client key: the result is never header text", "[client_key][8307]") {
    const auto cfg = proxies({"10.0.0.0/24"}, 1);
    for (const char* xff : {"198.51.100.1", "2001:db8::1", "::ffff:1.2.3.4", "bad", ""}) {
        const auto k = resolve_client_key("10.0.0.1", xff, cfg).key;
        if (k != kUnattributed)
            for (char c : k)
                CHECK(std::string_view("0123456789abcdef.:/").find(c) != std::string_view::npos);
        CHECK(k.size() <= 24);
    }
}

TEST_CASE("client key: boot validation", "[client_key][8307]") {
    using V = std::vector<std::string>;
    CHECK(TrustedProxyConfig::make({}, 0).has_value());
    CHECK_FALSE(TrustedProxyConfig::make({}, 0)->enabled());
    CHECK(TrustedProxyConfig::make(V{"10.0.0.0/24"}, 1)->enabled());
    CHECK(TrustedProxyConfig::make(V{"10.0.0.0/24", "2001:db8::/32", "192.0.2.1"}, 2)->network_count() == 3);
    // hops without a CIDR, and a CIDR without hops, are refused.
    CHECK_FALSE(TrustedProxyConfig::make(V{}, 1).has_value());
    CHECK_FALSE(TrustedProxyConfig::make(V{"10.0.0.0/24"}, 0).has_value());
    CHECK_FALSE(TrustedProxyConfig::make(V{"10.0.0.0/24"}, 17).has_value());
    CHECK_FALSE(TrustedProxyConfig::make(V{"10.0.0.0/24"}, -1).has_value());
    // Trusting the whole internet is refused.
    CHECK_FALSE(TrustedProxyConfig::make(V{"0.0.0.0/0"}, 1).has_value());
    CHECK_FALSE(TrustedProxyConfig::make(V{"::/0"}, 1).has_value());
    CHECK_FALSE(TrustedProxyConfig::make(V{"10.0.0.0/24", "0.0.0.0/0"}, 1).has_value());
    CHECK_FALSE(TrustedProxyConfig::make(V{"::ffff:0.0.0.0/96"}, 1).has_value()); // maps to /0
    // Malformed entries are refused (not silently dropped).
    for (const char* bad : {"", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/x", "2001:db8::/129",
                            "nope", "10.0.0/24", "10.0.0.0/24/1"})
        CHECK_FALSE(TrustedProxyConfig::make(V{bad}, 1).has_value());
    // A bare address is an exact match.
    const auto exact = proxies({"10.0.0.1"}, 1);
    CHECK(resolve_client_key("10.0.0.1", "1.1.1.1", exact).note == Note::kOk);
    CHECK(resolve_client_key("10.0.0.2", "1.1.1.1", exact).note == Note::kUntrustedSource);
    // An IPv4-mapped IPv6 range is that IPv4 range.
    const auto mapped = proxies({"::ffff:10.0.0.0/120"}, 1);
    CHECK(resolve_client_key("10.0.0.9", "1.1.1.1", mapped).note == Note::kOk);
    CHECK(resolve_client_key("10.0.1.9", "1.1.1.1", mapped).note == Note::kUntrustedSource);
}

TEST_CASE("client key: repeated X-Forwarded-For lines are one list, in order", "[client_key][8307]") {
    const auto cfg = proxies({"10.0.0.0/24"}, 1);
    httplib::Request req;
    req.remote_addr = "10.0.0.1";
    // A client's own line first, the proxy's appended after: the proxy's is the last entry.
    req.headers.emplace("X-Forwarded-For", "6.6.6.6");
    req.headers.emplace("X-Forwarded-For", "198.51.100.1");
    CHECK(resolve_login_client_key(req, cfg).key == "198.51.100.1");
    CHECK(joined_forwarded_for(req) == "6.6.6.6, 198.51.100.1");
    // Header names are case-insensitive.
    httplib::Request lower;
    lower.remote_addr = "10.0.0.1";
    lower.headers.emplace("x-forwarded-for", "198.51.100.2");
    CHECK(resolve_login_client_key(lower, cfg).key == "198.51.100.2");
}

// ---- real occupancy (the real Pbkdf2Budget, no mock) -----------------------------------------

namespace {
/// What AuthRoutes::acquire_pbkdf2 does: key the budget on the resolved client.
Pbkdf2Budget::Slot acquire_for(Pbkdf2Budget& b, Pbkdf2Class cls, std::string_view peer,
                               std::string_view xff, const TrustedProxyConfig& cfg) {
    return b.try_acquire(cls, resolve_client_key(peer, xff, cfg).key);
}
} // namespace

TEST_CASE("break-glass lane: two clients behind one trusted proxy hold separate slots",
          "[client_key][8307][pbkdf2]") {
    Pbkdf2Budget b(66); // break-glass lane of 4
    REQUIRE(b.break_glass_cap() == 4);
    const auto cfg = proxies({"10.0.0.0/24"}, 1);
    auto a = acquire_for(b, Pbkdf2Class::kBreakGlass, "10.0.0.1", "198.51.100.1", cfg);
    auto c = acquire_for(b, Pbkdf2Class::kBreakGlass, "10.0.0.1", "198.51.100.2", cfg);
    CHECK(a.ok());
    CHECK(c.ok());
    // The SAME client's second attempt is still one-per-source.
    auto a2 = acquire_for(b, Pbkdf2Class::kBreakGlass, "10.0.0.1", "198.51.100.1", cfg);
    CHECK_FALSE(a2.ok());
    CHECK(a2.refusal() == Pbkdf2Refusal::kPerSource);
}

TEST_CASE("break-glass lane: with no trusted proxy configured the second client is refused",
          "[client_key][8307][pbkdf2]") {
    Pbkdf2Budget b(66);
    auto a = acquire_for(b, Pbkdf2Class::kBreakGlass, "10.0.0.1", "198.51.100.1", kNone);
    auto c = acquire_for(b, Pbkdf2Class::kBreakGlass, "10.0.0.1", "198.51.100.2", kNone);
    CHECK(a.ok());
    CHECK_FALSE(c.ok()); // everyone behind the proxy shares one slot (the pre-#8307 behaviour)
    CHECK(c.refusal() == Pbkdf2Refusal::kPerSource);
}

TEST_CASE("break-glass lane: one IPv6 /64 holds ONE slot, however many addresses it uses",
          "[client_key][8307][pbkdf2]") {
    Pbkdf2Budget b(66);
    std::vector<Pbkdf2Budget::Slot> held;
    int admitted = 0;
    for (unsigned i = 0; i < 64; ++i) {
        char buf[64];
        std::snprintf(buf, sizeof buf, "2001:db8:1:2:%x::%x", i, i + 1);
        auto s = acquire_for(b, Pbkdf2Class::kBreakGlass, buf, "", kNone);
        if (s.ok()) {
            ++admitted;
            held.push_back(std::move(s));
        }
    }
    CHECK(admitted == 1);
    // A different /64 gets its own.
    CHECK(acquire_for(b, Pbkdf2Class::kBreakGlass, "2001:db8:1:3::1", "", kNone).ok());
    // The same collapse applies to the unauthenticated lane's per-source cap (4).
    Pbkdf2Budget u(66, 4);
    std::vector<Pbkdf2Budget::Slot> uheld;
    int u_ok = 0;
    for (unsigned i = 0; i < 40; ++i) {
        char buf[64];
        std::snprintf(buf, sizeof buf, "2001:db8:9:9:%x::1", i);
        auto s = acquire_for(u, Pbkdf2Class::kUnauthenticated, buf, "", kNone);
        if (s.ok()) {
            ++u_ok;
            uheld.push_back(std::move(s));
        }
    }
    CHECK(u_ok == 4);
}

TEST_CASE("unattributed requests from a trusted proxy share one bucket, not the proxy's own",
          "[client_key][8307][pbkdf2]") {
    Pbkdf2Budget b(66);
    const auto cfg = proxies({"10.0.0.0/24"}, 1);
    auto bad = acquire_for(b, Pbkdf2Class::kBreakGlass, "10.0.0.1", "garbage", cfg);
    CHECK(bad.ok());
    // A request whose claim is usable is not held up by the unattributed one.
    CHECK(acquire_for(b, Pbkdf2Class::kBreakGlass, "10.0.0.1", "198.51.100.1", cfg).ok());
    // A second unattributed request IS (they share the bucket).
    CHECK_FALSE(acquire_for(b, Pbkdf2Class::kBreakGlass, "10.0.0.1", "", cfg).ok());
    // The proxy's own address is never the key: a different proxy peer with a bad claim lands
    // in the SAME unattributed bucket, not under its own address.
    CHECK_FALSE(acquire_for(b, Pbkdf2Class::kBreakGlass, "10.0.0.2", "nonsense", cfg).ok());
}

// ---- through the limiter, with the key the production site builds ---------------------------

TEST_CASE("login limiter: the resolved key separates clients behind a trusted proxy",
          "[client_key][8307][rate_limiter]") {
    const auto cfg = proxies({"10.0.0.0/24"}, 1);
    const auto key_for = [&](const char* xff) {
        httplib::Request req;
        req.remote_addr = "10.0.0.1";
        if (*xff)
            req.headers.emplace("X-Forwarded-For", xff);
        return resolve_login_client_key(req, cfg).key;
    };
    RateLimiter limiter(3);
    for (int i = 0; i < 3; ++i)
        CHECK(limiter.allow(key_for("198.51.100.1")));
    CHECK_FALSE(limiter.allow(key_for("198.51.100.1"))); // client A is out of tokens
    CHECK(limiter.allow(key_for("198.51.100.2")));       // client B, same proxy, is not
    // With no trusted proxy the same two requests share the proxy's key and the second client
    // inherits A's exhausted bucket.
    RateLimiter flat(3);
    const auto peer_key = [&](const char* xff) {
        httplib::Request req;
        req.remote_addr = "10.0.0.1";
        req.headers.emplace("X-Forwarded-For", xff);
        return resolve_login_client_key(req, kNone).key;
    };
    for (int i = 0; i < 3; ++i)
        CHECK(flat.allow(peer_key("198.51.100.1")));
    CHECK_FALSE(flat.allow(peer_key("198.51.100.2")));
    // A spoofed header from an untrusted peer buys nothing: 20 forged entries, one key.
    RateLimiter spoof(5);
    int allowed = 0;
    for (int i = 0; i < 20; ++i) {
        httplib::Request req;
        req.remote_addr = "203.0.113.9"; // not in the proxy range
        req.headers.emplace("X-Forwarded-For", "198.51.100." + std::to_string(i + 1));
        if (spoof.allow(resolve_login_client_key(req, cfg).key))
            ++allowed;
    }
    CHECK(allowed == 5);
}

TEST_CASE("rate limiter: the key space is bounded (cap, and purge_stale frees it)",
          "[client_key][8307][rate_limiter]") {
    RateLimiter limiter(10, 4); // at most four keys
    for (int i = 0; i < 4; ++i)
        CHECK(limiter.allow("k" + std::to_string(i)));
    CHECK(limiter.bucket_count() == 4);
    CHECK_FALSE(limiter.allow("k-new")); // a NEW key at the cap, none stale: refused
    CHECK(limiter.bucket_count() == 4);
    CHECK(limiter.allow("k0")); // an existing key is unaffected
    limiter.purge_stale();      // nothing is 60 s idle yet
    CHECK(limiter.bucket_count() == 4);
}
