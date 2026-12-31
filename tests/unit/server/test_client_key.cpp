/**
 * test_client_key.cpp — #8307 part A: the pure login client-key resolver, its boot validation,
 * the httplib glue, and real-occupancy checks against the real Pbkdf2Budget and RateLimiter
 * (no mocks; no database). The route-level wiring (AuthRoutes::acquire_pbkdf2 keying the
 * break-glass lane) is covered in test_auth_routes_hardened.cpp.
 */

#include <atomic>
#include <chrono>
#include <cstdio>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <yuzu/metrics.hpp>
#include <yuzu/server/server.hpp>

#include "client_key_http.hpp"
#include "pbkdf2_budget.hpp"
#include "rate_limiter.hpp"
#include "test_fake_clock.hpp"

namespace yuzu::server {
/// Test seam (a friend of RateLimiter): drives ONE purge batch under the limiter's own mutex.
struct RateLimiterTestAccess {
    static bool batch(RateLimiter& l) {
        std::lock_guard lock(l.mu_);
        return l.purge_batch_locked(l.now_());
    }
    static std::size_t cursor(RateLimiter& l) {
        std::lock_guard lock(l.mu_);
        return l.purge_cursor_;
    }
    /// Before any insert: let chains grow without a rehash, so a few buckets hold every key.
    static void crowd(RateLimiter& l) {
        std::lock_guard lock(l.mu_);
        l.buckets_.max_load_factor(1e9F);
        l.buckets_.rehash(1);
    }
    static std::size_t buckets(RateLimiter& l) {
        std::lock_guard lock(l.mu_);
        return l.buckets_.bucket_count();
    }
};
} // namespace yuzu::server

using namespace yuzu::server;
using namespace yuzu::server::client_key;

namespace {
TrustedProxyConfig proxies(std::vector<std::string> cidrs, int count) {
    auto c = TrustedProxyConfig::make(cidrs, count);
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
    for (const char* bad : {"", "not-an-ip", "1.2.3", "300.1.1.1", "1.2.3.4:80", "[::1]", "%eth0"}) {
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

TEST_CASE("client key: a trusted peer is keyed on the entry count places from the right",
          "[client_key][8307]") {
    SECTION("count 1: the last entry") {
        const auto cfg = proxies({"10.0.0.0/24"}, 1);
        CHECK(resolve_client_key("10.0.0.1", "198.51.100.1", cfg).key == "198.51.100.1");
        // Entries to the left are the client's: ignored, whatever they say.
        CHECK(resolve_client_key("10.0.0.1", "6.6.6.6, 198.51.100.1", cfg).key == "198.51.100.1");
        CHECK(resolve_client_key("10.0.0.1", "garbage!!, 6.6.6.6,198.51.100.1", cfg).key ==
              "198.51.100.1");
        CHECK(resolve_client_key("10.0.0.1", "  198.51.100.1  ", cfg).key == "198.51.100.1");
    }
    SECTION("count 2: the second from the right") {
        const auto cfg = proxies({"10.0.0.0/24"}, 2);
        CHECK(resolve_client_key("10.0.0.1", "198.51.100.1, 10.0.0.77", cfg).key == "198.51.100.1");
        CHECK(resolve_client_key("10.0.0.1", "6.6.6.6, 198.51.100.1, 10.0.0.77", cfg).key ==
              "198.51.100.1");
        // Fewer entries than the count: unusable, not "the leftmost".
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
    // A count without a CIDR, and a CIDR without a count, are refused.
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
                            "nope", "10.0.0/24", "10.0.0.0/24/1", "10.0.0.0/08", "2001:db8::/048"})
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
    CHECK_FALSE(c.ok()); // everyone behind the proxy shares one slot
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


// ---- zone ids, IPv6 claim forms, boot validation extras (round 1: S1, S4) ----------------------

TEST_CASE("client key: a zone id on the PEER is stripped, never on an X-Forwarded-For entry",
          "[client_key][8307]") {
    // getnameinfo() gives a link-local peer as "fe80::1%lo": the zone is local scope.
    CHECK(resolve_client_key("fe80::1%en0", "", kNone).key == "fe80:0:0:0::/64");
    CHECK(resolve_client_key("fe80::1%2", "", kNone).key == "fe80:0:0:0::/64");
    CHECK(resolve_client_key("fe80::1%lo", "", kNone).note == Note::kOk);
    CHECK(canonical_peer_key("fe80::1%en0") == canonical_peer_key("fe80::2"));
    const auto cfg = proxies({"fe80::/10"}, 1);
    CHECK(resolve_client_key("fe80::5%eth0", "198.51.100.1", cfg).key == "198.51.100.1");
    // Client-written text: a zone id (or brackets) is NOT an address.
    const auto cfg4 = proxies({"10.0.0.0/24"}, 1);
    for (const char* xff : {"fe80::1%eth0", "[2001:db8::1]", "[2001:db8::1]:443", "2001:db8::1%2"}) {
        INFO(xff);
        const auto r = resolve_client_key("10.0.0.1", xff, cfg4);
        CHECK(r.key == kUnattributed);
        CHECK(r.note == Note::kBadClaim);
    }
}

TEST_CASE("client key: IPv6 claim forms in X-Forwarded-For", "[client_key][8307]") {
    const auto cfg = proxies({"10.0.0.0/24"}, 1);
    CHECK(resolve_client_key("10.0.0.1", "2001:DB8:5:6::9", cfg).key == "2001:db8:5:6::/64");
    CHECK(resolve_client_key("10.0.0.1", "::ffff:198.51.100.7", cfg).key == "198.51.100.7");
    CHECK(resolve_client_key("10.0.0.1", "64:ff9b::198.51.100.7", cfg).note == Note::kOk);
    CHECK(resolve_client_key("10.0.0.1", "   ", cfg).note == Note::kBadClaim);
    CHECK(resolve_client_key("10.0.0.1", "198.51.100.1, \t", cfg).note == Note::kBadClaim);
}

TEST_CASE("client key: a bad peer under a trusted configuration is unattributed, not trusted",
          "[client_key][8307]") {
    const auto cfg = proxies({"10.0.0.0/24"}, 1);
    const auto r = resolve_client_key("not-an-ip", "198.51.100.1", cfg);
    CHECK(r.key == kUnattributed);
    CHECK(r.note == Note::kBadPeer);
}

TEST_CASE("client key: CIDR extremes and the largest count", "[client_key][8307]") {
    using V = std::vector<std::string>;
    CHECK(TrustedProxyConfig::make(V{"10.0.0.0/1"}, 1).has_value());
    CHECK(TrustedProxyConfig::make(V{"10.0.0.1/32"}, 16).has_value());
    CHECK(TrustedProxyConfig::make(V{"2001:db8::1/128"}, 1).has_value());
    CHECK(TrustedProxyConfig::make(V{"2001:db8::/1"}, 1).has_value());
    CHECK_FALSE(TrustedProxyConfig::make(V{"10.0.0.0/24"}, 17).has_value());
    // 16 proxies: the 16th entry from the right.
    std::string xff;
    for (int i = 16; i >= 1; --i)
        xff += (xff.empty() ? "" : ",") + std::string("198.51.100.") + std::to_string(i);
    const auto cfg = proxies({"10.0.0.0/24"}, 16);
    CHECK(resolve_client_key("10.0.0.1", xff, cfg).key == "198.51.100.16");
    // A blank line among repeated lines is an empty entry; the count decides whether it matters.
    httplib::Request req;
    req.remote_addr = "10.0.0.1";
    req.headers.emplace("X-Forwarded-For", "198.51.100.1");
    req.headers.emplace("X-Forwarded-For", "");
    CHECK(resolve_login_client_key(req, proxies({"10.0.0.0/24"}, 1)).note == Note::kBadClaim);
    CHECK(resolve_login_client_key(req, proxies({"10.0.0.0/24"}, 2)).key == "198.51.100.1");
}

TEST_CASE("client key: very wide trusted ranges are reported for a boot warning",
          "[client_key][8307]") {
    using V = std::vector<std::string>;
    CHECK(TrustedProxyConfig::make(V{"10.0.0.0/16", "2001:db8::/48", "192.0.2.1"}, 1)
              ->wide_ranges()
              .empty());
    const auto w = TrustedProxyConfig::make(V{"10.0.0.0/8", "2001:db8::/32", "192.0.2.0/24"}, 1);
    REQUIRE(w.has_value());
    CHECK(w->wide_ranges() == V{"10.0.0.0/8", "2001:db8::/32"});
}

// ---- the metric (round 1: S3) -----------------------------------------------------------------

TEST_CASE("client key: the closed Note set and the degraded counter", "[client_key][8307][metrics]") {
    // The label of every Note is distinct, and only kOk is "ok": a new Note cannot ride on "ok".
    std::set<std::string> labels;
    for (int i = 0; i < kNoteCount; ++i)
        labels.insert(to_string(static_cast<Note>(i)));
    CHECK(labels.size() == static_cast<std::size_t>(kNoteCount));
    CHECK(std::string(to_string(Note::kCount_)) == "invalid"); // the sentinel is never labelled ok
    CHECK(labels == std::set<std::string>{"ok", "untrusted_source", "no_claim", "bad_claim",
                                          "bad_peer", "no_claim_reserved_peer"});

    yuzu::MetricsRegistry m;
    count_degraded(m, Note::kOk); // counts nothing
    count_degraded(m, Note::kNoClaim);
    count_degraded(m, Note::kNoClaim);
    count_degraded(m, Note::kBadClaim);
    count_degraded(m, Note::kUntrustedSource);
    count_degraded(m, Note::kBadPeer);
    const auto v = [&](const char* r) {
        return m.counter("yuzu_auth_client_key_degraded_total", {{"reason", r}}).value();
    };
    CHECK(v("no_claim") == 2.0);
    CHECK(v("bad_claim") == 1.0);
    CHECK(v("untrusted_source") == 1.0);
    CHECK(v("bad_peer") == 1.0);
    CHECK(v("ok") == 0.0);
}

// ---- the production limiter-key glue (round 1: B2) ---------------------------------------------

namespace {
httplib::Request make_req(const char* peer, const char* xff = "") {
    httplib::Request req;
    req.remote_addr = peer;
    if (*xff)
        req.headers.emplace("X-Forwarded-For", xff);
    return req;
}
using yuzu::test::FakeClock;
} // namespace

TEST_CASE("limiter_key_for: the LOGIN bucket is trust-resolved, every other bucket is the /64 peer",
          "[client_key][8307][rate_limiter]") {
    const auto cfg = proxies({"10.0.0.0/24"}, 1);
    const auto req = make_req("10.0.0.1", "198.51.100.1");
    CHECK(limiter_key_for(req, true, cfg).key == "198.51.100.1");
    // The API / probe bucket never trusts the header, even from a trusted peer.
    CHECK(limiter_key_for(req, false, cfg).key == "10.0.0.1");
    CHECK(limiter_key_for(req, false, cfg).note == Note::kOk);
    // A v6 /64 flood is ONE API key.
    std::set<std::string> keys;
    for (unsigned i = 0; i < 4096; ++i) {
        char buf[64];
        std::snprintf(buf, sizeof buf, "2001:db8:1:2:%x::%x", i, i);
        keys.insert(limiter_key_for(make_req(buf), false, kNone).key);
    }
    CHECK(keys.size() == 1);
}

TEST_CASE("login limiter: the production key separates clients behind a trusted proxy",
          "[client_key][8307][rate_limiter]") {
    FakeClock clk; // frozen: no refill, so the counts are exact
    const auto cfg = proxies({"10.0.0.0/24"}, 1);
    const auto key_for = [&](const char* xff, const TrustedProxyConfig& c) {
        return limiter_key_for(make_req("10.0.0.1", xff), true, c).key;
    };
    RateLimiter limiter(3, RateLimiter::kMaxBuckets, clk.fn());
    for (int i = 0; i < 3; ++i)
        CHECK(limiter.allow(key_for("198.51.100.1", cfg)));
    CHECK_FALSE(limiter.allow(key_for("198.51.100.1", cfg))); // client A is out of tokens
    CHECK(limiter.allow(key_for("198.51.100.2", cfg)));       // client B, same proxy, is not
    RateLimiter flat(3, RateLimiter::kMaxBuckets, clk.fn());  // nothing trusted: one shared key
    for (int i = 0; i < 3; ++i)
        CHECK(flat.allow(key_for("198.51.100.1", kNone)));
    CHECK_FALSE(flat.allow(key_for("198.51.100.2", kNone)));
    // 20 forged headers from a peer outside the range: ONE key, exactly `rate` admitted.
    RateLimiter spoof(5, RateLimiter::kMaxBuckets, clk.fn());
    int allowed = 0;
    for (int i = 0; i < 20; ++i) {
        const auto k = limiter_key_for(
            make_req("203.0.113.9", ("198.51.100." + std::to_string(i + 1)).c_str()), true, cfg);
        if (spoof.allow(k.key))
            ++allowed;
    }
    CHECK(allowed == 5);
}

// ---- the bounded key space (round 1: B1) -------------------------------------------------------

TEST_CASE("rate limiter at its key cap: no rescan per miss, one shared overflow bucket",
          "[client_key][8307][rate_limiter]") {
    FakeClock clk;
    RateLimiter limiter(5, 4, clk.fn()); // at most four keys, rate/burst 5
    for (int i = 0; i < 4; ++i)
        CHECK(limiter.allow("k" + std::to_string(i)));
    REQUIRE(limiter.bucket_count() == 4);
    // 100 NEW keys inside one interval: no purge batch at all,
    // and they share ONE overflow bucket: its burst of 5 is admitted, the rest refused.
    int admitted = 0;
    for (int i = 0; i < 100; ++i)
        if (limiter.allow("new" + std::to_string(i)))
            ++admitted;
    CHECK(admitted == 5);
    CHECK(limiter.purge_batches_run() == 0);
    CHECK(limiter.bucket_count() == 4); // overflow never grows the map
    CHECK(limiter.take_overflow_count() == 100);
    CHECK(limiter.take_overflow_count() == 0);
    // An existing key is unaffected by the exhausted overflow bucket.
    CHECK(limiter.allow("k0"));
    // After one interval, a miss runs exactly ONE batch, and further misses in that same
    // interval run none.
    clk.advance(std::chrono::seconds(2));
    (void)limiter.allow("again0");
    CHECK(limiter.purge_batches_run() == 1);
    for (int i = 1; i < 100; ++i)
        (void)limiter.allow("again" + std::to_string(i));
    CHECK(limiter.purge_batches_run() == 1);
}

TEST_CASE("rate limiter recovers after a flood: purge frees capacity, new keys are tracked again",
          "[client_key][8307][rate_limiter]") {
    FakeClock clk;
    RateLimiter limiter(5, 8, clk.fn());
    for (int i = 0; i < 8; ++i)
        CHECK(limiter.allow("flood" + std::to_string(i)));
    for (int i = 0; i < 20; ++i)
        (void)limiter.allow("over" + std::to_string(i)); // overflow
    CHECK(limiter.take_overflow_count() == 20);
    // Not stale yet: a purge frees nothing.
    clk.advance(std::chrono::seconds(30));
    limiter.purge_stale();
    CHECK(limiter.bucket_count() == 8);
    // Idle past the 60 s staleness: the sweep frees all of it and the next client is a real key.
    clk.advance(std::chrono::seconds(40));
    limiter.purge_stale();
    CHECK(limiter.bucket_count() == 0);
    CHECK(limiter.allow("legit"));
    CHECK(limiter.bucket_count() == 1);
    CHECK(limiter.take_overflow_count() == 0);
}

TEST_CASE("rate limiter: an at-cap miss after the interval purges stale keys and is admitted normally",
          "[client_key][8307][rate_limiter]") {
    FakeClock clk;
    RateLimiter limiter(5, 4, clk.fn());
    for (int i = 0; i < 4; ++i)
        CHECK(limiter.allow("k" + std::to_string(i)));
    clk.advance(std::chrono::seconds(120)); // all four are stale now
    CHECK(limiter.allow("fresh"));          // one inline batch frees room: a real key, no overflow
    CHECK(limiter.take_overflow_count() == 0);
    CHECK(limiter.bucket_count() == 1);
}

TEST_CASE("rate limiter: a sweep over a large map runs in many short batches",
          "[client_key][8307][rate_limiter]") {
    FakeClock clk;
    RateLimiter limiter(5, RateLimiter::kMaxBuckets, clk.fn());
    constexpr int kKeys = 20000;
    for (int i = 0; i < kKeys; ++i)
        (void)limiter.allow("k" + std::to_string(i));
    REQUIRE(limiter.bucket_count() == static_cast<std::size_t>(kKeys));
    clk.advance(std::chrono::seconds(120));
    const auto before = limiter.purge_batches_run();
    limiter.purge_stale();
    CHECK(limiter.bucket_count() == 0);
    // 20000 entries at kPurgeBatch (4096) per mutex hold: several holds, never one long one.
    CHECK(limiter.purge_batches_run() - before >= kKeys / RateLimiter::kPurgeBatch);
}

TEST_CASE("rate limiter: a sweep over a MIX of live and stale keys erases exactly the stale ones",
          "[client_key][8307][rate_limiter]") {
    FakeClock clk;
    RateLimiter limiter(5, RateLimiter::kMaxBuckets, clk.fn());
    constexpr int kKeys = 12000; // three or more batches
    for (int i = 0; i < kKeys; ++i)
        REQUIRE(limiter.allow("k" + std::to_string(i)));
    clk.advance(std::chrono::seconds(120));
    for (int i = 0; i < kKeys; i += 2)
        REQUIRE(limiter.allow("k" + std::to_string(i))); // the even keys are live again
    const auto before = limiter.purge_batches_run();
    limiter.purge_stale();
    CHECK(limiter.purge_batches_run() - before >= 3);
    REQUIRE(limiter.bucket_count() == static_cast<std::size_t>(kKeys / 2));
    // A live key's budget is UNCHANGED by the sweep: after the 120 s it refilled to 5 and the
    // touch took one (4 left), so exactly 4 more admissions on the frozen clock. A cursor bug
    // that erased a live key would hand it a fresh bucket (5 admissions).
    int wrong = 0;
    for (int i = 0; i < kKeys; i += 2) {
        const auto k = "k" + std::to_string(i);
        for (int n = 0; n < 4; ++n)
            wrong += limiter.allow(k) ? 0 : 1;
        wrong += limiter.allow(k) ? 1 : 0;
    }
    CHECK(wrong == 0);
    // A stale key was erased: it re-enters as a NEW key with a full bucket.
    CHECK(limiter.allow("k1"));
}

TEST_CASE("rate limiter: a key inserted between purge batches survives the pass with its budget",
          "[client_key][8307][rate_limiter]") {
    FakeClock clk;
    RateLimiter limiter(5, RateLimiter::kMaxBuckets, clk.fn());
    for (int i = 0; i < 10000; ++i)
        (void)limiter.allow("old" + std::to_string(i));
    clk.advance(std::chrono::seconds(120));
    REQUIRE_FALSE(RateLimiterTestAccess::batch(limiter)); // the pass is not finished
    REQUIRE(limiter.allow("late"));                       // inserted mid-pass (may rehash)
    int guard = 0;
    while (!RateLimiterTestAccess::batch(limiter) && ++guard < 100000) {
    }
    REQUIRE(guard < 100000);
    // Modest claim: a live key inserted mid-pass is not erased by the rest of the pass and keeps
    // its budget. It does NOT prove cursor behaviour across a rehash (the insert may or may not
    // have rehashed); that is best-effort by design and caught by the next sweep.
    int admitted = 0;
    for (int i = 0; i < 10; ++i)
        admitted += limiter.allow("late") ? 1 : 0;
    CHECK(admitted == 4);
}

TEST_CASE("rate limiter: one purge batch over a sparse map is bounded by buckets walked",
          "[client_key][8307][rate_limiter]") {
    FakeClock clk;
    RateLimiter limiter(5, RateLimiter::kMaxBuckets, clk.fn());
    for (int i = 0; i < 100000; ++i)
        (void)limiter.allow("flood" + std::to_string(i));
    clk.advance(std::chrono::seconds(120));
    limiter.purge_stale();
    REQUIRE(limiter.bucket_count() == 0);
    // Erasing leaves the bucket array large and EMPTY: the post-flood sparse map.
    REQUIRE(RateLimiterTestAccess::buckets(limiter) > 4 * RateLimiter::kPurgeBucketWalk);
    CHECK_FALSE(RateLimiterTestAccess::batch(limiter)); // restarted from the cursor, not finished
    // Zero entries were visited, so ONLY the bucket cap stopped this batch.
    CHECK(RateLimiterTestAccess::cursor(limiter) == RateLimiter::kPurgeBucketWalk);
}

TEST_CASE("rate limiter: a crowded bucket is finished in one batch and the pass still ends",
          "[client_key][8307][rate_limiter]") {
    FakeClock clk;
    RateLimiter limiter(5, RateLimiter::kMaxBuckets, clk.fn());
    RateLimiterTestAccess::crowd(limiter); // a handful of buckets, each past kPurgeBatch
    // Sized from the library's bucket floor (MSVC keeps 8), so a bucket holds about two batches
    // and the chains stay as short as that allows.
    const std::size_t floor = std::max<std::size_t>(RateLimiterTestAccess::buckets(limiter), 2);
    const std::size_t kKeys = 2 * floor * RateLimiter::kPurgeBatch;
    for (std::size_t i = 0; i < kKeys; ++i)
        (void)limiter.allow("old" + std::to_string(i));
    REQUIRE(RateLimiterTestAccess::buckets(limiter) <= floor);
    clk.advance(std::chrono::seconds(120));

    // One batch takes a whole bucket, so it can pass kPurgeBatch; it never stops inside one.
    CHECK_FALSE(RateLimiterTestAccess::batch(limiter));
    CHECK(RateLimiterTestAccess::cursor(limiter) >= 1);
    CHECK(kKeys - limiter.bucket_count() > RateLimiter::kPurgeBatch);
    int guard = 0;
    while (!RateLimiterTestAccess::batch(limiter) && ++guard < 16) {
    }
    REQUIRE(guard < 16);
    CHECK(limiter.bucket_count() == 0);
}

TEST_CASE("rate limiter: request threads make progress DURING a sweep pass, and nothing is lost",
          "[client_key][8307][rate_limiter][concurrency]") {
    // The sweep runs its REAL production loop (including the pause between batches) with NO
    // test-side yield: this guards against starvation (an unfair std::mutex re-taken at once would
    // keep requests out for the whole pass). The stale keys are made stale with the injected
    // clock; the request threads hammer other keys while the pass runs.
    FakeClock clk;
    RateLimiter limiter(1000, 1u << 20, clk.fn());
    for (int i = 0; i < 150000; ++i)
        (void)limiter.allow("stale" + std::to_string(i));
    clk.advance(std::chrono::seconds(120));
    std::atomic<bool> sweeping{true};
    std::atomic<long> during{0};
    std::atomic<long> total{0};
    std::vector<std::thread> workers;
    for (int t = 0; t < 3; ++t)
        workers.emplace_back([&, t] {
            int i = 0;
            while (sweeping.load()) {
                (void)limiter.allow("hot" + std::to_string(t) + "-" + std::to_string(i++ % 32));
                ++during;
            }
            total += i;
        });
    const auto before = limiter.purge_batches_run();
    limiter.purge_stale();
    sweeping = false;
    for (auto& w : workers)
        w.join();
    CHECK(limiter.purge_batches_run() - before > 20); // a multi-batch pass...
    CHECK(during.load() > 20);                       // ...during which requests were served
    CHECK(limiter.bucket_count() <= 3 * 32);         // every stale key gone, only hot keys left
}

TEST_CASE("rate limiter: allow() racing purge_stale() and the key cap: no crash, cap holds, progress",
          "[client_key][8307][rate_limiter][concurrency]") {
    RateLimiter limiter(1000, 256); // real clock; a small cap forces the overflow path too
    std::atomic<bool> stop{false};
    std::atomic<int> admitted{0};
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t)
        workers.emplace_back([&, t] {
            for (int i = 0; i < 1500; ++i)
                if (limiter.allow("t" + std::to_string(t) + "-" + std::to_string(i % 2000)))
                    ++admitted;
        });
    std::thread sweeper([&] {
        while (!stop.load())
            limiter.purge_stale(); // the production loop, with its inter-batch pause
    });
    for (auto& w : workers)
        w.join();
    stop = true;
    sweeper.join();
    CHECK(limiter.bucket_count() <= 256);
    CHECK(admitted.load() > 0);
}

TEST_CASE("rate limiter: sizes and bounds are what the docs say", "[client_key][8307][rate_limiter]") {
    CHECK(RateLimiter::kMaxBuckets == (std::size_t{1} << 20));
    CHECK(RateLimiter::kStaleAfter == std::chrono::seconds(60));
    CHECK(RateLimiter::kInlinePurgeInterval == std::chrono::seconds(1));
}

// ---- reserved sources (#10879) -----------------------------------------------------------------

namespace {
TrustedProxyConfig with_reserved(std::vector<std::string> reserved,
                                 std::vector<std::string> cidrs = {}, int count = 0) {
    auto c = proxies(std::move(cidrs), count);
    auto r = ReservedSources::make(reserved);
    REQUIRE(r.has_value());
    c.set_reserved_sources(std::move(*r));
    return c;
}
const std::vector<std::string> kDefaultReserved = Config{}.auth_reserved_source_cidrs;

/// The four limiters the server holds, with a tiny ordinary key ceiling and a frozen clock.
struct Limiters {
    FakeClock clk;
    RateLimiter login, api, login_reserved, api_reserved, login_device;
    explicit Limiters(int rate = 3, std::size_t cap = 4)
        : login(rate, cap, clk.fn()), api(rate, cap, clk.fn()),
          login_reserved(rate, kReservedMaxBuckets, clk.fn()),
          api_reserved(rate, kReservedMaxBuckets, clk.fn()),
          login_device(rate, kReservedMaxBuckets, clk.fn()) {}
    LimiterSet set() { return {login, api, login_reserved, api_reserved, login_device}; }
};

bool admit(Limiters& l, const TrustedProxyConfig& cfg, const char* peer, const char* xff = "",
           bool is_login = true) {
    return admit_rate_limit(l.set(), make_req(peer, xff), is_login, cfg).admitted;
}
} // namespace

TEST_CASE("reserved sources: the default list is loopback", "[client_key][10879]") {
    CHECK(kDefaultReserved == std::vector<std::string>{"127.0.0.0/8", "::1/128"});
    const auto cfg = with_reserved(kDefaultReserved);
    CHECK(resolve_client_key("127.0.0.1", "", cfg).reserved);
    CHECK(resolve_client_key("127.9.9.9", "", cfg).reserved);
    CHECK(resolve_client_key("::1", "", cfg).reserved);
    CHECK(resolve_client_key("::ffff:127.0.0.1", "", cfg).reserved);
    CHECK_FALSE(resolve_client_key("128.0.0.1", "", cfg).reserved);
    CHECK_FALSE(resolve_client_key("::2", "", cfg).reserved); // same /64 as ::1, not listed
    CHECK_FALSE(resolve_client_key("garbage", "", cfg).reserved);
    CHECK_FALSE(resolve_client_key("127.0.0.1", "", kNone).reserved); // nothing installed
}

TEST_CASE("reserved sources: boot validation", "[client_key][10879]") {
    CHECK(ReservedSources::make({}).value().empty());
    CHECK(ReservedSources::make({"none"}).value().empty());
    CHECK(ReservedSources::make({"10.1.0.0/16", "2001:db8:5::/48", "192.0.2.7"}).has_value());
    CHECK(ReservedSources::make({"127.0.0.0/8"}).has_value()); // the loopback exception
    for (const char* bad : {"10.0.0.0/15", "0.0.0.0/0", "::/0", "2001:db8::/47", "126.0.0.0/7", "127.0.0.0/7", "127.0.0.0/1",
                            "::/8", "10.0.0.1/33", "example.org", "", "10.0.0.0/"}) {
        INFO(bad);
        CHECK_FALSE(ReservedSources::make({bad}).has_value());
    }
    CHECK_FALSE(ReservedSources::make({"none", "127.0.0.1"}).has_value());
}

TEST_CASE("reserved sources: the login bucket judges the resolved client", "[client_key][10879]") {
    // A trusted proxy on this host.
    const auto cfg = with_reserved(kDefaultReserved, {"127.0.0.1"}, 1);
    CHECK_FALSE(resolve_client_key("127.0.0.1", "198.51.100.1", cfg).reserved);
    CHECK(resolve_client_key("127.0.0.1", "127.0.0.1", cfg).reserved); // a local client of it
    // A loopback claim through a proxy that is not on this host is client-written text.
    const auto remote_proxy = with_reserved({"127.0.0.0/8", "::1/128"}, {"10.0.0.0/24"}, 1);
    CHECK_FALSE(resolve_client_key("10.0.0.1", "127.0.0.9", remote_proxy).reserved);
    CHECK_FALSE(resolve_client_key("10.0.0.1", "::1", remote_proxy).reserved);
    // A direct peer outside the proxy list keeps the reservation.
    CHECK(resolve_client_key("127.0.0.1", "", remote_proxy).reserved);
    // Header text from a peer outside the proxy list is never read.
    const auto spoof = resolve_client_key("203.0.113.9", "127.0.0.1", cfg);
    CHECK_FALSE(spoof.reserved);
    CHECK(spoof.key == "203.0.113.9");
    // An unusable claim is unattributed and never reserved.
    const auto bad = resolve_client_key("127.0.0.1", "garbage", cfg);
    CHECK(bad.key == std::string(kUnattributed));
    CHECK_FALSE(bad.reserved);
    // No claim from a reserved trusted peer: keyed on the peer, not on `unattributed`.
    const auto none = resolve_client_key("127.0.0.1", "", cfg);
    CHECK(none.key == "127.0.0.1");
    CHECK(none.reserved);
    CHECK(none.note == Note::kNoClaimReservedPeer);
    // The same request with the peer not reserved stays in the unattributed bucket.
    const auto other = resolve_client_key("127.0.0.1", "", with_reserved({"none"}, {"127.0.0.1"}, 1));
    CHECK(other.key == std::string(kUnattributed));
    CHECK(other.note == Note::kNoClaim);
    CHECK_FALSE(other.reserved);
    // A management /64 is judged on the address; IPv6 keys stay /64.
    const auto v6 = with_reserved({"2001:db8:5::/64"});
    CHECK(resolve_client_key("2001:db8:5::9", "", v6).reserved);
    CHECK_FALSE(resolve_client_key("2001:db8:6::9", "", v6).reserved);
    yuzu::MetricsRegistry m;
    count_degraded(m, Note::kNoClaimReservedPeer);
    CHECK(m.counter("yuzu_auth_client_key_degraded_total", {{"reason", "no_claim_reserved_peer"}})
              .value() == 1.0);
}

TEST_CASE("reserved sources: the API bucket judges the TCP peer and never reads the header",
          "[client_key][rate_limiter][10879]") {
    const auto cfg = with_reserved(kDefaultReserved, {"10.0.0.0/24"}, 1);
    CHECK_FALSE(limiter_key_for(make_req("10.0.0.1", "127.0.0.1"), false, cfg).reserved);
    CHECK_FALSE(limiter_key_for(make_req("203.0.113.9", "127.0.0.1"), false, cfg).reserved);
    CHECK(limiter_key_for(make_req("127.0.0.1", "203.0.113.9"), false, cfg).reserved);
    CHECK_FALSE(is_reserved_peer("10.0.0.1", cfg));
    CHECK(is_reserved_peer("::1", cfg));
    // The login bucket, through the same trusted proxy, does read it.
    const auto mgmt = with_reserved({"192.0.2.0/24"}, {"10.0.0.0/24"}, 1);
    CHECK(limiter_key_for(make_req("10.0.0.1", "192.0.2.5"), true, mgmt).reserved);
    CHECK_FALSE(limiter_key_for(make_req("10.0.0.1", "192.0.2.5"), false, mgmt).reserved);
}

TEST_CASE("reserved sources: an unseen reserved address is admitted with the limiters at their cap",
          "[client_key][rate_limiter][10879]") {
    Limiters l;
    const auto cfg = with_reserved({"10.9.0.0/24", "127.0.0.0/8"});
    for (const bool is_login : {true, false}) {
        INFO((is_login ? "login" : "api"));
        RateLimiter& ordinary = is_login ? l.login : l.api;
        // Fill the key map, then spend the overflow bucket.
        for (int i = 0; i < 4; ++i)
            REQUIRE(admit(l, cfg, ("198.51.100." + std::to_string(i)).c_str(), "", is_login));
        for (int i = 0; i < 3; ++i)
            REQUIRE(admit(l, cfg, ("198.51.100." + std::to_string(10 + i)).c_str(), "", is_login));
        REQUIRE(ordinary.bucket_count() == 4);
        CHECK_FALSE(admit(l, cfg, "203.0.113.50", "", is_login)); // unseen, not reserved: 429
        // Unseen reserved addresses are served, each from its own bucket.
        for (const char* peer : {"10.9.0.77", "127.0.0.1"}) {
            for (int i = 0; i < 3; ++i)
                CHECK(admit(l, cfg, peer, "", is_login));
            CHECK_FALSE(admit(l, cfg, peer, "", is_login)); // still rate limited
        }
        CHECK(ordinary.bucket_count() == 4); // reserved keys never enter the ordinary map
    }
}

TEST_CASE("reserved sources: every client loopback loosens no rate bound",
          "[client_key][rate_limiter][10879]") {
    // A proxy on this host with no proxy flags: every client is 127.0.0.1, all of them one
    // reserved source. The bound is one bucket at the configured rate, as for any one source.
    Limiters l(/*rate=*/5);
    const auto cfg = with_reserved(kDefaultReserved);
    for (const bool is_login : {true, false}) {
        int admitted = 0;
        for (int i = 0; i < 100; ++i) {
            const auto xff = "198.51.100." + std::to_string(i);
            if (admit(l, cfg, "127.0.0.1", xff.c_str(), is_login))
                ++admitted;
        }
        CHECK(admitted == 5);
    }
    CHECK(l.login_reserved.bucket_count() == 1);
    CHECK(l.api_reserved.bucket_count() == 1);
    CHECK(l.login.bucket_count() == 0);
    CHECK(l.api.bucket_count() == 0);
}

TEST_CASE("pbkdf2 reserved lane: two extra slots outside the cap, no other bound moves",
          "[pbkdf2][10879]") {
    Pbkdf2Budget b(66, 4);
    // Everything one source can hold without the lane.
    std::vector<Pbkdf2Budget::Slot> held;
    for (int i = 0; i < 10; ++i)
        if (auto s = b.try_acquire(Pbkdf2Class::kUnauthenticated, "127.0.0.1"); s.ok())
            held.push_back(std::move(s));
    CHECK(held.size() == 4);
    const int before = b.in_flight();
    {
        auto one = b.try_acquire(Pbkdf2Class::kReserved);
        auto two = b.try_acquire(Pbkdf2Class::kReserved);
        CHECK(one.ok());
        CHECK(two.ok());
        auto three = b.try_acquire(Pbkdf2Class::kReserved);
        CHECK_FALSE(three.ok());
        CHECK(three.refusal() == Pbkdf2Refusal::kClassFull);
        CHECK(b.in_flight() == before);
        CHECK(b.break_glass_cap() == 4);
        CHECK(b.unauthenticated_cap() == 31);
    }
    CHECK(b.try_acquire(Pbkdf2Class::kReserved).ok()); // released
    CHECK(b.in_flight() == before);
}
