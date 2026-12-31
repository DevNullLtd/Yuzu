/**
 * test_outbound_destination_guard.cpp -- WP10 (#4816, #3870): the destination-ADDRESS guard
 * for webhook and offload-target delivery (outbound_destination_guard.hpp). Pure: the resolver is
 * injected, nothing touches the network.
 *
 * Scope under test (owner ruling): unspecified, link-local / metadata, multicast and reserved are
 * refused; loopback and private ranges are NOT; a name is resolved once and the vetted answer is
 * the connect target. The DestinationPolicy tier (legacy_delivery) applies one per-address rule,
 * exercised below through the literal path and the resolved-answer path alike.
 */
#include "outbound_destination_guard.hpp"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <iterator>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

using namespace yuzu::server;

namespace {
// The policy the webhook and offload-target deliveries pass.
constexpr DestinationPolicy kLegacy = DestinationPolicy::legacy_delivery();

net::ResolveResult answer(std::vector<std::string> a) {
    net::ResolveResult r;
    r.status = a.empty() ? net::ResolveStatus::kNotFound : net::ResolveStatus::kOk;
    r.addresses = std::move(a);
    return r;
}
} // namespace

TEST_CASE("destination guard: literal create-time refusal covers the never-allowed tier",
          "[outbound_destination_guard][security]") {
    for (const char* u : {"http://169.254.169.254/latest/meta-data/", "https://169.254.0.1/x",
                          "http://0.0.0.0:22/", "http://0.1.2.3/", "http://[fe80::1]/",
                          "http://[::]/", "http://224.0.0.1/", "http://255.255.255.255/",
                          "http://240.0.0.1/", "http://[::ffff:169.254.169.254]/",
                          "http://169.254.169.254:80/p?q=1", "http://169.254.169.254"}) {
        INFO(u);
        CHECK(url_literal_destination_refused(u));
    }
}

TEST_CASE("destination guard: loopback, private and public literals and ordinary names pass create",
          "[outbound_destination_guard][security]") {
    // Loopback and RFC 1918 receivers are not refused by this guard (owner decision; #4816).
    for (const char* u : {"http://127.0.0.1:1/h", "http://localhost:8080/h", "http://10.1.2.3/h",
                          "https://192.168.1.5:8443/h", "http://172.16.0.9/h", "http://[::1]/h",
                          "https://hooks.example.com/h", "https://8.8.8.8/h", "http://[fd00::1]/h"}) {
        INFO(u);
        CHECK_FALSE(url_literal_destination_refused(u));
    }
}

TEST_CASE("destination guard: a refused literal is refused at delivery without any lookup",
          "[outbound_destination_guard][security]") {
    int lookups = 0;
    auto lookup = [&](const std::string&) { ++lookups; return answer({"8.8.8.8"}); };
    const auto v = vet_delivery_destination("http://169.254.169.254/x", kLegacy, std::chrono::seconds(1), lookup);
    CHECK(v.verdict == DestinationVerdict::Refused);
    CHECK(std::string{v.refused_class} == "link-local");
    CHECK(lookups == 0);
}

TEST_CASE("destination guard: a literal loopback or private host is allowed and needs no pin",
          "[outbound_destination_guard][security]") {
    const auto lo = vet_delivery_destination("http://127.0.0.1:1/h", kLegacy);
    CHECK(lo.verdict == DestinationVerdict::Allow);
    CHECK(lo.pinned_ips.empty());
    CHECK(vet_delivery_destination("http://10.0.0.5/h", kLegacy).verdict == DestinationVerdict::Allow);
}

TEST_CASE("destination guard: a name resolving to a never-allowed address is refused",
          "[outbound_destination_guard][security]") {
    for (const char* bad : {"169.254.169.254", "0.0.0.0", "fe80::1", "224.0.0.251", "240.0.0.1",
                            "::ffff:169.254.169.254"}) {
        INFO(bad);
        auto lookup = [&](const std::string&) { return answer({bad}); };
        const auto v = vet_delivery_destination("https://hooks.example.com/x", kLegacy,
                                                std::chrono::seconds(1), lookup);
        CHECK(v.verdict == DestinationVerdict::Refused);
        CHECK(v.pinned_ips.empty());
    }
}

TEST_CASE("destination guard: ANY refused answer refuses the whole name",
          "[outbound_destination_guard][security]") {
    auto lookup = [](const std::string&) { return answer({"93.184.216.34", "169.254.169.254"}); };
    CHECK(vet_delivery_destination("http://mixed.example/x", kLegacy, std::chrono::seconds(1), lookup).verdict ==
          DestinationVerdict::Refused);
    auto reversed = [](const std::string&) { return answer({"169.254.169.254", "93.184.216.34"}); };
    CHECK(vet_delivery_destination("http://mixed.example/x", kLegacy, std::chrono::seconds(1), reversed).verdict ==
          DestinationVerdict::Refused);
}

TEST_CASE("destination guard: a vetted name is resolved ONCE and pinned to the vetted address",
          "[outbound_destination_guard][security]") {
    // DNS rebinding: first answer public, every later answer link-local. The connect target is the
    // answer that was judged; the name is never looked up a second time.
    int lookups = 0;
    auto rebinding = [&](const std::string&) {
        return ++lookups == 1 ? answer({"93.184.216.34"}) : answer({"169.254.169.254"});
    };
    const auto v = vet_delivery_destination("https://hooks.example.com:8443/x?y=1", kLegacy,
                                            std::chrono::seconds(1), rebinding);
    CHECK(v.verdict == DestinationVerdict::Allow);
    REQUIRE(v.pinned_ips.size() == 1);
    CHECK(v.pinned_ips[0] == "93.184.216.34");
    CHECK(v.host == "hooks.example.com"); // the addr-map key: no port, no path
    CHECK(lookups == 1);
}

TEST_CASE("destination guard: a private answer for a name is allowed (loopback and RFC 1918 are not refused)",
          "[outbound_destination_guard][security]") {
    auto lookup = [](const std::string&) { return answer({"10.0.0.7"}); };
    const auto v = vet_delivery_destination("http://siem.internal/x", kLegacy, std::chrono::seconds(1), lookup);
    CHECK(v.verdict == DestinationVerdict::Allow);
    REQUIRE(v.pinned_ips.size() == 1);
    CHECK(v.pinned_ips[0] == "10.0.0.7");
}

TEST_CASE("destination guard: an unresolvable name fails closed", "[outbound_destination_guard][security]") {
    auto none = [](const std::string&) { return answer({}); };
    CHECK(vet_delivery_destination("http://nope.example/x", kLegacy, std::chrono::seconds(1), none).verdict ==
          DestinationVerdict::Unresolved);
    auto garbage = [](const std::string&) { return answer({"not-an-address"}); };
    CHECK(vet_delivery_destination("http://x.example/x", kLegacy, std::chrono::seconds(1), garbage).verdict ==
          DestinationVerdict::Unresolved);
    CHECK(vet_delivery_destination("http:///x", kLegacy).verdict == DestinationVerdict::Unresolved);
}

TEST_CASE("destination guard: numeric spellings the resolver accepts are refused at create",
          "[outbound_destination_guard][security]") {
    // Each of these is 169.254.169.254 (or 0.0.0.0) to the OS resolver but not a canonical dotted
    // quad: accepting one at create would store a target delivery can only decline.
    for (const char* u : {"http://2852039166/", "http://0xa9fea9fe/", "http://0251.0376.0251.0376/",
                          "http://0/", "http://0.0/", "http://0x0/", "http://2852039166:8080/x",
                          "https://0xA9.0xFE.0xA9.0xFE/p", "http://169.254.43518/"}) {
        INFO(u);
        CHECK(url_literal_destination_refused(u));
    }
    // Real names and canonical public/private/loopback literals are untouched.
    for (const char* u : {"http://hooks.example.com/x", "http://localhost/x", "http://127.0.0.1:1/h",
                          "http://10.0.0.5/h", "http://[::1]/h", "http://a1b2.internal/h"})
        CHECK_FALSE(url_literal_destination_refused(u));
}

TEST_CASE("destination guard: a dual-stack name keeps every vetted address, IPv4 first",
          "[outbound_destination_guard][security]") {
    auto lookup = [](const std::string&) {
        return answer({"2606:4700::1111", "93.184.216.34", "2606:4700::1112", "1.1.1.1"});
    };
    const auto v = vet_delivery_destination("https://dual.example/x", kLegacy, std::chrono::seconds(1), lookup);
    REQUIRE(v.verdict == DestinationVerdict::Allow);
    REQUIRE(v.pinned_ips.size() == 4);
    CHECK(v.pinned_ips[0] == "93.184.216.34");
    CHECK(v.pinned_ips[1] == "1.1.1.1");
    CHECK(v.pinned_ips[2] == "2606:4700::1111");
    CHECK(v.pinned_ips[3] == "2606:4700::1112");
    // The same answer with a refused member anywhere is refused whole.
    auto mixed = [](const std::string&) {
        return answer({"2606:4700::1111", "93.184.216.34", "fe80::1"});
    };
    CHECK(vet_delivery_destination("https://dual.example/x", kLegacy, std::chrono::seconds(1), mixed).verdict ==
          DestinationVerdict::Refused);
}

TEST_CASE("destination guard: delivery resolves through a pool of its own",
          "[outbound_destination_guard][security]") {
    // The process pool is the one CRL source registration uses; delivery must never share its 16
    // slots (slow webhook DNS would make CRL registration answer busy, and the reverse).
    CHECK(delivery_resolver_pool().get() != net::detail::process_pool().get());
    const auto before = delivery_resolver_outcome_counts();
    const auto process_before = net::detail::process_pool()->outcome_counts();
    auto lookup = [](const std::string&) { return answer({"93.184.216.34"}); };
    (void)vet_delivery_destination("http://pool.example/x", kLegacy, std::chrono::seconds(1), lookup);
    const auto after = delivery_resolver_outcome_counts();
    const auto process_after = net::detail::process_pool()->outcome_counts();
    CHECK(after[static_cast<std::size_t>(net::ResolveStatus::kOk)] ==
          before[static_cast<std::size_t>(net::ResolveStatus::kOk)] + 1);
    CHECK(process_after == process_before); // the process pool saw nothing
    CHECK(delivery_resolver_pool_capacity() == net::kMaxInFlightLookups);

    // An injected, saturated pool declines (Unresolved) without touching any other pool.
    auto tiny = std::make_shared<net::ResolverPool>(0);
    const auto v = vet_delivery_destination("http://busy.example/x", kLegacy, std::chrono::seconds(1), lookup, tiny);
    CHECK(v.verdict == DestinationVerdict::ResolverBusy); // not "the name does not resolve"
    CHECK(std::string{destination_cause(v.verdict)} == "destination_resolver_busy");
}

TEST_CASE("destination guard: refusal log and audit are throttled per target",
          "[outbound_destination_guard][security]") {
    RefusalThrottle t{std::chrono::seconds(300)};
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(t.admit(7, t0));
    CHECK_FALSE(t.admit(7, t0 + std::chrono::seconds(10)));
    CHECK(t.admit(8, t0 + std::chrono::seconds(10))); // another target has its own window
    CHECK(t.admit(7, t0 + std::chrono::seconds(301))); // the window elapses
}

TEST_CASE("destination guard: the cause labels are the closed pair", "[outbound_destination_guard]") {
    CHECK(std::string{destination_cause(DestinationVerdict::Refused)} == "destination_refused");
    CHECK(std::string{destination_cause(DestinationVerdict::Unresolved)} == "destination_unresolved");
    CHECK(std::string{destination_cause(DestinationVerdict::ResolverBusy)} == "destination_resolver_busy");
}

TEST_CASE("destination guard: an empty resolver answer fails closed and a malformed authority is not judged",
          "[outbound_destination_guard][security]") {
    CHECK(vet_resolved_addresses("h.example", kLegacy, {}).verdict == DestinationVerdict::Unresolved);
    CHECK(vet_resolved_addresses("h.example", kLegacy, {"93.184.216.34"}).verdict == DestinationVerdict::Allow);
    CHECK(detail::bare_host("[]").empty());
    CHECK(detail::bare_host("[::1]:8080") == "::1");
    CHECK(detail::bare_host("host.example:8080") == "host.example");
    CHECK(detail::bare_host("host.example") == "host.example");
}

// At capacity the table evicts (expired first, else the oldest), never clears wholesale: a target that
// is still inside its window stays throttled, so one flood of new ids cannot make every throttled target
// log and audit in the same instant.
TEST_CASE("RefusalThrottle: at capacity a recent target stays throttled (eviction, not clear)",
          "[destination_guard][throttle]") {
    using yuzu::server::RefusalThrottle;
    RefusalThrottle t{std::chrono::seconds(300)};
    const auto t0 = std::chrono::steady_clock::now();
    REQUIRE(t.admit(1, t0));
    for (std::int64_t id = 2; id <= static_cast<std::int64_t>(RefusalThrottle::kMaxTracked); ++id)
        REQUIRE(t.admit(id, t0 + std::chrono::seconds(1)));
    // The table is full. A NEW id evicts the oldest (id 1), not everything.
    REQUIRE(t.admit(100000, t0 + std::chrono::seconds(2)));
    CHECK_FALSE(t.admit(2, t0 + std::chrono::seconds(3)));  // still inside its window: throttled
    CHECK_FALSE(t.admit(100000, t0 + std::chrono::seconds(3)));
    CHECK(t.admit(1, t0 + std::chrono::seconds(3)));         // the evicted one is a first sighting
}

// ---------------------------------------------------------------------------------------------
// DestinationPolicy. Each address is judged through BOTH entry points (a literal host and a resolver
// answer) and the two must agree: one rule, not two.
// ---------------------------------------------------------------------------------------------
namespace {
using oidc_class = yuzu::server::oidc::egress::AddressClass;

// The lookup returns not-found, so a literal that wrongly reached the resolver would read Unresolved
// and fail the check; nothing here can reach the real getaddrinfo.
VettedDestination literal_verdict(const DestinationPolicy& policy, const std::string& addr) {
    const std::string url = addr.find(':') == std::string::npos ? "http://" + addr + "/h"
                                                                : "http://[" + addr + "]/h";
    auto never = [](const std::string&) { return answer({}); };
    return vet_delivery_destination(url, policy, std::chrono::seconds(1), never);
}

// Expect `want` for `addr` from both the literal path and the resolved path. A literal never pins; a
// resolved Allow pins exactly the vetted address and a Refused answer pins nothing. When Refused,
// also the fixed class label.
void check_both(const DestinationPolicy& policy, const std::string& addr, DestinationVerdict want,
                const char* refused_class = "") {
    INFO(addr);
    const auto lit = literal_verdict(policy, addr);
    const auto res = vet_resolved_addresses("h.example", policy, {addr});
    CHECK(lit.verdict == want);
    CHECK(res.verdict == want);
    CHECK(lit.pinned_ips.empty());
    if (want == DestinationVerdict::Allow) {
        REQUIRE(res.pinned_ips.size() == 1);
        CHECK(res.pinned_ips[0] == addr);
    } else {
        CHECK(res.pinned_ips.empty());
    }
    if (want == DestinationVerdict::Refused) {
        CHECK(std::string{lit.refused_class} == refused_class);
        CHECK(std::string{res.refused_class} == refused_class);
    }
}

constexpr auto kAllow = DestinationVerdict::Allow;
constexpr auto kRefused = DestinationVerdict::Refused;
} // namespace

// Not an independent oracle: class_ruling is built from the same decision() call, so this only
// catches an edit that makes the two diverge. The independent expectations are the hard-coded
// per-class table below. Every underlying value, so a class added to the enum later is judged too.
TEST_CASE("destination policy: the legacy tier tracks the egress decision for every address class value",
          "[outbound_destination_guard][security]") {
    using Tier = DestinationPolicy::AddressTier;
    using yuzu::server::oidc::egress::decision;
    using yuzu::server::oidc::egress::Verdict;
    for (unsigned v = 0; v < 256; ++v) {
        const auto c = static_cast<oidc_class>(v);
        INFO(v);
        CHECK((detail::class_ruling(Tier::LegacyDelivery, c) == detail::ClassRuling::Allow) ==
              (decision(c, /*allow_private=*/true) == Verdict::Allow));
        if (detail::destination_class_never_allowed(c))
            CHECK(detail::class_ruling(Tier::LegacyDelivery, c) == detail::ClassRuling::Refuse);
        if (c == oidc_class::Loopback)
            CHECK(detail::class_ruling(Tier::LegacyDelivery, c) == detail::ClassRuling::Allow);
    }
}

TEST_CASE("destination policy: per-class legacy verdicts, literal and resolved paths agree",
          "[outbound_destination_guard][security]") {
    struct Row {
        oidc_class cls;
        const char* addr;
        bool legacy_allowed;
    };
    const Row rows[] = {
        {oidc_class::Public, "93.184.216.34", true},
        {oidc_class::Loopback, "127.0.0.1", true},
        {oidc_class::Private, "10.0.0.5", true},
        {oidc_class::CarrierGradeNat, "100.64.0.1", true},
        {oidc_class::UniqueLocal, "fd00::1", true},
        {oidc_class::OtherNonGlobal, "192.0.2.1", true},
        {oidc_class::Unspecified, "0.0.0.0", false},
        {oidc_class::LinkLocal, "169.254.0.1", false},
        {oidc_class::CloudMetadata, "168.63.129.16", false},
        {oidc_class::Multicast, "224.0.0.1", false},
        {oidc_class::Reserved, "240.0.0.1", false},
    };
    // Coverage guard: every named class has a row (a new enum value without one fails here).
    std::size_t named = 0;
    for (unsigned v = 0; v < 256; ++v)
        if (std::string{yuzu::server::oidc::egress::class_name(static_cast<oidc_class>(v))} != "unknown")
            ++named;
    CHECK(named == std::size(rows));
    for (const auto& r : rows) {
        INFO(r.addr);
        REQUIRE(yuzu::server::oidc::egress::classify_literal(r.addr) == r.cls);
        const char* label = yuzu::server::oidc::egress::class_name(r.cls);
        check_both(kLegacy, r.addr, r.legacy_allowed ? kAllow : kRefused, label);
    }
}

TEST_CASE("destination policy: legacy_delivery allows loopback, private and embedded private forms",
          "[outbound_destination_guard][security]") {
    check_both(kLegacy, "::1", kAllow);
    check_both(kLegacy, "::ffff:10.0.0.5", kAllow);
    check_both(kLegacy, "::ffff:93.184.216.34", kAllow);
    check_both(kLegacy, "64:ff9b::a00:5", kAllow);  // NAT64 embedding 10.0.0.5
    check_both(kLegacy, "2002:a00:5::", kAllow);     // 6to4 embedding 10.0.0.5
    check_both(kLegacy, "::ffff:169.254.169.254", kRefused, "link-local");
    check_both(kLegacy, "64:ff9b::a9fe:a9fe", kRefused, "link-local"); // NAT64 embedding the metadata address
    check_both(kLegacy, "2002:a9fe:a9fe::", kRefused, "link-local");   // 6to4 embedding the metadata address
}

TEST_CASE("destination policy: one refused answer refuses the whole name, in either order",
          "[outbound_destination_guard][security]") {
    auto fwd = [](const std::string&) { return answer({"93.184.216.34", "169.254.169.254"}); };
    auto rev = [](const std::string&) { return answer({"169.254.169.254", "93.184.216.34"}); };
    CHECK(vet_delivery_destination("http://m.example/x", kLegacy, std::chrono::seconds(1), fwd).verdict == kRefused);
    CHECK(vet_delivery_destination("http://m.example/x", kLegacy, std::chrono::seconds(1), rev).verdict == kRefused);
    // A private member of an otherwise public answer is acceptable to the legacy callers.
    auto mixed = [](const std::string&) { return answer({"93.184.216.34", "10.0.0.5"}); };
    CHECK(vet_delivery_destination("http://m.example/x", kLegacy, std::chrono::seconds(1), mixed).verdict == kAllow);
}

TEST_CASE("destination policy: the never-allowed tier is refused",
          "[outbound_destination_guard][security]") {
    struct Row {
        const char* addr;
        const char* label;
    };
    const Row rows[] = {{"169.254.169.254", "link-local"}, {"169.254.0.1", "link-local"},
                        {"fe80::1", "link-local"},         {"0.1.2.3", "unspecified"},
                        {"224.0.0.1", "multicast"},        {"240.0.0.1", "reserved"},
                        {"100.100.100.200", "cloud-metadata"}, // personal-data-ok: cloud metadata test vector
                        {"::ffff:169.254.169.254", "link-local"}};
    for (const auto& r : rows)
        check_both(kLegacy, r.addr, kRefused, r.label);
}

TEST_CASE("destination policy: not default-constructible, not convertible from a duration, bool or tier",
          "[outbound_destination_guard][security]") {
    using Tier = DestinationPolicy::AddressTier;
    CHECK_FALSE(std::is_default_constructible_v<DestinationPolicy>);
    CHECK_FALSE(std::is_convertible_v<std::chrono::seconds, DestinationPolicy>);
    CHECK_FALSE(std::is_convertible_v<bool, DestinationPolicy>);
    CHECK_FALSE(std::is_convertible_v<Tier, DestinationPolicy>);
    CHECK_FALSE(std::is_constructible_v<DestinationPolicy, Tier>);
    CHECK_FALSE(std::is_constructible_v<DestinationPolicy, std::chrono::seconds>);
    // So a timeout passed where the policy belongs does not compile; every call in this file states
    // its policy.
}

TEST_CASE("destination policy: a tier value with no ruling is refused",
          "[outbound_destination_guard][security]") {
    using oidc_class = yuzu::server::oidc::egress::AddressClass;
    const auto unknown_tier = static_cast<DestinationPolicy::AddressTier>(7);
    // Public and private classes alike: fail closed, never an allow by fallthrough.
    CHECK(detail::class_ruling(unknown_tier, oidc_class::Public) == detail::ClassRuling::Refuse);
    CHECK(detail::class_ruling(unknown_tier, oidc_class::Loopback) == detail::ClassRuling::Refuse);
}

TEST_CASE("destination policy: a refusal uses the closed verdict and cause label set",
          "[outbound_destination_guard]") {
    const auto v = vet_resolved_addresses("h.example", kLegacy, {"169.254.169.254"});
    CHECK(v.verdict == DestinationVerdict::Refused);
    CHECK(std::string{destination_cause(v.verdict)} == "destination_refused");
    CHECK(std::string{destination_cause(DestinationVerdict::Unresolved)} == "destination_unresolved");
    CHECK(std::string{destination_cause(DestinationVerdict::ResolverBusy)} == "destination_resolver_busy");
    CHECK(std::string{vet_resolved_addresses("h.example", kLegacy, {"not-an-address"}).refused_class}.empty());
}

// ---------------------------------------------------------------------------------------------
// public_only (PR 1.3): the tier of the connection store's destinations.
// ---------------------------------------------------------------------------------------------

TEST_CASE("destination policy: public_only allows exactly the public class, for every class value",
          "[outbound_destination_guard][security]") {
    using Tier = DestinationPolicy::AddressTier;
    for (unsigned v = 0; v < 256; ++v) {
        const auto c = static_cast<oidc_class>(v);
        INFO(v);
        CHECK((detail::class_ruling(Tier::PublicOnly, c) == detail::ClassRuling::Allow) ==
              (c == oidc_class::Public));
    }
}

TEST_CASE("destination policy: public_only per class, literal and resolved paths agree",
          "[outbound_destination_guard][security]") {
    const auto policy = DestinationPolicy::public_only();
    CHECK(policy.tier() == DestinationPolicy::AddressTier::PublicOnly);
    struct Row {
        const char* addr;
        const char* label;
    };
    const Row refused[] = {{"127.0.0.1", "loopback"},
                           {"::1", "loopback"},
                           {"10.0.0.5", "private"},
                           {"172.16.0.1", "private"},
                           {"192.168.0.1", "private"},
                           {"100.64.0.1", "carrier-grade-nat"},
                           {"fd00::1", "unique-local"},
                           {"192.0.2.1", "non-global"},
                           {"64:ff9b:1::a00:5", "non-global"},
                           {"::ffff:10.0.0.5", "private"},
                           {"64:ff9b::a00:5", "private"},
                           {"2002:a00:5::", "private"},
                           {"169.254.169.254", "link-local"},
                           {"168.63.129.16", "cloud-metadata"},
                           {"0.0.0.0", "unspecified"},
                           {"224.0.0.1", "multicast"},
                           {"240.0.0.1", "reserved"}};
    for (const auto& r : refused) {
        const auto cls = yuzu::server::oidc::egress::classify_literal(r.addr);
        REQUIRE(cls.has_value());
        check_both(policy, r.addr, kRefused, yuzu::server::oidc::egress::class_name(*cls));
    }
    for (const char* good : {"93.184.216.34", "2606:4700::1111", "::ffff:93.184.216.34"})
        check_both(policy, good, kAllow);
}

TEST_CASE("destination policy: public_only refuses a name with any private answer",
          "[outbound_destination_guard][security]") {
    const auto policy = DestinationPolicy::public_only();
    const auto verdict = [&](const std::vector<std::string>& addrs) {
        auto lookup = [addrs](const std::string&) {
            return answer(addrs);
        };
        return vet_delivery_destination("https://m.example/x", policy, std::chrono::seconds(1),
                                        lookup)
            .verdict;
    };
    CHECK(verdict({"93.184.216.34"}) == kAllow);
    CHECK(verdict({"10.0.0.7"}) == kRefused);
    CHECK(verdict({"93.184.216.34", "10.0.0.7"}) == kRefused);
    CHECK(verdict({"127.0.0.1", "93.184.216.34"}) == kRefused);
    CHECK(vet_delivery_destination("https://10.0.0.7/x", policy).verdict == kRefused);
}

// ---------------------------------------------------------------------------------------------
// AddressRules: declared NAT64 prefixes that only refuse, and this server's own addresses.
// Documentation-free public addresses are used where a case must pass the public_only class check;
// the own-address cases that need a non-public class use the legacy tier.
// ---------------------------------------------------------------------------------------------
namespace {
namespace eg = yuzu::server::oidc::egress;

const DestinationPolicy kPublicOnly = DestinationPolicy::public_only();
using OwnReply = std::optional<std::set<net::IpAddr>>; // nullopt = could not be determined

// The first `length` bits of 2a0e:b107:122:344:5566:7788:99aa:bbcc, the rest zero: a prefix in
// public space, so an address under it is public by its own class.
eg::Nat64Prefix declared(int length) {
    eg::Nat64Prefix p;
    p.bytes = {0x2a, 0x0e, 0xb1, 0x07, 0x01, 0x22, 0x03, 0x44,
               0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc};
    p.length = length;
    for (std::size_t i = static_cast<std::size_t>(length) / 8; i < p.bytes.size(); ++i)
        p.bytes[i] = 0;
    return p;
}

// `v4` under `p`, with the octet positions of RFC 6052 section 2.2 written out here: the address's
// byte index of each of the four octets. For the lengths 40 to 64 byte 8 is the reserved octet and
// stays zero.
std::string under(const eg::Nat64Prefix& p, const eg::Ipv4& v4) {
    std::array<std::size_t, 4> at{};
    switch (p.length) {
    case 32:
        at = {4, 5, 6, 7};
        break;
    case 40:
        at = {5, 6, 7, 9};
        break;
    case 48:
        at = {6, 7, 9, 10};
        break;
    case 56:
        at = {7, 9, 10, 11};
        break;
    case 64:
        at = {9, 10, 11, 12};
        break;
    default:
        at = {12, 13, 14, 15};
        break;
    }
    auto a = p.bytes;
    for (std::size_t i = 0; i < 4; ++i)
        a[at[i]] = v4[i];
    std::string out;
    for (std::size_t g = 0; g < 8; ++g) {
        char buf[8];
        std::snprintf(buf, sizeof(buf), "%x", (a[2 * g] << 8) | a[2 * g + 1]);
        out += (g ? ":" : "") + std::string(buf);
    }
    return out;
}

constexpr eg::Ipv4 kPublicV4{93, 184, 216, 34};
const std::string kPublicText = "93.184.216.34";

// A rules object whose own-address reader counts its calls.
struct Probe {
    AddressRules rules;
    int calls{0};
    Probe(std::vector<eg::Nat64Prefix> prefixes, OwnReply reply) {
        rules.nat64_prefixes = std::move(prefixes);
        rules.own_addresses = [this, reply = std::move(reply)]() {
            ++calls;
            return reply;
        };
    }
    Probe(const Probe&) = delete;
};

OwnReply own_is(const std::vector<std::string>& a) {
    std::set<net::IpAddr> s;
    for (const auto& t : a) {
        const auto parsed = net::parse_ip_addr(t);
        REQUIRE(parsed.has_value());
        s.insert(*parsed);
    }
    return s;
}
OwnReply own_unknown() {
    return std::nullopt;
}

VettedDestination by_literal(const DestinationPolicy& policy, const std::string& addr,
                             const AddressRules* rules) {
    const std::string url =
        addr.find(':') == std::string::npos ? "http://" + addr + "/h" : "http://[" + addr + "]/h";
    auto never = [](const std::string&) {
        return answer({});
    };
    return vet_delivery_destination(url, policy, std::chrono::seconds(1), never, {}, rules);
}

VettedDestination by_name(const DestinationPolicy& policy, const std::vector<std::string>& addrs,
                          const AddressRules* rules) {
    auto lookup = [addrs](const std::string&) {
        return answer(addrs);
    };
    return vet_delivery_destination("https://h.example/x", policy, std::chrono::seconds(1), lookup,
                                    {}, rules);
}

VettedDestination by_answer(const DestinationPolicy& policy, const std::vector<std::string>& addrs,
                            const AddressRules* rules) {
    return vet_resolved_addresses("h.example", policy, addrs, rules);
}

// One single-address case through the literal host, a resolved name and a bare resolver answer: the
// three must agree. `reads` is how often the own-address set was read on each path.
void check_all(Probe& probe, const DestinationPolicy& policy, const std::string& addr,
               DestinationVerdict want, const char* refused_class, int reads) {
    INFO(addr);
    const std::array<VettedDestination (*)(const DestinationPolicy&,
                                           const std::vector<std::string>&, const AddressRules*),
                     2>
        multi{by_name, by_answer};
    probe.calls = 0;
    const auto lit = by_literal(policy, addr, &probe.rules);
    CHECK(lit.verdict == want);
    CHECK(probe.calls == reads);
    CHECK(lit.pinned_ips.empty());
    if (want == DestinationVerdict::Refused)
        CHECK(std::string{lit.refused_class} == refused_class);
    for (const auto path : multi) {
        probe.calls = 0;
        const auto v = path(policy, {addr}, &probe.rules);
        CHECK(v.verdict == want);
        CHECK(probe.calls == reads);
        CHECK(v.pinned_ips.size() == (want == kAllow ? 1U : 0U));
        if (want == DestinationVerdict::Refused)
            CHECK(std::string{v.refused_class} == refused_class);
    }
}

constexpr int kLengths[] = {32, 40, 48, 56, 64, 96};
} // namespace

TEST_CASE("address rules: a declared prefix of every length refuses the class of what it embeds",
          "[outbound_destination_guard][security]") {
    struct Row {
        eg::Ipv4 v4;
        const char* label; // empty = allowed
    };
    const Row rows[] = {
        {{10, 0, 0, 5}, "private"},           {{127, 0, 0, 1}, "loopback"},
        {{169, 254, 169, 254}, "link-local"}, {{168, 63, 129, 16}, "cloud-metadata"},
        {{192, 168, 1, 1}, "private"},        {kPublicV4, ""}};
    for (const int length : kLengths) {
        const auto p = declared(length);
        for (const auto& r : rows) {
            const auto addr = under(p, r.v4);
            INFO("length " << length << " address " << addr);
            Probe probe({p}, own_is({}));
            const bool refused = std::string(r.label) != "";
            check_all(probe, kPublicOnly, addr, refused ? kRefused : kAllow, r.label,
                      refused ? 0 : 1);
            // The same address with no prefix declared, or with a prefix elsewhere, is judged by
            // its own public class: a prefix nobody declared is not recognised.
            Probe none({}, own_is({}));
            check_all(none, kPublicOnly, addr, kAllow, "", 1);
            eg::Nat64Prefix elsewhere = declared(48);
            elsewhere.bytes[5] = 0xff;
            Probe other({elsewhere}, own_is({}));
            check_all(other, kPublicOnly, addr, kAllow, "", 1);
            // The legacy tier allows private and loopback, still refuses the never-allowed tier.
            Probe legacy({p}, own_is({}));
            const bool never =
                std::string(r.label) == "link-local" || std::string(r.label) == "cloud-metadata";
            check_all(legacy, kLegacy, addr, never ? kRefused : kAllow, r.label, never ? 0 : 1);
        }
    }
}

TEST_CASE("address rules: a declared prefix can only refuse, never permit",
          "[outbound_destination_guard][security]") {
    // Each block is refused by its own class; a prefix over it that embeds a public address changes
    // nothing. The answer with the prefix equals the answer without rules.
    struct Row {
        const char* prefix;
        const char* addr;
        const char* label;
        bool legacy_allowed;
    };
    const Row rows[] = {{"fd00:1234::/32", "fd00:1234:5db8:d822::", "unique-local", true},
                        {"2001:db8::/32", "2001:db8:5db8:d822::", "non-global", true},
                        {"fe80::/32", "fe80:0:5db8:d822::", "link-local", false},
                        {"ff00::/32", "ff00:0:5db8:d822::", "multicast", false}};
    for (const auto& r : rows) {
        INFO(r.addr);
        const auto p = eg::parse_nat64_prefix(r.prefix);
        REQUIRE(p.has_value());
        Probe probe({*p}, own_is({}));
        check_all(probe, kPublicOnly, r.addr, kRefused, r.label, 0);
        Probe legacy({*p}, own_is({}));
        check_all(legacy, kLegacy, r.addr, r.legacy_allowed ? kAllow : kRefused, r.label,
                  r.legacy_allowed ? 1 : 0);
        CHECK(by_answer(kPublicOnly, {r.addr}, nullptr).verdict == kRefused);
        CHECK((by_answer(kLegacy, {r.addr}, nullptr).verdict == kAllow) == r.legacy_allowed);
    }
}

TEST_CASE(
    "address rules: an IPv4 address ignores the declared prefixes and a refused member refuses all",
    "[outbound_destination_guard][security]") {
    const auto p = declared(96);
    Probe probe({p}, own_is({}));
    check_all(probe, kPublicOnly, kPublicText, kAllow, "", 1);
    // One answer that embeds a private address refuses the name, in either position.
    const auto bad = under(p, {10, 0, 0, 5});
    const auto good = under(p, kPublicV4);
    probe.calls = 0;
    CHECK(by_name(kPublicOnly, {kPublicText, bad}, &probe.rules).verdict == kRefused);
    CHECK(by_name(kPublicOnly, {bad, kPublicText}, &probe.rules).verdict == kRefused);
    CHECK(probe.calls == 0);
    // Connect order is kept: IPv4 first.
    const auto v = by_name(kPublicOnly, {good, kPublicText}, &probe.rules);
    REQUIRE(v.verdict == kAllow);
    CHECK(v.pinned_ips == std::vector<std::string>{kPublicText, good});
}

TEST_CASE("address rules: the server's own addresses are refused, by the address and by every form "
          "it embeds",
          "[outbound_destination_guard][security]") {
    const std::string own6 = "2a0e:b107::7";
    const auto p96 = declared(96);
    const auto p64 = declared(64);
    Probe probe({p96, p64}, own_is({kPublicText, own6}));
    // Public by class, so the public_only tier reaches the own-address comparison.
    for (const auto& addr : std::vector<std::string>{kPublicText, own6, "::ffff:93.184.216.34",
                                                     "2002:5db8:d822::1", "64:ff9b::5db8:d822",
                                                     under(p96, kPublicV4), under(p64, kPublicV4)})
        check_all(probe, kPublicOnly, addr, kRefused, "own-address", 1);
    // Forms the classifier puts in the non-global class pass the legacy tier, then are caught here.
    for (const auto& addr : std::vector<std::string>{"::ffff:0:5db8:d822", "::5db8:d822"})
        check_all(probe, kLegacy, addr, kRefused, "own-address", 1);
    for (const auto& addr : std::vector<std::string>{"::ffff:0:5db8:d822", "::5db8:d822"})
        check_all(probe, kPublicOnly, addr, kRefused, "non-global", 0);
    // Not own: another address, and the prefix forms when their prefix is not declared.
    for (const auto& addr :
         std::vector<std::string>{"93.184.216.35", "2a0e:b107::8", "2002:5db8:d823::1",
                                  "64:ff9b::5db8:d823", under(p96, {93, 184, 216, 35})})
        check_all(probe, kPublicOnly, addr, kAllow, "", 1);
    Probe undeclared({}, own_is({kPublicText}));
    check_all(undeclared, kPublicOnly, under(p96, kPublicV4), kAllow, "", 1);
    check_all(undeclared, kPublicOnly, under(p64, kPublicV4), kAllow, "", 1);
}

TEST_CASE("address rules: an own address is found in any position of an answer, with one read",
          "[outbound_destination_guard][security]") {
    const std::string other1 = "93.184.216.35";
    const std::string other2 = "2a0e:b107::8";
    Probe probe({}, own_is({kPublicText}));
    const std::vector<std::vector<std::string>> answers{{kPublicText, other1, other2},
                                                        {other1, kPublicText, other2},
                                                        {other1, other2, kPublicText},
                                                        {other2, kPublicText}};
    for (const auto& a : answers) {
        probe.calls = 0;
        const auto v = by_name(kPublicOnly, a, &probe.rules);
        CHECK(v.verdict == kRefused);
        CHECK(std::string{v.refused_class} == "own-address");
        CHECK(v.pinned_ips.empty());
        CHECK(probe.calls == 1);
    }
    probe.calls = 0;
    const auto ok = by_name(kPublicOnly, {other2, other1}, &probe.rules);
    CHECK(ok.verdict == kAllow);
    CHECK(ok.pinned_ips == std::vector<std::string>{other1, other2});
    CHECK(probe.calls == 1);
    // An own address in the set that the answer does not hold changes nothing.
    Probe elsewhere({}, own_is({"93.184.216.99", "2a0e:b107::99"}));
    CHECK(by_name(kPublicOnly, {other1, other2}, &elsewhere.rules).verdict == kAllow);
    CHECK(elsewhere.calls == 1);
}

TEST_CASE("address rules: the class judgement comes first, for a literal host too, and the set is "
          "not read",
          "[outbound_destination_guard][security]") {
    // The address is both refused by class and own: the class is the answer.
    Probe probe({}, own_is({"169.254.169.254", "10.0.0.5"}));
    check_all(probe, kPublicOnly, "169.254.169.254", kRefused, "link-local", 0);
    check_all(probe, kPublicOnly, "10.0.0.5", kRefused, "private", 0);
    // A refused member after an own member: the whole answer is refused by class, nothing read.
    probe.calls = 0;
    const auto v = by_name(kPublicOnly, {kPublicText, "169.254.169.254"}, &probe.rules);
    CHECK(v.verdict == kRefused);
    CHECK(std::string{v.refused_class} == "link-local");
    CHECK(probe.calls == 0);
    // Nothing is read for an answer that is empty, not an address, unresolved or busy.
    Probe failing({}, own_unknown());
    CHECK(by_answer(kPublicOnly, {}, &failing.rules).verdict == DestinationVerdict::Unresolved);
    CHECK(by_answer(kPublicOnly, {"not-an-address"}, &failing.rules).verdict ==
          DestinationVerdict::Unresolved);
    CHECK(by_name(kPublicOnly, {}, &failing.rules).verdict == DestinationVerdict::Unresolved);
    auto lookup = [](const std::string&) {
        return answer({kPublicText});
    };
    const auto tiny = std::make_shared<net::ResolverPool>(0);
    CHECK(vet_delivery_destination("http://busy.example/x", kPublicOnly, std::chrono::seconds(1),
                                   lookup, tiny, &failing.rules)
              .verdict == DestinationVerdict::ResolverBusy);
    CHECK(failing.calls == 0);
}

TEST_CASE("address rules: an own-address set that cannot be read is unknown, never empty",
          "[outbound_destination_guard][security]") {
    const auto unknown = DestinationVerdict::OwnAddressesUnknown;
    Probe probe({}, own_unknown());
    check_all(probe, kPublicOnly, kPublicText, unknown, "", 1);
    check_all(probe, kPublicOnly, "2a0e:b107::8", unknown, "", 1);
    check_all(probe, kLegacy, "10.0.0.5", unknown, "", 1);
    // No reader at all: the same answer, on every path.
    AddressRules unset;
    CHECK(by_literal(kPublicOnly, kPublicText, &unset).verdict == unknown);
    CHECK(by_name(kPublicOnly, {kPublicText}, &unset).verdict == unknown);
    CHECK(by_answer(kPublicOnly, {kPublicText}, &unset).verdict == unknown);
    CHECK(by_answer(kLegacy, {"10.0.0.5"}, &unset).verdict == unknown);
    // A rules object with prefixes and no reader is still unknown, never an allow.
    AddressRules prefixes_only;
    prefixes_only.nat64_prefixes = {declared(96)};
    CHECK(by_answer(kPublicOnly, {kPublicText}, &prefixes_only).verdict == unknown);
    // A set that was read and holds nothing is an answer, not an error.
    Probe empty({}, own_is({}));
    check_all(empty, kPublicOnly, kPublicText, kAllow, "", 1);
    // The verdict has its own label and no address.
    const auto v = by_literal(kPublicOnly, kPublicText, &unset);
    CHECK(std::string{destination_cause(v.verdict)} == "destination_own_addresses_unknown");
    CHECK(std::string{v.refused_class}.empty());
    CHECK(v.pinned_ips.empty());
}

TEST_CASE(
    "address rules: the timeout bounds the name lookup only, and the reader takes no argument",
    "[outbound_destination_guard][security]") {
    // The reader is called with nothing: no budget reaches it, so a caller cannot expect one.
    static_assert(std::is_invocable_v<net::OwnAddressesFn>);
    static_assert(!std::is_invocable_v<net::OwnAddressesFn, std::chrono::milliseconds>);
    // A lookup that outlasts the timeout is unresolved and the set is not read.
    Probe probe({}, own_is({}));
    auto slow = [](const std::string&) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        return answer({"93.184.216.34"});
    };
    const auto late =
        vet_delivery_destination("https://h.example/x", kPublicOnly, std::chrono::milliseconds(20),
                                 slow, std::make_shared<net::ResolverPool>(), &probe.rules);
    CHECK(late.verdict == DestinationVerdict::Unresolved);
    CHECK(probe.calls == 0);
    // A lookup inside the timeout reaches the one read.
    auto quick = [](const std::string&) {
        return answer({kPublicText});
    };
    const auto ok = vet_delivery_destination("https://h.example/x", kPublicOnly,
                                             std::chrono::seconds(2), quick, {}, &probe.rules);
    CHECK(ok.verdict == kAllow);
    CHECK(probe.calls == 1);
}

TEST_CASE("address rules: several threads share one const rules object",
          "[outbound_destination_guard][security]") {
    // One `const AddressRules` judged from several threads at once, as the sender, the credential
    // test and the routes do. The reader's own state is atomic; the judgement keeps none. The set
    // is built once on this thread and the reader returns a copy of it, and the results are read
    // on this thread after the workers join, so no Catch2 macro runs on a worker.
    const auto reads = std::make_shared<std::atomic<int>>(0);
    const OwnReply own_set = own_is({kPublicText});
    AddressRules mutable_rules;
    mutable_rules.nat64_prefixes = {declared(96)};
    mutable_rules.own_addresses = [reads, own_set]() {
        ++*reads;
        return own_set;
    };
    const AddressRules rules = std::move(mutable_rules);
    constexpr int kThreads = 8;
    constexpr int kRounds = 200;
    struct Seen {
        int own{0};
        int allowed{0};
        int other{0};
    };
    std::vector<Seen> seen(kThreads);
    std::vector<std::thread> workers;
    for (int i = 0; i < kThreads; ++i)
        workers.emplace_back([&rules, &seen, i] {
            for (int r = 0; r < kRounds; ++r) {
                const auto own =
                    vet_resolved_addresses("h.example", kPublicOnly, {kPublicText}, &rules);
                const auto fine =
                    vet_resolved_addresses("h.example", kPublicOnly, {"93.184.216.35"}, &rules);
                const auto class_refused =
                    vet_resolved_addresses("h.example", kPublicOnly, {"10.0.0.5"}, &rules);
                seen[static_cast<std::size_t>(i)].own +=
                    own.verdict == DestinationVerdict::Refused &&
                    std::string{own.refused_class} == "own-address";
                seen[static_cast<std::size_t>(i)].allowed +=
                    fine.verdict == DestinationVerdict::Allow;
                seen[static_cast<std::size_t>(i)].other +=
                    class_refused.verdict == DestinationVerdict::Refused;
            }
        });
    for (auto& w : workers)
        w.join();
    for (const auto& s : seen) {
        CHECK(s.own == kRounds);
        CHECK(s.allowed == kRounds);
        CHECK(s.other == kRounds);
    }
    // One read per judgement that reached the set: the class-refused address reads nothing.
    CHECK(reads->load() == kThreads * kRounds * 2);
}

TEST_CASE("address rules: null rules leave the answers of the legacy tier alone",
          "[outbound_destination_guard][security]") {
    const auto p = declared(96);
    for (const auto& addr :
         std::vector<std::string>{"10.0.0.5", "127.0.0.1", kPublicText, "::ffff:10.0.0.5",
                                  under(p, {10, 0, 0, 5}), under(p, {127, 0, 0, 1})}) {
        INFO(addr);
        CHECK(by_literal(kLegacy, addr, nullptr).verdict == kAllow);
        CHECK(by_name(kLegacy, {addr}, nullptr).verdict == kAllow);
        CHECK(by_answer(kLegacy, {addr}, nullptr).verdict == kAllow);
    }
    for (const char* addr : {"169.254.169.254", "168.63.129.16", "0.0.0.0", "224.0.0.1"}) {
        INFO(addr);
        CHECK(by_literal(kLegacy, addr, nullptr).verdict == kRefused);
        CHECK(by_answer(kLegacy, {addr}, nullptr).verdict == kRefused);
    }
    // The tier of an outbound connection, without rules, is the class rule alone.
    CHECK(by_answer(kPublicOnly, {under(p, {10, 0, 0, 5})}, nullptr).verdict == kAllow);
    CHECK(by_answer(kPublicOnly, {"10.0.0.5"}, nullptr).verdict == kRefused);
}
