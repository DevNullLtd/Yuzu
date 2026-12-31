#pragma once

/// @file outbound_destination_guard.hpp
/// Destination-ADDRESS guard for the operator-supplied URLs the server delivers to (webhooks,
/// offload targets and the ClickHouse analytics sink; #4816 / #3870, from the 2026-11-17 security
/// scan, and #8277). The URL-text policy lives in
/// outbound_url_policy.hpp; this file adds the resolved-address half, built on the address
/// classifier the OIDC egress policy already owns (oidc_egress_policy.hpp) and the bounded
/// resolver (bounded_resolver.hpp). EXTEND those, never fork a second classifier.
///
/// SCOPE (owner ruling, WP10 first slice). Refused at delivery, on EVERY resolved address:
/// unspecified (0.0.0.0/8, ::), link-local (169.254.0.0/16 incl. the 169.254.169.254 cloud
/// metadata address, fe80::/10), the other cloud-metadata addresses, multicast and the reserved
/// 240.0.0.0/4 block, with IPv4-mapped / NAT64 / 6to4 forms judged by the embedded address. These
/// are `egress::decision(c, /*allow_private=*/true) == Refuse`: the tier no switch ever opens.
/// Loopback and RFC 1918 / unique-local / carrier-grade-NAT destinations are NOT refused by the
/// webhook, offload-target and ClickHouse sink deliveries: an on-prem receiver on a private address is routine, and
/// the opt-in policy for them is the separate `security.offload_url_policy` setting (#4816), which
/// stays open. Do not widen those three callers to loopback or private ranges without that setting.
/// Whether the ClickHouse sink's tier becomes operator-selectable is a consumer decision for that
/// setting; the sink has no switch of its own. Its URL is process configuration only
/// (`--clickhouse-url`, no runtime setter) and is refused at startup when invalid
/// (analytics_sink_destination.hpp); this guard narrows where it can point, it does not close an
/// exfiltration concern: whoever controls argv or the environment can name any destination the
/// tier permits.
///
/// DESTINATION POLICY. Every delivery-time judgement takes a `DestinationPolicy`, a REQUIRED
/// argument with no default: a caller states which address tier it accepts, so a new outbound
/// caller cannot inherit another caller's behaviour by omission. There are two tiers.
/// `legacy_delivery()`, the behaviour described under SCOPE, refuses only the never-allowed tier
/// and accepts loopback, RFC 1918, carrier-grade NAT, unique-local and the other non-global
/// classes. `public_only()`, the tier of an outbound connection (outbound_connection.hpp), accepts
/// public addresses only. An opt-in stricter policy for the legacy callers is a separate setting
/// (`security.offload_url_policy`, #4816, still open), not part of either tier. A further tier must
/// be an additional factory on `DestinationPolicy`, added and reviewed together with its first
/// caller. A delivery-time
/// judgement applies ONE rule to a literal host and to every resolved answer
/// (`detail::judge_address`). What it judges is the address AS THE SERVER SEES IT: see the KNOWN
/// LIMIT in oidc_egress_policy.hpp for a translator or proxy (DNS64, a NAT64 prefix, Teredo) the
/// classifier cannot know about.
///
/// ADDRESS RULES. A caller may also pass `AddressRules` (an outbound connection does; the webhook,
/// offload and ClickHouse callers pass none). With rules, an IPv6 address is judged by its own
/// class AND by the IPv4 address it holds under each prefix in `nat64_prefixes` (the prefixes
/// declared with `--oidc-nat64-prefix`): a declared prefix can only refuse, never permit. A prefix
/// nobody declared is not recognised. When every address passes by class, the address must also
/// not be one of this server's own addresses (`own_addresses`, server_own_addresses.hpp), including
/// the forms that embed one. The own-address set is read once per judgement, and only after every
/// address passed by class. It does not know a translated public address, a load balancer, the
/// container host, another replica, the database or the gateway. A set that cannot be read, or
/// rules with no reader, refuse with `OwnAddressesUnknown`: nothing is sent, and the caller may
/// retry. The lookup and the own-address read share the one `resolve_timeout`.
///
/// RESOLVE ONCE, CONNECT PINNED. The delivery path resolves a NAME exactly once, vets every
/// answer, and connects to the vetted address (httplib `set_hostname_addr_map`, which keeps the
/// Host header and TLS name verification on the name), so an answer that changes between check and
/// connect (DNS rebinding) cannot reach a refused address. A literal address needs no lookup. An
/// unresolvable name fails CLOSED (`unresolved`), never "connect and see".
///
/// Create time can only judge a host that needs no DNS: a canonical literal, or a numeric spelling
/// the OS resolver would read as an address (`http://2852039166/`, `0xa9fea9fe`,
/// `0251.0376.0251.0376`, `http://0/`), which `url_literal_destination_refused` refuses (a
/// spelling that parses as an address but not as a canonical one fails closed). Delivery-time
/// vetting is the one that covers real names and rows that bypassed create.
///
/// DUAL-STACK. A host that answers both families keeps its connect fallback: the vetted answers are
/// returned in connect order (IPv4 first) and the delivery tries each in turn, every one of which
/// was judged; a delivery never connects to an address that was not vetted.
///
/// OWN RESOLVER POOL. Delivery (webhook, offload target and the ClickHouse sink: three users of one
/// pool) resolves through a pool of its own (`delivery_resolver_pool()`), never
/// the process pool CRL source registration uses (bounded_resolver.hpp: a consumer that must not be
/// starved needs its own pool, the OIDC precedent), so slow DNS for a webhook host cannot make CRL
/// registration answer busy, and the reverse.

#include "bounded_resolver.hpp"
#include "oidc_egress_policy.hpp"
#include "outbound_url_policy.hpp"
#include "refusal_throttle.hpp"
#include "server_own_addresses.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <sys/socket.h>
#endif

namespace yuzu::server {

enum class DestinationVerdict : std::uint8_t {
    Allow,
    Refused,    ///< an address of the never-allowed tier (refused under every DestinationPolicy)
    Unresolved, ///< the name did not resolve (or the lookup timed out): fail closed
    ResolverBusy, ///< the delivery resolver pool was full or a worker could not start: a transient
                  ///< condition of THIS server, not a statement about the destination
    OwnAddressesUnknown, ///< the rules were passed but this server's own addresses could not be
                         ///< read: a transient condition of THIS server. Only a caller that passes
                         ///< `AddressRules` can get it.
};

struct VettedDestination {
    DestinationVerdict verdict{DestinationVerdict::Unresolved};
    /// Set only for an Allow on a resolved NAME: the vetted numeric addresses in connect order
    /// (IPv4 first). Empty for a literal host (nothing to pin).
    std::vector<std::string> pinned_ips;
    /// The host as httplib knows it (userinfo/port/brackets removed): the addr-map key.
    std::string host;
    /// Fixed class label of the refused address (egress::class_name), never the address itself.
    const char* refused_class{""};
};

/// Extra rules for an outbound connection (see ADDRESS RULES in the file banner). Passed by
/// pointer: null means no extra rules.
struct AddressRules {
    /// Prefixes declared with `--oidc-nat64-prefix`. They only add refusals.
    std::vector<oidc::egress::Nat64Prefix> nat64_prefixes;
    /// Reads this server's own addresses. Empty = no reader: every judgement refuses with
    /// `OwnAddressesUnknown`.
    net::OwnAddressesFn own_addresses;
};

/// The resolver pool webhook and offload-target delivery use (see the file banner). A leaked
/// function-local static, like `detail::process_pool()`: a delivery worker can reach it while
/// statics are being destroyed at exit and the 15 s gauge read can run during shutdown.
[[nodiscard]] inline const std::shared_ptr<net::ResolverPool>& delivery_resolver_pool() {
    static const std::shared_ptr<net::ResolverPool>& p =
        *new std::shared_ptr<net::ResolverPool>(std::make_shared<net::ResolverPool>());
    return p;
}
[[nodiscard]] inline int delivery_resolver_in_flight() {
    return delivery_resolver_pool()->in_flight.load();
}
[[nodiscard]] inline int delivery_resolver_pool_capacity() { return delivery_resolver_pool()->cap; }
[[nodiscard]] inline std::array<std::uint64_t, net::kResolveStatusCount>
delivery_resolver_outcome_counts() {
    return delivery_resolver_pool()->outcome_counts();
}

/// Which addresses a caller accepts as a destination (see the file banner). Required by every
/// judgement, no default; default-unconstructible and not implicitly convertible from a duration, a
/// bool or the tier enum, so a policy is always one of the named factories. Plain value type: pass by
/// const reference.
class DestinationPolicy {
  public:
    enum class AddressTier : std::uint8_t { LegacyDelivery, PublicOnly };

    [[nodiscard]] static constexpr DestinationPolicy legacy_delivery() noexcept {
        return DestinationPolicy{AddressTier::LegacyDelivery};
    }

    /// Public addresses only: loopback, private, carrier-grade NAT, unique-local and the other
    /// non-global classes are refused as well as the never-allowed tier.
    [[nodiscard]] static constexpr DestinationPolicy public_only() noexcept {
        return DestinationPolicy{AddressTier::PublicOnly};
    }

    [[nodiscard]] constexpr AddressTier tier() const noexcept { return tier_; }

  private:
    constexpr explicit DestinationPolicy(AddressTier t) noexcept : tier_(t) {}

    AddressTier tier_;
};

namespace detail {

/// `host[:port]` or `[v6][:port]` -> bare host (brackets and port removed). Empty when malformed.
[[nodiscard]] inline std::string bare_host(std::string_view host_port) {
    if (host_port.empty())
        return {};
    if (host_port.front() == '[') {
        const auto close = host_port.find(']');
        if (close == std::string_view::npos || close == 1)
            return {};
        return std::string(host_port.substr(1, close - 1));
    }
    const auto colon = host_port.rfind(':');
    return std::string(host_port.substr(0, colon == std::string_view::npos ? host_port.size()
                                                                           : colon));
}

/// True when `c` is in the tier no operator switch opens (see the file banner).
[[nodiscard]] constexpr bool destination_class_never_allowed(oidc::egress::AddressClass c) noexcept {
    return oidc::egress::decision(c, /*allow_private=*/true) == oidc::egress::Verdict::Refuse;
}

enum class ClassRuling : std::uint8_t { Allow, Refuse };

/// What `tier` rules for an address of class `c`. The never-allowed tier is refused first, under
/// every tier; the legacy tier allows everything else (loopback and private included). A tier value
/// with no ruling here is refused (fail closed).
[[nodiscard]] constexpr ClassRuling class_ruling(DestinationPolicy::AddressTier tier,
                                                  oidc::egress::AddressClass c) noexcept {
    if (destination_class_never_allowed(c))
        return ClassRuling::Refuse;
    switch (tier) {
    case DestinationPolicy::AddressTier::LegacyDelivery:
        return ClassRuling::Allow;
    case DestinationPolicy::AddressTier::PublicOnly:
        return oidc::egress::decision(c, /*allow_private=*/false) == oidc::egress::Verdict::Allow
                   ? ClassRuling::Allow
                   : ClassRuling::Refuse;
    }
    return ClassRuling::Refuse;
}

/// The legacy ruling agrees with `oidc::egress::decision(c, true)`, the public-only ruling allows
/// the public class and no other, and the never-allowed tier is refused under both, for every
/// underlying value in [first, last). The sweep is split over several
/// `static_assert`s below because a compiler's constexpr step limit applies to each constant
/// evaluation separately, and one 256-value evaluation could exceed it.
[[nodiscard]] constexpr bool class_rulings_hold(unsigned first, unsigned last) noexcept {
    using oidc::egress::AddressClass;
    using oidc::egress::Verdict;
    using Tier = DestinationPolicy::AddressTier;
    for (unsigned v = first; v < last; ++v) {
        const auto c = static_cast<AddressClass>(v);
        const bool legacy_ok = (class_ruling(Tier::LegacyDelivery, c) == ClassRuling::Allow) ==
                               (oidc::egress::decision(c, true) == Verdict::Allow);
        const bool public_ok = (class_ruling(Tier::PublicOnly, c) == ClassRuling::Allow) ==
                               (c == AddressClass::Public);
        const bool never_ok = !destination_class_never_allowed(c) ||
                              class_ruling(Tier::LegacyDelivery, c) == ClassRuling::Refuse;
        if (!legacy_ok || !public_ok || !never_ok)
            return false;
    }
    return true;
}
static_assert(class_rulings_hold(0, 32), "a tier ruling moved away from its rule");
static_assert(class_rulings_hold(32, 64), "a tier ruling moved away from its rule");
static_assert(class_rulings_hold(64, 96), "a tier ruling moved away from its rule");
static_assert(class_rulings_hold(96, 128), "a tier ruling moved away from its rule");
static_assert(class_rulings_hold(128, 160), "a tier ruling moved away from its rule");
static_assert(class_rulings_hold(160, 192), "a tier ruling moved away from its rule");
static_assert(class_rulings_hold(192, 224), "a tier ruling moved away from its rule");
static_assert(class_rulings_hold(224, 256), "a tier ruling moved away from its rule");

struct AddressJudgement {
    bool allowed{false};
    oidc::egress::AddressClass cls{oidc::egress::AddressClass::Public};
};

/// The ONE per-address rule: nullopt when `text` is not a canonical address literal (the caller
/// resolves it or fails closed); otherwise the class and whether `policy` accepts it. `prefixes`
/// only add refusals: the address is judged by its own class, then by the class of the IPv4
/// address it holds under each prefix, and the first refusal is the answer.
[[nodiscard]] constexpr std::optional<AddressJudgement>
judge_address(const DestinationPolicy& policy, std::string_view text,
              std::span<const oidc::egress::Nat64Prefix> prefixes = {}) {
    const auto cls = oidc::egress::classify_literal(text);
    if (!cls)
        return std::nullopt;
    if (class_ruling(policy.tier(), *cls) != ClassRuling::Allow)
        return AddressJudgement{false, *cls};
    if (const auto v6 = text.find(':') == std::string_view::npos ? std::nullopt
                                                                 : oidc::egress::parse_ipv6(text))
        for (const auto& p : prefixes)
            if (const auto v4 = oidc::egress::embedded_ipv4(*v6, p)) {
                const auto embedded = oidc::egress::classify_ipv4(*v4);
                if (class_ruling(policy.tier(), embedded) != ClassRuling::Allow)
                    return AddressJudgement{false, embedded};
            }
    return AddressJudgement{true, *cls};
}

/// True when the OS resolver would read `host` as a NUMERIC address by itself (no DNS): dotted
/// forms with octal/hex/short parts, a bare decimal or hex integer, IPv6 text. Judged with the
/// resolver's own parser (AI_NUMERICHOST) so the create check and the delivery connect agree.
[[nodiscard]] inline bool resolver_reads_as_numeric_host(const std::string& host) {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST;
    struct addrinfo* raw = nullptr;
    const int rc = ::getaddrinfo(host.c_str(), nullptr, &hints, &raw);
    // Owned from the moment getaddrinfo returns: freed exactly once on every path.
    const std::unique_ptr<struct addrinfo, decltype(&::freeaddrinfo)> list(raw, &::freeaddrinfo);
    return rc == 0;
}

} // namespace detail

/// The closed `cause` label set of the delivery-refused counter and the delivery-log error text.
[[nodiscard]] constexpr const char* destination_cause(DestinationVerdict v) noexcept {
    switch (v) {
    case DestinationVerdict::Refused:
        return "destination_refused";
    case DestinationVerdict::ResolverBusy:
        return "destination_resolver_busy";
    case DestinationVerdict::OwnAddressesUnknown:
        return "destination_own_addresses_unknown";
    case DestinationVerdict::Allow: // not a declined delivery; never labelled
    case DestinationVerdict::Unresolved:
        break;
    }
    return "destination_unresolved";
}

/// Create-time check: true when the URL's host needs no DNS and is not acceptable: a CANONICAL
/// literal in the never-allowed tier (`http://169.254.169.254/`, `http://[fe80::1]/`,
/// `http://0.0.0.0/`), or a numeric SPELLING the resolver accepts but the canonical parser does not
/// (`2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`, `0`): such a spelling is refused outright,
/// because delivery would classify the address the resolver returns (a metadata address among
/// them) and decline it, so accepting it at create only stores a target that can never deliver.
/// Real names are not judged here.
///
/// Create-time, legacy-only and policy-blind: it judges the never-allowed tier and takes no
/// `DestinationPolicy`. Delivery-time vetting (`vet_delivery_destination`, with its explicit policy)
/// is authoritative.
[[nodiscard]] inline bool url_literal_destination_refused(std::string_view url) {
    const auto parts = url_delivery_parts(url);
    const auto host = detail::bare_host(parts.host_port);
    if (host.empty())
        return false;
    if (const auto cls = oidc::egress::classify_literal(host))
        return detail::destination_class_never_allowed(*cls);
    return detail::resolver_reads_as_numeric_host(host);
}

namespace detail {

/// Judge `addrs` (see `vet_resolved_addresses`). `own_budget` bounds the own-address read.
[[nodiscard]] inline VettedDestination vet_answers(const std::string& host,
                                                   const DestinationPolicy& policy,
                                                   const std::vector<std::string>& addrs,
                                                   const AddressRules* rules,
                                                   std::chrono::milliseconds own_budget) {
    VettedDestination out;
    out.host = host;
    if (addrs.empty())
        return out; // Unresolved
    const std::span<const oidc::egress::Nat64Prefix> prefixes =
        rules != nullptr ? std::span<const oidc::egress::Nat64Prefix>(rules->nat64_prefixes)
                         : std::span<const oidc::egress::Nat64Prefix>{};
    for (const auto& a : addrs) {
        const auto judged = judge_address(policy, a, prefixes);
        if (!judged) { // the resolver returned text that is not a canonical address: fail closed
            out.verdict = DestinationVerdict::Unresolved;
            return out;
        }
        if (!judged->allowed) {
            out.verdict = DestinationVerdict::Refused;
            out.refused_class = oidc::egress::class_name(judged->cls);
            return out;
        }
    }
    if (rules != nullptr) {
        // Every address passed by class: read the own-address set once and compare every address.
        out.verdict = DestinationVerdict::OwnAddressesUnknown;
        if (!rules->own_addresses)
            return out;
        const auto own_text = rules->own_addresses(own_budget);
        if (!own_text)
            return out;
        std::set<net::IpAddr> own;
        for (const auto& t : *own_text) {
            const auto parsed = net::parse_ip_addr(t);
            if (!parsed)
                return out; // an entry that is not an address: the set cannot be trusted
            own.insert(*parsed);
        }
        for (const auto& a : addrs) {
            const auto parsed = net::parse_ip_addr(a);
            if (!parsed) {
                out.verdict = DestinationVerdict::Unresolved;
                return out;
            }
            if (net::is_own_address(*parsed, own, prefixes)) {
                out.verdict = DestinationVerdict::Refused;
                out.refused_class = "own-address";
                return out;
            }
        }
    }
    out.verdict = DestinationVerdict::Allow;
    // Connect order: IPv4 first, then IPv6, each in resolver order. Every entry was judged above.
    for (const auto& a : addrs)
        if (a.find(':') == std::string::npos)
            out.pinned_ips.push_back(a);
    for (const auto& a : addrs)
        if (a.find(':') != std::string::npos)
            out.pinned_ips.push_back(a);
    return out;
}

} // namespace detail

/// Judge every address of one resolver answer against `policy`. Any refused address refuses the
/// whole answer: the caller does not control which one a connect would pick. Pure when `rules` is
/// null. With rules, see ADDRESS RULES in the file banner; the own-address read gets 3 seconds.
[[nodiscard]] inline VettedDestination vet_resolved_addresses(const std::string& host,
                                                              const DestinationPolicy& policy,
                                                              const std::vector<std::string>& addrs,
                                                              const AddressRules* rules = nullptr) {
    return detail::vet_answers(host, policy, addrs, rules, std::chrono::seconds(3));
}

/// Delivery-time vetting of `url`'s destination under `policy`: a literal is judged directly; a
/// name is resolved ONCE through the delivery pool of the bounded resolver (`lookup` and `pool`
/// injectable for tests) and every answer judged. The caller connects to `pinned_ips` in order when
/// non-empty. With `rules`, a literal is judged by the same rules as a resolved answer, and the
/// lookup and the own-address read together take at most `resolve_timeout`.
[[nodiscard]] inline VettedDestination
vet_delivery_destination(std::string_view url, const DestinationPolicy& policy,
                         std::chrono::milliseconds resolve_timeout = std::chrono::seconds(3),
                         net::LookupFn lookup = {}, std::shared_ptr<net::ResolverPool> pool = {},
                         const AddressRules* rules = nullptr) {
    const auto started = std::chrono::steady_clock::now();
    const auto parts = url_delivery_parts(url);
    VettedDestination out;
    out.host = detail::bare_host(parts.host_port);
    if (out.host.empty())
        return out; // Unresolved: not a host we can judge
    if (oidc::egress::classify_literal(out.host)) {
        out = detail::vet_answers(out.host, policy, {out.host}, rules, resolve_timeout);
        out.pinned_ips.clear(); // literal: nothing to pin
        return out;
    }
    const auto resolved =
        net::bounded_resolve(out.host, resolve_timeout, std::move(lookup),
                             pool ? std::move(pool) : delivery_resolver_pool());
    if (resolved.status == net::ResolveStatus::kBusy) {
        out.verdict = DestinationVerdict::ResolverBusy;
        return out;
    }
    if (resolved.status != net::ResolveStatus::kOk)
        return out; // Unresolved
    const auto left = resolve_timeout - std::chrono::duration_cast<std::chrono::milliseconds>(
                                            std::chrono::steady_clock::now() - started);
    return detail::vet_answers(out.host, policy, resolved.addresses, rules,
                               std::max(left, std::chrono::milliseconds{0}));
}

} // namespace yuzu::server
