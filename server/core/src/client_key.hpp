#pragma once

/// @file client_key.hpp
///
/// The ONE pure resolver for "which client is this login request from" (#8307 part A).
///
/// The key for the WP03 login budget and the pre-routing login limiter is resolved here, not
/// taken raw from `req.remote_addr`: behind a reverse proxy, load balancer or NAT that is ONE key for every
/// user (so one break-glass slot for the whole population), and an IPv6 client owns a whole /64
/// of free keys. This unit decides the key. Pure: no httplib, no I/O, no clock, never throws on
/// input (boot validation returns an error string instead).
///
/// The rules mirror the gateway (ADR-0074; `gateway/apps/yuzu_gw/src/yuzu_grpc_origin.erl`
/// header, `docs/user-manual/gateway.md` "Client addresses behind a proxy"):
///   - Trust is decided by WHO CONNECTED, never by whether a claim looks right: a peer outside
///     the boot-time CIDR list is keyed on itself and its `X-Forwarded-For` is never read.
///   - A trusted peer's claim is the entry `--auth-trusted-proxy-count` places from the RIGHT of
///     the header (the count is the NUMBER of proxies in front of the server, 1 = the last
///     entry, the one the nearest proxy appended). Entries to its left (written by the client or
///     by proxies we were not told about) are never examined. The flag is deliberately NOT
///     called "hops": the gateway's `trusted_hops` is 0-based (0 = the last entry), and the same
///     word with a different origin is a footgun for operators who set both. A count larger
///     than the real proxy count lets a client choose the entry.
///   - An unusable claim from a trusted peer (no header, too few entries, or a SELECTED entry
///     that is empty or not a bare address) is the single `kUnattributed` bucket. A trailing
///     comma adds an empty entry, which counts as one place. The bucket is NEVER
///     the proxy's own address: that would vouch for the proxy as the client (one exception: see
///     RESERVED SOURCES).
///
/// RESERVED SOURCES (#10879). `ReservedSources` is a boot-time list of addresses (loopback by
/// default, plus any management ranges the operator names) that are not squeezed out when the
/// login work of everyone else fills a bound: they draw on their own rate-limiter instances and,
/// for password hashing, on a small extra lane. It only ever ADDS capacity: it skips no
/// authentication, lockout, MFA or audit. `Result::reserved` is the ONE predicate, and it is a
/// property of the address the bucket is keyed on: the login bucket judges the resolved client (a
/// claimed loopback address counts only when the peer is loopback too),
/// the API and probe buckets judge the TCP peer and never read a header. A trusted peer in the
/// list that sends NO claim is keyed on itself (`Note::kNoClaimReservedPeer`), never reserved on
/// the shared `unattributed` bucket.
///
/// The result is a CANONICAL parsed address, never header text: IPv4-mapped IPv6 collapses to
/// IPv4, and an IPv6 address is truncated to the fixed /64 (`kIpv6PrefixBits`, deliberately not
/// a flag: a per-address key would give an attacker 2^64 free keys per allocation).
///
/// Scope: this keys the LOGIN bucket of the pre-routing rate limiter and the PBKDF2 budget. The
/// API and probe rate-limit buckets and the audit `source_ip` stay the TCP peer, except that the
/// API and probe buckets use `canonical_peer_key` (the same /64 collapse, NO trust logic and NO
/// header read), so one IPv6 /64 cannot mint unbounded limiter keys.

#include <array>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::server::client_key {

/// IPv6 prefix length a client is keyed on. Fixed, no flag.
inline constexpr int kIpv6PrefixBits = 64;
/// The bucket for a trusted proxy's unusable claim (and an unparseable peer).
inline constexpr std::string_view kUnattributed = "unattributed";
/// Upper bound accepted for `--auth-trusted-proxy-count`.
inline constexpr int kMaxTrustedProxyCount = 16;

/// Why a key is not simply "the resolved client address". CLOSED set: the metric label.
enum class Note {
    kOk,              // a direct peer, or a trusted proxy's usable claim
    kUntrustedSource, // proxies are configured but the peer is not one: peer keyed, claim ignored
    kNoClaim,         // trusted peer, no X-Forwarded-For header: unattributed
    kBadClaim,        // trusted peer, claim unusable (too few entries, not an address): unattributed
    kBadPeer,         // the peer address itself is not an IP literal: unattributed
    kNoClaimReservedPeer, // trusted AND reserved peer, no X-Forwarded-For: keyed on the peer
    kCount_,          // SENTINEL, always last: add a new Note ABOVE it
};
/// Number of `Note` values. A new Note must be added to `to_string` (no default arm: the switch
/// is exhaustive, -Wswitch catches a miss) AND counted here, which a test pins against the
/// metric's pre-seeded label set.
inline constexpr int kNoteCount = static_cast<int>(Note::kCount_);
static_assert(kNoteCount == 6,
              "a new Note (added above kCount_) needs a to_string arm, a metric label, the "
              "pre-seeded counter series and this count bumped");

/// The metric label of a Note. Exhaustive on purpose (no `default`): a new Note must never be
/// silently labelled "ok".
[[nodiscard]] constexpr const char* to_string(Note n) noexcept {
    switch (n) {
    case Note::kOk: return "ok";
    case Note::kUntrustedSource: return "untrusted_source";
    case Note::kNoClaim: return "no_claim";
    case Note::kBadClaim: return "bad_claim";
    case Note::kBadPeer: return "bad_peer";
    case Note::kNoClaimReservedPeer: return "no_claim_reserved_peer";
    case Note::kCount_: break;
    }
    return "invalid"; // only the kCount_ sentinel or a garbage value; never labelled "ok"
}

namespace detail {

/// A parsed address: IPv4 is held as 4 bytes (is_v4), IPv6 as 16.
struct Ip {
    std::array<std::uint8_t, 16> b{};
    bool v4{false};
};

[[nodiscard]] inline bool parse_v4(std::string_view s, std::array<std::uint8_t, 4>& out) {
    int part = 0;
    std::size_t i = 0;
    while (part < 4) {
        if (i >= s.size())
            return false;
        std::size_t start = i;
        unsigned v = 0;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
            v = v * 10 + static_cast<unsigned>(s[i] - '0');
            if (v > 255)
                return false;
            ++i;
        }
        const std::size_t digits = i - start;
        if (digits == 0 || digits > 3)
            return false;
        if (digits > 1 && s[start] == '0')
            return false; // no leading zeros: "010" is ambiguous (octal in some parsers)
        out[static_cast<std::size_t>(part)] = static_cast<std::uint8_t>(v);
        ++part;
        if (part < 4) {
            if (i >= s.size() || s[i] != '.')
                return false;
            ++i;
        }
    }
    return i == s.size();
}

[[nodiscard]] inline int hex_val(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/// A bare IP literal, no brackets, port or zone id. IPv4-mapped IPv6 (::ffff:a.b.c.d, in any
/// spelling that parses to it) is returned as IPv4. Strict: anything else is a failure.
[[nodiscard]] inline bool parse_ip(std::string_view s, Ip& out) {
    out = Ip{};
    if (s.empty() || s.size() > 45)
        return false;
    if (s.find(':') == std::string_view::npos) {
        std::array<std::uint8_t, 4> v4{};
        if (!parse_v4(s, v4))
            return false;
        out.v4 = true;
        for (std::size_t i = 0; i < 4; ++i)
            out.b[i] = v4[i];
        return true;
    }
    // IPv6. Collect up to 8 groups, with at most one "::".
    std::array<std::uint16_t, 8> head{};
    std::array<std::uint16_t, 8> tail{};
    std::size_t nh = 0, nt = 0;
    bool gap = false;
    std::size_t i = 0;
    if (s.starts_with("::")) {
        gap = true;
        i = 2;
    } else if (s[0] == ':') {
        return false;
    }
    while (i < s.size()) {
        // one group (or a trailing dotted quad)
        std::size_t j = i;
        while (j < s.size() && s[j] != ':')
            ++j;
        std::string_view g = s.substr(i, j - i);
        if (g.empty())
            return false;
        std::array<std::uint16_t, 2> vals{};
        std::size_t nvals = 1;
        if (g.find('.') != std::string_view::npos) {
            if (j != s.size())
                return false; // a dotted quad is only valid as the last element
            std::array<std::uint8_t, 4> v4{};
            if (!parse_v4(g, v4))
                return false;
            vals[0] = static_cast<std::uint16_t>((v4[0] << 8) | v4[1]);
            vals[1] = static_cast<std::uint16_t>((v4[2] << 8) | v4[3]);
            nvals = 2;
        } else {
            if (g.size() > 4)
                return false;
            unsigned v = 0;
            for (char c : g) {
                int h = hex_val(c);
                if (h < 0)
                    return false;
                v = v * 16 + static_cast<unsigned>(h);
            }
            vals[0] = static_cast<std::uint16_t>(v);
        }
        for (std::size_t k = 0; k < nvals; ++k) {
            auto& arr = gap ? tail : head;
            auto& n = gap ? nt : nh;
            if (n >= 8)
                return false;
            arr[n++] = vals[k];
        }
        i = j;
        if (i < s.size()) { // at a ':'
            if (i + 1 < s.size() && s[i + 1] == ':') {
                if (gap)
                    return false; // a second "::"
                gap = true;
                i += 2;
                if (i >= s.size())
                    break; // trailing "::"
            } else {
                ++i;
                if (i >= s.size())
                    return false; // trailing single ':'
            }
        }
    }
    const std::size_t total = nh + nt;
    if (gap ? total > 7 : total != 8)
        return false;
    std::array<std::uint16_t, 8> groups{};
    for (std::size_t k = 0; k < nh; ++k)
        groups[k] = head[k];
    for (std::size_t k = 0; k < nt; ++k)
        groups[8 - nt + k] = tail[k];
    for (std::size_t k = 0; k < 8; ++k) {
        out.b[2 * k] = static_cast<std::uint8_t>(groups[k] >> 8);
        out.b[2 * k + 1] = static_cast<std::uint8_t>(groups[k] & 0xff);
    }
    // IPv4-mapped (::ffff:0:0/96) -> IPv4
    bool mapped = out.b[10] == 0xff && out.b[11] == 0xff;
    for (std::size_t k = 0; k < 10 && mapped; ++k)
        mapped = out.b[k] == 0;
    if (mapped) {
        Ip v4;
        v4.v4 = true;
        for (std::size_t k = 0; k < 4; ++k)
            v4.b[k] = out.b[12 + k];
        out = v4;
    }
    return true;
}

/// A boot-time network: an address and a prefix length of at least 1.
struct Net {
    Ip ip;
    int bits{0};
};

[[nodiscard]] inline bool net_contains(const Net& n, const Ip& a) {
    if (n.ip.v4 != a.v4)
        return false;
    int bits = n.bits;
    for (std::size_t i = 0; bits > 0; ++i, bits -= 8) {
        const int take = bits >= 8 ? 8 : bits;
        const auto mask = static_cast<std::uint8_t>(0xff << (8 - take));
        if ((n.ip.b[i] & mask) != (a.b[i] & mask))
            return false;
    }
    return true;
}

[[nodiscard]] inline std::string hex4(unsigned v) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s;
    bool started = false;
    for (int sh = 12; sh >= 0; sh -= 4) {
        const unsigned d = (v >> sh) & 0xf;
        if (d != 0 || started || sh == 0) {
            s.push_back(kHex[d]);
            started = true;
        }
    }
    return s;
}

/// The canonical key text: dotted IPv4, or the IPv6 /64 as four unpadded lowercase groups
/// followed by "::/64". Never a header's own bytes.
[[nodiscard]] inline std::string canonical_key(const Ip& a) {
    if (a.v4)
        return std::to_string(a.b[0]) + "." + std::to_string(a.b[1]) + "." +
               std::to_string(a.b[2]) + "." + std::to_string(a.b[3]);
    static_assert(kIpv6PrefixBits == 64, "canonical_key spells exactly four groups");
    std::string s;
    for (std::size_t k = 0; k < 4; ++k) {
        s += hex4((static_cast<unsigned>(a.b[2 * k]) << 8) | a.b[2 * k + 1]);
        s.push_back(':');
    }
    s += ":/64";
    return s;
}

[[nodiscard]] inline std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t'))
        s.remove_suffix(1);
    return s;
}

/// One `address` or `address/N` list entry of a boot flag (`flag` names it in the error). A bare
/// address is an exact match; a prefix of 0 is returned as written (each caller refuses it by
/// its own rule).
[[nodiscard]] inline std::expected<Net, std::string> parse_cidr(std::string_view flag,
                                                               const std::string& raw) {
    const auto bad = [&](std::string_view why) {
        return std::unexpected(std::string(flag) + " '" + raw + "' " + std::string(why));
    };
    std::string_view s = trim(raw);
    std::string_view addr = s;
    int bits = -1;
    if (auto slash = s.find('/'); slash != std::string_view::npos) {
        addr = s.substr(0, slash);
        std::string_view p = s.substr(slash + 1);
        // A leading zero is refused, as it is in an IPv4 octet.
        if (p.empty() || p.size() > 3 || (p.size() > 1 && p.front() == '0'))
            return bad("is not valid");
        int v = 0;
        for (char ch : p) {
            if (ch < '0' || ch > '9')
                return bad("is not valid");
            v = v * 10 + (ch - '0');
        }
        bits = v;
    }
    Ip ip;
    if (!parse_ip(addr, ip))
        return bad("is not valid");
    // A /N written on an IPv4-mapped IPv6 network (::ffff:a.b.c.d/N, N >= 96) is that IPv4
    // network; parse_ip already folded the address, so fold the length too.
    const bool spelled_v6 = addr.find(':') != std::string_view::npos;
    if (ip.v4 && spelled_v6 && bits >= 0) {
        if (bits < 96)
            return bad("is an IPv4-mapped range wider than ::ffff:0:0/96");
        bits -= 96;
    }
    const int full = ip.v4 ? 32 : 128;
    if (bits < 0)
        bits = full;
    if (bits > full)
        return bad("has a prefix longer than the address");
    return Net{ip, bits};
}

/// The entry `count` places from the right (1 = the last): true and `out` set, or false when the
/// header has fewer entries. Scans from the right only, so bytes left of the chosen entry are
/// never examined.
[[nodiscard]] inline bool entry_from_right(std::string_view h, int count, std::string_view& out) {
    std::size_t end = h.size();
    for (int n = 1; n < count; ++n) {
        const auto c = h.rfind(',', end == 0 ? 0 : end - 1);
        if (end == 0 || c == std::string_view::npos)
            return false;
        end = c;
    }
    const auto c = end == 0 ? std::string_view::npos : h.rfind(',', end - 1);
    const std::size_t start = c == std::string_view::npos ? 0 : c + 1;
    out = h.substr(start, end - start);
    return true;
}

/// 127.0.0.0/8 or ::1.
[[nodiscard]] inline bool is_loopback(const Ip& a) {
    if (a.v4)
        return a.b[0] == 127;
    for (std::size_t k = 0; k < 15; ++k)
        if (a.b[k] != 0)
            return false;
    return a.b[15] == 1;
}

} // namespace detail

/// The boot-time reserved-source list (#10879). Default-constructed: nothing is reserved.
class ReservedSources {
public:
    [[nodiscard]] bool empty() const noexcept { return nets_.empty(); }
    [[nodiscard]] std::size_t network_count() const noexcept { return nets_.size(); }
    /// The accepted entries as configured, for the boot log.
    [[nodiscard]] const std::vector<std::string>& entries() const noexcept { return entries_; }
    [[nodiscard]] bool contains(const detail::Ip& a) const {
        for (const auto& n : nets_)
            if (detail::net_contains(n, a))
                return true;
        return false;
    }

    /// Validate and build from `--auth-reserved-source-cidr`. The single entry `none` (or an
    /// empty list) reserves nothing. An entry wider than /16 (IPv4) or /48 (IPv6) is refused:
    /// the list bounds how many distinct keys can draw on the reserved capacity. Ranges inside
    /// 127.0.0.0/8 are the one exception, since only processes on this host can use them.
    [[nodiscard]] static std::expected<ReservedSources, std::string>
    make(const std::vector<std::string>& entries) {
        ReservedSources r;
        if (entries.size() == 1 && detail::trim(entries.front()) == "none")
            return r;
        for (const auto& raw : entries) {
            if (detail::trim(raw) == "none")
                return std::unexpected(
                    "--auth-reserved-source-cidr 'none' cannot be combined with other entries");
            auto net = detail::parse_cidr("--auth-reserved-source-cidr", raw);
            if (!net.has_value())
                return std::unexpected(net.error());
            const bool loopback_v4 = net->ip.v4 && net->ip.b[0] == 127 && net->bits >= 8;
            if (!loopback_v4 && net->bits < (net->ip.v4 ? 16 : 48))
                return std::unexpected("--auth-reserved-source-cidr '" + raw +
                                       "' is too wide: the widest accepted range is /16 (IPv4) "
                                       "or /48 (IPv6)");
            r.nets_.push_back(*net);
            r.entries_.push_back(std::string(detail::trim(raw)));
        }
        return r;
    }

private:
    std::vector<detail::Net> nets_;
    std::vector<std::string> entries_;
};

/// Boot-time trusted-proxy configuration. Default: none trusted (every peer keyed on itself).
class TrustedProxyConfig {
public:
    [[nodiscard]] bool enabled() const noexcept { return count_ > 0; }
    /// The reserved-source list travels WITH the proxy configuration so the limiter and the
    /// password-hash budget cannot be given different views of who is reserved.
    void set_reserved_sources(ReservedSources r) { reserved_ = std::move(r); }
    [[nodiscard]] const ReservedSources& reserved_sources() const noexcept { return reserved_; }
    [[nodiscard]] int count() const noexcept { return count_; }
    /// Configured entries wider than /16 (IPv4) or /48 (IPv6): legal, but a very wide trusted
    /// range lets any host in it choose its own key. The caller logs a boot WARN for each.
    [[nodiscard]] const std::vector<std::string>& wide_ranges() const noexcept { return wide_; }
    [[nodiscard]] std::size_t network_count() const noexcept { return nets_.size(); }
    [[nodiscard]] bool is_trusted(const detail::Ip& peer) const {
        for (const auto& n : nets_)
            if (detail::net_contains(n, peer))
                return true;
        return false;
    }

    /// Validate and build from the two boot flags. Rules: both unset is "none trusted"; count > 0
    /// needs at least one CIDR and a CIDR needs count > 0; every entry must be a valid address
    /// or CIDR; a prefix of 0 (0.0.0.0/0, ::/0) is refused (it would trust the whole internet).
    [[nodiscard]] static std::expected<TrustedProxyConfig, std::string>
    make(const std::vector<std::string>& cidrs, int count) {
        if (count < 0 || count > kMaxTrustedProxyCount)
            return std::unexpected("--auth-trusted-proxy-count must be 0-" +
                                   std::to_string(kMaxTrustedProxyCount));
        if (count > 0 && cidrs.empty())
            return std::unexpected("--auth-trusted-proxy-count " + std::to_string(count) +
                                   " needs at least one --auth-trusted-proxy-cidr");
        if (count == 0 && !cidrs.empty())
            return std::unexpected("--auth-trusted-proxy-cidr needs --auth-trusted-proxy-count "
                                   "of at least 1 (the number of proxies in front of the server)");
        TrustedProxyConfig c;
        c.count_ = count;
        for (const auto& raw : cidrs) {
            auto net = detail::parse_cidr("--auth-trusted-proxy-cidr", raw);
            if (!net.has_value())
                return std::unexpected(net.error());
            if (net->bits == 0)
                return std::unexpected("--auth-trusted-proxy-cidr '" + raw +
                                       "' would trust every address (prefix length 0)");
            if (net->bits < (net->ip.v4 ? 16 : 48))
                c.wide_.push_back(raw);
            c.nets_.push_back(*net);
        }
        return c;
    }

private:
    std::vector<detail::Net> nets_;
    int count_{0};
    std::vector<std::string> wide_;
    ReservedSources reserved_;
};

struct Result {
    std::string key; // canonical address, or "unattributed"; never header text
    Note note{Note::kOk};
    bool reserved{false}; // the keyed address is in the reserved-source list
};

namespace detail {
/// The connection's peer text with a trailing `%zone` removed. getnameinfo() on a link-local
/// peer yields `fe80::1%eth0`; the zone is local scope, not part of the address. Applied to the
/// PEER only: an `X-Forwarded-For` entry with a `%` is client-written text and stays unusable.
[[nodiscard]] inline std::string_view strip_peer_zone(std::string_view peer) {
    peer = trim(peer);
    if (const auto pct = peer.find('%'); pct != std::string_view::npos)
        peer = peer.substr(0, pct);
    return peer;
}
} // namespace detail

/// The pure canonicaliser for a CONNECTION's peer text, with no trust logic and no header: the
/// key of the API and probe rate-limit buckets. The same IPv4-mapped collapse and fixed IPv6
/// /64 as the login key, so one /64 cannot mint unbounded limiter keys. An unparseable peer
/// (not expected from a TCP socket) keeps its raw text: it came from the socket, not a client.
[[nodiscard]] inline std::string canonical_peer_key(std::string_view peer) {
    detail::Ip p;
    if (!detail::parse_ip(detail::strip_peer_zone(peer), p))
        return std::string(peer);
    return detail::canonical_key(p);
}

/// Is this CONNECTION's peer in the reserved list? The API and probe buckets' predicate: no
/// trust logic, no header.
[[nodiscard]] inline bool is_reserved_peer(std::string_view peer, const TrustedProxyConfig& cfg) {
    detail::Ip p;
    return detail::parse_ip(detail::strip_peer_zone(peer), p) && cfg.reserved_sources().contains(p);
}

/// Resolve the client key. `xff` is read ONLY when the peer is trusted; pass a callable
/// returning the (already joined) header text so an untrusted request never copies it.
template <class XffFn>
[[nodiscard]] Result resolve_client_key_with(std::string_view peer, const TrustedProxyConfig& cfg,
                                             XffFn&& xff) {
    detail::Ip p;
    if (!detail::parse_ip(detail::strip_peer_zone(peer), p))
        return {std::string(kUnattributed), Note::kBadPeer};
    const auto keyed = [&](const detail::Ip& a, Note note) {
        return Result{detail::canonical_key(a), note, cfg.reserved_sources().contains(a)};
    };
    if (!cfg.enabled())
        return keyed(p, Note::kOk);
    if (!cfg.is_trusted(p))
        return keyed(p, Note::kUntrustedSource);
    const std::string header = xff();
    if (header.empty()) {
        if (cfg.reserved_sources().contains(p))
            return keyed(p, Note::kNoClaimReservedPeer);
        return {std::string(kUnattributed), Note::kNoClaim};
    }
    std::string_view entry;
    if (!detail::entry_from_right(header, cfg.count(), entry))
        return {std::string(kUnattributed), Note::kBadClaim};
    detail::Ip c;
    if (!detail::parse_ip(detail::trim(entry), c))
        return {std::string(kUnattributed), Note::kBadClaim};
    Result r = keyed(c, Note::kOk);
    // A loopback address is reserved only when the connection is loopback too: a remote proxy
    // cannot have a client on this host, so such a claim is a header the client wrote.
    if (detail::is_loopback(c) && !detail::is_loopback(p))
        r.reserved = false;
    return r;
}

/// `resolve_client_key(peer, xff_header, TrustedProxyConfig)`: the string-header form.
[[nodiscard]] inline Result resolve_client_key(std::string_view peer, std::string_view xff_header,
                                               const TrustedProxyConfig& cfg) {
    return resolve_client_key_with(peer, cfg, [&] { return std::string(xff_header); });
}

} // namespace yuzu::server::client_key
