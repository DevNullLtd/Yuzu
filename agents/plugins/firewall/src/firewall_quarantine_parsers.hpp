#pragma once

/**
 * firewall_quarantine_parsers.hpp -- the pure core of the firewall plugin's
 * device-containment actions (`quarantine`, `release`, `quarantine_status`,
 * `quarantine_allow`).
 *
 * WHAT LIVES HERE. Everything that decides something, on every OS, with no OS
 * header: the exception grammar, the allow set, the ruleset/argv text for each
 * OS leg, the verify-after-apply decision, the phased state record, the TTL
 * rules, the resolver parser, and the drivers (apply_and_verify / update /
 * release / recover_at_init / report_status) that sequence them. The OS seam
 * is small and injected: a command Runner, a TcpProbe, a Stage (writes a
 * ruleset file), a StateStore and a Leg (what one OS mechanism can do). A unit
 * test never spawns a process, opens a socket or touches a file; it feeds
 * fixtures through fakes and drives every decision path, including a crash
 * between any two runner calls.
 *
 * THIS FILE IS THE PRIVILEGE BOUNDARY. On Linux the agent is granted no
 * iptables, ip6tables or file-taking nft command: it may run only the
 * root-owned helper (kFwHelperPath), whose iptables grammar is
 * iptables_helper_argv and whose `nft load <staged file>` action checks every
 * line of the staged file against the text nft_ruleset_text emits and gives nft
 * a ruleset it rebuilt itself; the helper enforces both itself. (`nft delete
 * table` and `nft list table` are fixed commands, granted as they are.) On
 * macOS the agent is granted no file-taking pfctl command either: the anchor
 * load goes through the same helper (kFwHelperPathMacos), whose `pf load
 * <staged file>` action checks every line against the text pf_anchor_ruleset
 * emits and gives pfctl a ruleset it rebuilt itself. The enable reference is
 * released with `pfctl -X <token>`, which sudoers pins to 1 to 24 digits with one
 * bracket class per digit; the other pfctl lines are fixed commands, granted as
 * they are. An agent that runs as root has no grant to bound and runs the
 * tools directly (ToolAccess::direct). What confines the privileged call is the
 * helper's grammar and, before it, that every token reaching an argv or a
 * ruleset line is built here from a
 * typed, validated value and then re-checked against a strict charset
 * (is_safe_token: no whitespace, `;`, quote, `$`, backtick, `|`, `&`, `#`, `\` or
 * newline; is_safe_ruleset_line adds only space, braces, `,`, the `;` between nft
 * chain properties and one fixed TCP-flags clause, nothing else). Operator text
 * is never interpolated: an address is parsed to bytes and re-formatted, a port
 * is a bounded integer, a protocol and a direction are enums. Do not add a code
 * path that puts a caller-supplied string into an argv or a ruleset.
 *
 * Header-only and windows.h-free so the same file compiles under MSVC, gcc and
 * clang and is unit-tested on every host (test_firewall_quarantine_parsers.cpp).
 */

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <yuzu/agent/server_address_parsers.hpp>

namespace yuzu::firewall::quarantine {

// ── Names and limits ────────────────────────────────────────────────────────

inline constexpr std::string_view kStateKey = "quarantine.state";
inline constexpr std::string_view kWinPriorPolicyKey = "win.prior_firewall_policy";
inline constexpr std::string_view kWinDisabledRulesKey = "win.disabled_rules";

/// Windows Firewall rule group every rule we create carries; removal is by group.
inline constexpr std::string_view kWinGroup = "Yuzu Firewall Quarantine";
/// Our rule-name prefix. Removal sweeps every rule that starts with it (and every
/// rule in kWinGroup), so nothing else may use it.
inline constexpr std::string_view kWinRulePrefix = "YuzuFirewall_Quarantine_";

inline constexpr std::string_view kNftTable = "yuzu_quarantine";
inline constexpr std::string_view kIptablesChainPrefix = "yuzu-fwq-";
/// pf evaluates the sub-anchors of Apple's `anchor "com.apple/*"` wildcard in
/// name order and a `quick` pass in an earlier one (200.AirDrop,
/// 250.ApplicationFirewall, ...) wins, so ours leads with `000.` to sort first.
inline constexpr std::string_view kPfAnchorParent = "com.apple";
inline constexpr std::string_view kPfAnchorLeaf = "000.yuzu_quarantine";
inline constexpr std::string_view kPfAnchor = "com.apple/000.yuzu_quarantine";

inline constexpr std::string_view kTtlTriggerId = "firewall.quarantine.ttl";
inline constexpr int kTtlPollSeconds = 30; // the trigger engine's floor
/// The agent-local self-check while a record exists: re-reads the leg and re-applies
/// the STORED set when the host stopped enforcing it (see repair()).
inline constexpr std::string_view kRepairTriggerId = "firewall.quarantine.repair";
inline constexpr int kRepairPollSeconds = 60;

inline constexpr std::size_t kMaxResolvers = 8;
inline constexpr std::size_t kMaxExceptions = 64;
inline constexpr std::size_t kMaxControlIps = 32;
inline constexpr std::size_t kMaxExceptionsParamBytes = 8192;
inline constexpr std::size_t kMaxDisabledRules = 20000;
inline constexpr std::int64_t kMinTtlSeconds = 60;
inline constexpr std::int64_t kMaxTtlSeconds = 2'592'000; // 30 days
inline constexpr std::chrono::milliseconds kOperationBudget{60'000};
inline constexpr std::chrono::milliseconds kCallBudget{5'000};
inline constexpr std::chrono::milliseconds kProbeTimeout{2'000};

// ── Token safety ────────────────────────────────────────────────────────────

[[nodiscard]] constexpr bool is_safe_token_char(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           c == '.' || c == ':' || c == '/' || c == '_' || c == '-';
}

/// An argv token or a substituted ruleset token: 1..128 chars of
/// [0-9A-Za-z.:/_-]. No whitespace, `;`, quote, `$`, backtick, `|`, `&`, `#`,
/// `\` or newline can pass.
[[nodiscard]] constexpr bool is_safe_token(std::string_view s) noexcept {
    if (s.empty() || s.size() > 128)
        return false;
    for (char c : s)
        if (!is_safe_token_char(c))
            return false;
    return true;
}

/// The one fixed nft clause that carries operator characters: the stateless reply
/// path's "not a bare SYN" (a peer must not open a NEW connection from its service
/// port). It is a literal, never built from input, and the only place `&`, `|`,
/// `(`, `)`, `!` and `=` are admitted, so no operator text can use them.
///
/// The iptables leg spells the same refusal as two positive `--tcp-flags` rules (no `!`
/// argv token is allowed). Both refuse a bare SYN and admit SYN-ACK, ACK / data and any
/// segment with RST set (so SYN|RST passes on both legs). They differ only on a segment
/// with no ACK, no RST and no SYN (NULL, FIN-only, PSH-only): nft admits it, iptables
/// does not, and no legitimate reply is one. A reader should not take the two spellings
/// for a gap in what a peer can open.
inline constexpr std::string_view kNftReplyFlagsMatch = "tcp flags & (syn|ack) != syn";

/// A whole generated ruleset line: the token charset plus the structural
/// characters our own templates use (space, braces, `;` between nft chain
/// properties, `,` inside a set) and kNftReplyFlagsMatch verbatim. Still no quote,
/// `$`, backtick, `#`, `\`, tab or newline, and `|` / `&` only inside that literal.
[[nodiscard]] constexpr bool is_safe_ruleset_line(std::string_view line) noexcept {
    if (line.size() > 512)
        return false;
    for (std::size_t i = 0; i < line.size();) {
        if (line.substr(i).starts_with(kNftReplyFlagsMatch)) {
            i += kNftReplyFlagsMatch.size();
            continue;
        }
        const char c = line[i++];
        if (is_safe_token_char(c) || c == ' ' || c == '{' || c == '}' || c == ';' || c == ',')
            continue;
        return false;
    }
    return true;
}

/// A staged ruleset file's path, the ONE argv token allowed outside is_safe_token's
/// charset: it is produced by us (a mkstemps name inside the agent's own 0700
/// staging directory `dir`) and passed as a single argv element, never through a
/// shell, so a space in the data directory (macOS `/Library/Application Support/`)
/// is safe. Absolute, directly under `dir`, a plain token-charset file name, no
/// control character anywhere, no `..` component.
[[nodiscard]] constexpr bool is_safe_staged_path(std::string_view path, std::string_view dir) noexcept {
    if (path.size() > 512 || dir.empty() || dir.front() != '/' || dir.back() == '/')
        return false;
    for (const char c : path)
        if (static_cast<unsigned char>(c) < 0x20 || c == 0x7f)
            return false;
    if (dir.find("/../") != std::string_view::npos || dir.ends_with("/.."))
        return false;
    if (path.size() <= dir.size() + 1 || !path.starts_with(dir) || path[dir.size()] != '/')
        return false;
    const auto leaf = path.substr(dir.size() + 1);
    return leaf != "." && leaf != ".." && leaf.find('/') == std::string_view::npos &&
           is_safe_token(leaf);
}

/// Every line of a multi-line ruleset passes is_safe_ruleset_line.
[[nodiscard]] inline bool is_safe_ruleset_text(std::string_view text) noexcept {
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const auto nl = text.find('\n', pos);
        const auto line = text.substr(pos, nl == std::string_view::npos ? nl : nl - pos);
        if (!is_safe_ruleset_line(line))
            return false;
        if (nl == std::string_view::npos)
            break;
        pos = nl + 1;
    }
    return true;
}

[[nodiscard]] inline bool all_tokens_safe(const std::vector<std::string>& argv) noexcept {
    if (argv.empty())
        return false;
    for (const auto& t : argv)
        if (!is_safe_token(t))
            return false;
    return true;
}

namespace detail {

[[nodiscard]] inline std::vector<std::string_view> split(std::string_view s, char sep) {
    std::vector<std::string_view> out;
    std::size_t pos = 0;
    for (;;) {
        const auto next = s.find(sep, pos);
        if (next == std::string_view::npos) {
            out.push_back(s.substr(pos));
            return out;
        }
        out.push_back(s.substr(pos, next - pos));
        pos = next + 1;
    }
}

[[nodiscard]] inline std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

/// Decimal digits only, no sign, no leading space; nullopt on overflow of `max`.
[[nodiscard]] inline std::optional<std::int64_t> parse_uint(std::string_view s,
                                                             std::int64_t max) {
    if (s.empty() || s.size() > 18)
        return std::nullopt;
    // from_chars on an unsigned type takes no sign and no leading space; 18
    // digits cannot overflow 64 bits, so the cast below is exact.
    std::uint64_t v = 0;
    const char* const end = s.data() + s.size();
    const auto [ptr, ec] = std::from_chars(s.data(), end, v);
    if (ec != std::errc{} || ptr != end || static_cast<std::int64_t>(v) > max)
        return std::nullopt;
    return static_cast<std::int64_t>(v);
}

/// A pf reference token: decimal digits only (a full 64-bit value, which does
/// not fit parse_uint's 18-digit bound), between `min` and `max` characters.
[[nodiscard]] inline bool is_digits(std::string_view s, std::size_t min, std::size_t max) noexcept {
    return s.size() >= min && s.size() <= max &&
           s.find_first_not_of("0123456789") == std::string_view::npos;
}

/// Free-text safe for a state value or an output field: control characters,
/// `|` and `=` flattened, bounded.
[[nodiscard]] inline std::string sanitize_text(std::string_view s, std::size_t max = 120) {
    std::string out;
    out.reserve(std::min(s.size(), max));
    for (char c : s) {
        if (out.size() >= max)
            break;
        const auto u = static_cast<unsigned char>(c);
        out += (u < 0x20 || u == 0x7f || c == '|' || c == '=') ? '_' : c;
    }
    return out;
}

} // namespace detail

// ── IP addresses ────────────────────────────────────────────────────────────

struct IpAddr {
    bool v6 = false;
    std::array<std::uint8_t, 16> b{}; // an IPv4 address uses b[0..3]
    friend bool operator==(const IpAddr&, const IpAddr&) = default;
};

[[nodiscard]] inline std::optional<IpAddr> parse_ipv4(std::string_view s) {
    IpAddr a;
    std::size_t pos = 0;
    for (int i = 0; i < 4; ++i) {
        const std::size_t start = pos;
        unsigned v = 0;
        while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
            v = v * 10 + static_cast<unsigned>(s[pos] - '0');
            ++pos;
            if (pos - start > 3)
                return std::nullopt;
        }
        if (pos == start || v > 255)
            return std::nullopt;
        if (pos - start > 1 && s[start] == '0')
            return std::nullopt; // no leading zeros: octal ambiguity across tools
        a.b[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(v);
        if (i < 3) {
            if (pos >= s.size() || s[pos] != '.')
                return std::nullopt;
            ++pos;
        }
    }
    if (pos != s.size())
        return std::nullopt;
    return a;
}

namespace detail {

[[nodiscard]] inline bool parse_v6_groups(std::string_view part, bool allow_v4_tail,
                                          std::vector<std::uint16_t>& out) {
    if (part.empty())
        return true;
    std::size_t pos = 0;
    for (;;) {
        const auto next = part.find(':', pos);
        const bool last = next == std::string_view::npos;
        const auto g = part.substr(pos, last ? std::string_view::npos : next - pos);
        if (g.empty())
            return false;
        if (last && allow_v4_tail && g.find('.') != std::string_view::npos) {
            const auto v4 = parse_ipv4(g);
            if (!v4)
                return false;
            out.push_back(static_cast<std::uint16_t>((v4->b[0] << 8) | v4->b[1]));
            out.push_back(static_cast<std::uint16_t>((v4->b[2] << 8) | v4->b[3]));
        } else {
            if (g.size() > 4)
                return false;
            unsigned v = 0;
            const char* const gend = g.data() + g.size();
            const auto [gp, gec] = std::from_chars(g.data(), gend, v, 16);
            if (gec != std::errc{} || gp != gend)
                return false;
            out.push_back(static_cast<std::uint16_t>(v));
        }
        if (last)
            return true;
        pos = next + 1;
    }
}

} // namespace detail

[[nodiscard]] inline std::optional<IpAddr> parse_ipv6(std::string_view s) {
    if (s.size() < 2 || s.size() > 45)
        return std::nullopt;
    const auto dc = s.find("::");
    std::vector<std::uint16_t> head, tail;
    if (dc != std::string_view::npos) {
        if (s.find("::", dc + 1) != std::string_view::npos)
            return std::nullopt; // ":::" or a second "::"
        if (!detail::parse_v6_groups(s.substr(0, dc), false, head) ||
            !detail::parse_v6_groups(s.substr(dc + 2), true, tail))
            return std::nullopt;
        if (head.size() + tail.size() > 7)
            return std::nullopt;
    } else {
        if (!detail::parse_v6_groups(s, true, head) || head.size() != 8)
            return std::nullopt;
    }
    std::array<std::uint16_t, 8> g{};
    for (std::size_t i = 0; i < head.size(); ++i)
        g[i] = head[i];
    for (std::size_t i = 0; i < tail.size(); ++i)
        g[8 - tail.size() + i] = tail[i];
    IpAddr a;
    a.v6 = true;
    for (std::size_t i = 0; i < 8; ++i) {
        a.b[2 * i] = static_cast<std::uint8_t>(g[i] >> 8);
        a.b[2 * i + 1] = static_cast<std::uint8_t>(g[i] & 0xff);
    }
    return a;
}

/// A bare literal: IPv4 dotted-decimal or IPv6 (no brackets, no zone, no port).
[[nodiscard]] inline std::optional<IpAddr> parse_ip(std::string_view s) {
    return s.find(':') != std::string_view::npos ? parse_ipv6(s) : parse_ipv4(s);
}

[[nodiscard]] inline std::string format_ip(const IpAddr& a) {
    if (!a.v6)
        return std::format("{}.{}.{}.{}", a.b[0], a.b[1], a.b[2], a.b[3]);
    std::array<std::uint16_t, 8> g{};
    for (std::size_t i = 0; i < 8; ++i)
        g[i] = static_cast<std::uint16_t>((a.b[2 * i] << 8) | a.b[2 * i + 1]);
    // RFC 5952: compress the longest run (>= 2) of zero groups, first on a tie.
    int best_start = -1, best_len = 0;
    for (int i = 0; i < 8;) {
        if (g[static_cast<std::size_t>(i)] != 0) {
            ++i;
            continue;
        }
        int j = i;
        while (j < 8 && g[static_cast<std::size_t>(j)] == 0)
            ++j;
        if (j - i > best_len) {
            best_start = i;
            best_len = j - i;
        }
        i = j;
    }
    if (best_len < 2)
        best_start = -1;
    std::string out;
    for (int i = 0; i < 8; ++i) {
        if (i == best_start) {
            out += "::";
            i += best_len - 1;
            continue;
        }
        if (!out.empty() && out.back() != ':')
            out += ':';
        out += std::format("{:x}", g[static_cast<std::size_t>(i)]);
    }
    return out;
}

[[nodiscard]] inline bool is_loopback(const IpAddr& a) noexcept {
    if (!a.v6)
        return a.b[0] == 127;
    for (std::size_t i = 0; i < 15; ++i)
        if (a.b[i] != 0)
            return false;
    return a.b[15] == 1;
}

/// Zero the host bits so `10.0.0.1/8` and `10.0.0.0/8` are one entry.
[[nodiscard]] inline IpAddr mask_to_prefix(IpAddr a, int prefix) noexcept {
    const int bits = a.v6 ? 128 : 32;
    if (prefix < 0 || prefix >= bits)
        return a;
    for (int i = 0; i < bits / 8; ++i) {
        const int lo = i * 8;
        auto& byte = a.b[static_cast<std::size_t>(i)];
        if (prefix <= lo)
            byte = 0;
        else if (prefix < lo + 8)
            byte = static_cast<std::uint8_t>(byte & (0xff << (8 - (prefix - lo))));
    }
    return a;
}

// ── Exception grammar ───────────────────────────────────────────────────────

enum class Proto : std::uint8_t { tcp, udp, both };
enum class Dir : std::uint8_t { in, out };

/// One operator exception, or one control-channel / resolver entry. `port` is
/// the SERVICE port: the remote port for an outbound entry, the local port for
/// an inbound one. 0 means any port.
struct Endpoint {
    IpAddr ip;
    int prefix = -1; // -1: a single host; otherwise the CIDR length
    int port = 0;
    Proto proto = Proto::both;
    Dir dir = Dir::out;
    friend bool operator==(const Endpoint&, const Endpoint&) = default;
};

[[nodiscard]] inline std::string addr_text(const Endpoint& e) {
    auto s = format_ip(e.ip);
    if (e.prefix >= 0)
        s += std::format("/{}", e.prefix);
    return s;
}

/// The round-trip form parse_exception accepts: always explicit direction,
/// protocol only when it is not the default, v6 always bracketed.
[[nodiscard]] inline std::string canonical(const Endpoint& e) {
    std::string s;
    if (e.ip.v6)
        s = "[" + format_ip(e.ip) + "]";
    else
        s = format_ip(e.ip);
    if (e.prefix >= 0)
        s += std::format("/{}", e.prefix);
    if (e.port > 0)
        s += std::format(":{}", e.port);
    if (e.proto == Proto::tcp)
        s += "/tcp";
    else if (e.proto == Proto::udp)
        s += "/udp";
    s += e.dir == Dir::in ? "/in" : "/out";
    return s;
}

/// `addr[/prefix][:port][/tcp|udp][/in|out]`. A v6 address with a port must be
/// bracketed (`[2001:db8::1]:22/tcp/in`); a numeric segment after the address
/// is the prefix and may carry the port (`10.0.0.0/8:443`); an alphabetic
/// segment is a protocol or a direction. Defaults: both protocols, outbound,
/// any port. Host bits under a prefix are zeroed.
[[nodiscard]] inline std::expected<Endpoint, std::string> parse_exception(std::string_view text) {
    using unex = std::unexpected<std::string>;
    if (text.empty())
        return unex("empty");
    if (text.size() > 96)
        return unex("too_long");
    for (char c : text)
        if (!is_safe_token_char(c) && c != '[' && c != ']')
            return unex("unsafe_token");

    const auto seg = detail::split(text, '/');
    Endpoint e;
    bool have_port = false, have_proto = false, have_dir = false, have_prefix = false;
    std::optional<std::string_view> port_text;

    const auto s0 = seg[0];
    std::string_view addr_part;
    bool bracketed = false;
    if (!s0.empty() && s0.front() == '[') {
        const auto close = s0.find(']');
        if (close == std::string_view::npos)
            return unex("bad_addr");
        addr_part = s0.substr(1, close - 1);
        const auto rest = s0.substr(close + 1);
        if (!rest.empty()) {
            if (rest.front() != ':')
                return unex("bad_addr");
            port_text = rest.substr(1);
        }
        bracketed = true;
    } else {
        const auto colons = static_cast<std::size_t>(std::count(s0.begin(), s0.end(), ':'));
        if (colons >= 2) {
            addr_part = s0; // unbracketed v6: no port
        } else if (colons == 1) {
            const auto c = s0.find(':');
            addr_part = s0.substr(0, c);
            port_text = s0.substr(c + 1);
        } else {
            addr_part = s0;
        }
    }
    const auto ip = bracketed ? parse_ipv6(addr_part) : parse_ip(addr_part);
    if (!ip)
        return unex("bad_addr");
    e.ip = *ip;

    auto take_port = [&](std::string_view p) -> std::optional<std::string> {
        if (have_port)
            return "duplicate_port";
        const auto v = detail::parse_uint(p, 65535);
        if (!v || *v < 1)
            return "bad_port";
        e.port = static_cast<int>(*v);
        have_port = true;
        return std::nullopt;
    };
    if (port_text)
        if (auto err = take_port(*port_text))
            return unex(*err);

    for (std::size_t i = 1; i < seg.size(); ++i) {
        const auto s = seg[i];
        if (s.empty())
            return unex("bad_field");
        if (s.front() >= '0' && s.front() <= '9') {
            if (i != 1 || have_prefix)
                return unex("bad_prefix");
            std::string_view prefix_text = s;
            if (const auto c = s.find(':'); c != std::string_view::npos) {
                prefix_text = s.substr(0, c);
                if (auto err = take_port(s.substr(c + 1)))
                    return unex(*err);
            }
            const auto p = detail::parse_uint(prefix_text, e.ip.v6 ? 128 : 32);
            if (!p)
                return unex("bad_prefix");
            e.prefix = static_cast<int>(*p);
            have_prefix = true;
        } else if (s == "tcp" || s == "udp") {
            if (have_proto)
                return unex("duplicate_proto");
            e.proto = s == "tcp" ? Proto::tcp : Proto::udp;
            have_proto = true;
        } else if (s == "in" || s == "out") {
            if (have_dir)
                return unex("duplicate_dir");
            e.dir = s == "in" ? Dir::in : Dir::out;
            have_dir = true;
        } else {
            return unex("bad_field");
        }
    }
    if (e.prefix >= 0)
        e.ip = mask_to_prefix(e.ip, e.prefix);
    return e;
}

/// A comma-separated exception list (the `exceptions` action parameter).
[[nodiscard]] inline std::expected<std::vector<Endpoint>, std::string>
parse_exceptions_csv(std::string_view csv) {
    std::vector<Endpoint> out;
    if (csv.empty())
        return out;
    if (csv.size() > kMaxExceptionsParamBytes)
        return std::unexpected("exceptions_too_long");
    for (const auto item : detail::split(csv, ',')) {
        if (item.empty())
            return std::unexpected("empty_entry");
        auto e = parse_exception(item);
        if (!e)
            return std::unexpected(e.error());
        if (std::find(out.begin(), out.end(), *e) == out.end())
            out.push_back(*e);
        if (out.size() > kMaxExceptions)
            return std::unexpected("too_many_exceptions");
    }
    return out;
}

// ── Allow set ───────────────────────────────────────────────────────────────

struct AllowSet {
    std::vector<Endpoint> control; // tcp, out, port = the control-channel port
    std::vector<IpAddr> resolvers; // DNS (53) outbound
    std::vector<Endpoint> exceptions; // operator exceptions, cumulative
    std::vector<std::string> notes; // build diagnostics; never serialized or compared

    friend bool operator==(const AllowSet& a, const AllowSet& b) {
        return a.control == b.control && a.resolvers == b.resolvers &&
               a.exceptions == b.exceptions;
    }
};

/// Add operator exceptions; the cap is cumulative across every add.
[[nodiscard]] inline std::expected<AllowSet, std::string>
add_exceptions(AllowSet set, const std::vector<Endpoint>& add) {
    for (const auto& e : add)
        if (std::find(set.exceptions.begin(), set.exceptions.end(), e) == set.exceptions.end())
            set.exceptions.push_back(e);
    if (set.exceptions.size() > kMaxExceptions)
        return std::unexpected("exception_cap_exceeded");
    return set;
}

/// The port of a `host:port` / `[v6]:port` control target; nullopt when absent
/// or malformed. (A bracket-less v6 literal carries no unambiguous port.)
[[nodiscard]] inline std::optional<int> extract_server_port(std::string_view target) {
    std::string_view port_text;
    if (target.empty())
        return std::nullopt;
    if (target.front() == '[') {
        const auto close = target.find(']');
        if (close == std::string_view::npos || close + 1 >= target.size() ||
            target[close + 1] != ':')
            return std::nullopt;
        port_text = target.substr(close + 2);
    } else {
        const auto last = target.rfind(':');
        if (last == std::string_view::npos)
            return std::nullopt;
        if (target.substr(0, last).find(':') != std::string_view::npos)
            return std::nullopt;
        port_text = target.substr(last + 1);
    }
    const auto v = detail::parse_uint(port_text, 65535);
    if (!v || *v < 1)
        return std::nullopt;
    return static_cast<int>(*v);
}

/// The control endpoint of a live peer literal (`ip:port` / `[v6]:port`) -- what
/// agents/core publishes as `agent.server_peer` (grpc_peer_literal of the stream the
/// server actually answered on). The plugin never resolves a name: only an address
/// literal that parses is an endpoint, and nothing else reaches the allow set.
[[nodiscard]] inline std::optional<Endpoint> parse_live_peer(std::string_view literal) {
    if (literal.empty())
        return std::nullopt;
    const auto port = extract_server_port(literal);
    const auto host = yuzu::agent::extract_server_host(literal);
    if (!port || host.empty())
        return std::nullopt;
    const auto ip = parse_ip(host);
    if (!ip)
        return std::nullopt;
    Endpoint e;
    e.ip = *ip;
    e.port = *port;
    e.proto = Proto::tcp;
    e.dir = Dir::out;
    return e;
}

/// Put the live peer at the FRONT of a control set (deduplicated against what is
/// listed): the verification proves that endpoint, and the set must admit it. The one
/// place the front-of-set rule lives, shared by the allow-set builder and a repair.
inline void lead_with_live_peer(std::vector<Endpoint>& control, const Endpoint& live) {
    if (const auto at = std::find(control.begin(), control.end(), live); at != control.end())
        std::rotate(control.begin(), at, at + 1);
    else
        control.insert(control.begin(), live);
}

/// `control_live_peer=<ip:port>` / `[v6]:port`.
[[nodiscard]] inline std::string live_peer_note(const Endpoint& live) {
    return std::format("control_live_peer={}{}:{}", live.ip.v6 ? "[" : "",
                       format_ip(live.ip) + (live.ip.v6 ? "]" : ""), live.port);
}

/// loopback + control endpoints + DHCP + DNS resolvers + ICMPv6 ND are the
/// mandatory part (emitted by flatten()); this builds the variable part.
/// `control_ips_csv` is the agent's startup-resolved `agent.server_address_
/// resolved`; a literal host in `server_address` is added when the resolved list
/// does not already carry it. `live_peer` is agents/core's `agent.server_peer`, the
/// address the control channel really uses NOW (a server that moved since start): it
/// leads the control set (deduplicated against the start-resolved entries; note
/// `control_live_peer=<ip:port>`), and one that does not parse is dropped with
/// `live_peer_invalid=1`. The host being contained still never chooses what survives
/// (#3429 round 4): the start-resolved set was fixed at agent start and the live peer
/// is the authenticated stream's address published by agents/core, never a name this
/// plugin or the host resolves. An empty control set is refused: an allow set that
/// cannot reach the server would strand the host.
[[nodiscard]] inline std::expected<AllowSet, std::string>
build_allow_set(std::string_view control_ips_csv, std::string_view server_address,
                const std::vector<std::string>& resolver_literals,
                const std::vector<Endpoint>& exceptions, std::string_view live_peer = {}) {
    AllowSet set;
    const auto port = extract_server_port(server_address);
    if (!port)
        return std::unexpected("control_port_missing");

    int invalid = 0;
    auto add_control = [&](const IpAddr& ip) {
        Endpoint e;
        e.ip = ip;
        e.port = *port;
        e.proto = Proto::tcp;
        e.dir = Dir::out;
        if (std::find(set.control.begin(), set.control.end(), e) == set.control.end())
            set.control.push_back(e);
    };
    for (const auto item : detail::split(control_ips_csv, ',')) {
        const auto t = detail::trim(item);
        if (t.empty())
            continue;
        if (const auto ip = parse_ip(t))
            add_control(*ip);
        else
            ++invalid;
    }
    if (const auto host = yuzu::agent::extract_server_host(server_address); !host.empty())
        if (const auto ip = parse_ip(host))
            add_control(*ip);
    if (invalid > 0)
        set.notes.push_back(std::format("control_ips_invalid={}", invalid));
    if (!live_peer.empty()) {
        if (const auto live = parse_live_peer(live_peer)) {
            lead_with_live_peer(set.control, *live);
            set.notes.push_back(live_peer_note(*live));
        } else {
            set.notes.emplace_back("live_peer_invalid=1");
        }
    }
    if (set.control.empty())
        return std::unexpected("control_set_empty");
    if (set.control.size() > kMaxControlIps)
        return std::unexpected("control_set_too_large");

    int resolver_invalid = 0;
    int resolver_dropped = 0;
    for (const auto& lit : resolver_literals) {
        const auto ip = parse_ip(detail::trim(lit));
        if (!ip) {
            ++resolver_invalid;
            continue;
        }
        if (std::find(set.resolvers.begin(), set.resolvers.end(), *ip) != set.resolvers.end())
            continue;
        if (set.resolvers.size() >= kMaxResolvers) {
            ++resolver_dropped;
            continue;
        }
        set.resolvers.push_back(*ip);
    }
    if (resolver_dropped > 0)
        set.notes.push_back(std::format("resolvers_dropped={}", resolver_dropped));
    if (resolver_invalid > 0)
        set.notes.push_back(std::format("resolvers_invalid={}", resolver_invalid));

    return add_exceptions(std::move(set), exceptions);
}

// ── Self-host refusal ───────────────────────────────────────────────────────

namespace detail {

/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) as the plain IPv4 it stands for, so a
/// control address and an interface address compare equal whichever form either
/// side was written in. Anything else is returned unchanged.
[[nodiscard]] inline IpAddr unmap_v4(const IpAddr& a) noexcept {
    if (!a.v6)
        return a;
    for (std::size_t i = 0; i < 10; ++i)
        if (a.b[i] != 0)
            return a;
    if (a.b[10] != 0xff || a.b[11] != 0xff)
        return a;
    IpAddr v4;
    for (std::size_t i = 0; i < 4; ++i)
        v4.b[i] = a.b[12 + i];
    return v4;
}

/// 0.0.0.0 or ::. A control endpoint that is unspecified names no other host, so it can
/// only ever be reached on this one.
[[nodiscard]] inline bool is_unspecified(const IpAddr& a) noexcept {
    const std::size_t n = a.v6 ? 16 : 4;
    for (std::size_t i = 0; i < n; ++i)
        if (a.b[i] != 0)
            return false;
    return true;
}

} // namespace detail

/// Why this host must not be contained, or nullopt when it may be: the plugin answers
/// `refused|<reason>` before it builds a leg. A containment that cuts the host off from
/// the server it is meant to reach is refused, because its own control endpoint would
/// have to ride the same allow set that is meant to cut the host off, and the server
/// would then be unable to release it. `control` is the allow set's control endpoints
/// and `own_literals` every address the host answers to (loopback and link-local
/// included), or nullopt when the enumeration failed. Order:
///   1. a control address that is loopback or unspecified (v4, v6, v4-mapped):
///      `self_host`, without consulting the enumeration;
///   2. an enumeration that is nullopt, or in which no entry parses: `own_addresses_
///      unreadable` -- unknown is not "not this host", so it fails closed;
///   3. a control address equal to an own address (v4-mapped normalised): `self_host`.
/// Port, protocol and direction play no part; an own entry that does not parse is
/// skipped. Addresses only: a server reached at a bridge address of a container or VM on
/// the same host is not an own address (documented limit, no heuristic).
[[nodiscard]] inline std::optional<std::string_view>
self_host_refusal(const std::vector<Endpoint>& control,
                  const std::optional<std::vector<std::string>>& own_literals) {
    for (const auto& c : control) {
        const auto ip = detail::unmap_v4(c.ip);
        if (is_loopback(ip) || detail::is_unspecified(ip))
            return "self_host";
    }
    std::vector<IpAddr> own;
    if (own_literals)
        for (const auto& lit : *own_literals)
            if (const auto ip = parse_ip(detail::trim(lit)))
                own.push_back(detail::unmap_v4(*ip));
    if (own.empty())
        return "own_addresses_unreadable";
    for (const auto& c : control) {
        const auto ip = detail::unmap_v4(c.ip);
        if (std::find(own.begin(), own.end(), ip) != own.end())
            return "self_host";
    }
    return std::nullopt;
}

/// True when `e` names an allowance the quarantine cannot work without:
/// loopback, a control-channel endpoint, a DNS resolver on 53, or DHCP
/// (udp 67/68). ICMPv6 neighbour discovery is also mandatory but cannot be
/// named by the grammar (it has no ICMP form), so it needs no entry here.
[[nodiscard]] inline bool is_mandatory(const AllowSet& set, const Endpoint& e) {
    if (is_loopback(e.ip))
        return true;
    if (e.proto == Proto::udp && (e.port == 67 || e.port == 68))
        return true;
    for (const auto& c : set.control)
        if (e.dir == Dir::out && e.proto != Proto::udp && e.ip == c.ip && e.prefix < 0 &&
            e.port == c.port)
            return true;
    for (const auto& r : set.resolvers)
        if (e.dir == Dir::out && e.ip == r && e.prefix < 0 && e.port == 53)
            return true;
    return false;
}

struct RemoveResult {
    AllowSet set;
    int removed = 0;
};

/// Remove operator exceptions. A mandatory allowance is refused, never removed;
/// an entry that is not present is a no-op (counted by `removed`).
[[nodiscard]] inline std::expected<RemoveResult, std::string>
remove_exceptions(AllowSet set, const std::vector<Endpoint>& remove) {
    RemoveResult r;
    for (const auto& e : remove) {
        if (is_mandatory(set, e))
            return std::unexpected("mandatory_allowance");
        const auto it = std::find(set.exceptions.begin(), set.exceptions.end(), e);
        if (it != set.exceptions.end()) {
            set.exceptions.erase(it);
            ++r.removed;
        }
    }
    r.set = std::move(set);
    return r;
}

// ── The flattened rule list every OS leg renders ────────────────────────────

enum class RuleKind : std::uint8_t { loopback, control, dhcp, dns, nd, exception };

/// One allowance in OS-neutral form. `dir` is the direction of the REQUEST (we
/// initiate for `out`, the peer initiates for `in`); `svc_port` is the service
/// port (remote for out, local for in); `local_port` pins the other end (DHCP's
/// client port). Each leg adds the stateless reply path itself where its
/// firewall is not stateful.
struct FlatRule {
    RuleKind kind{};
    Dir dir = Dir::out;
    Proto l4 = Proto::tcp; // tcp or udp only, never `both`
    bool v6 = false;
    bool any_addr = false;
    IpAddr ip;
    int prefix = -1;
    int svc_port = 0;
    int local_port = 0;
};

[[nodiscard]] inline std::vector<FlatRule> flatten(const AllowSet& set) {
    std::vector<FlatRule> out;
    {
        FlatRule r;
        r.kind = RuleKind::loopback;
        out.push_back(r);
    }
    for (const auto& c : set.control) {
        FlatRule r;
        r.kind = RuleKind::control;
        r.dir = Dir::out;
        r.l4 = Proto::tcp;
        r.v6 = c.ip.v6;
        r.ip = c.ip;
        r.svc_port = c.port;
        out.push_back(r);
    }
    {
        FlatRule r;
        r.kind = RuleKind::dhcp;
        r.dir = Dir::out;
        r.l4 = Proto::udp;
        r.any_addr = true;
        r.svc_port = 67;
        r.local_port = 68;
        out.push_back(r);
    }
    for (const auto& ip : set.resolvers) {
        for (const auto l4 : {Proto::udp, Proto::tcp}) {
            FlatRule r;
            r.kind = RuleKind::dns;
            r.dir = Dir::out;
            r.l4 = l4;
            r.v6 = ip.v6;
            r.ip = ip;
            r.svc_port = 53;
            out.push_back(r);
        }
    }
    {
        FlatRule r;
        r.kind = RuleKind::nd;
        r.v6 = true;
        r.any_addr = true;
        out.push_back(r);
    }
    for (const auto& e : set.exceptions) {
        const std::array<Proto, 2> both{Proto::tcp, Proto::udp};
        for (const auto l4 : both) {
            if (e.proto != Proto::both && e.proto != l4)
                continue;
            FlatRule r;
            r.kind = RuleKind::exception;
            r.dir = e.dir;
            r.l4 = l4;
            r.v6 = e.ip.v6;
            r.ip = e.ip;
            r.prefix = e.prefix;
            r.svc_port = e.port;
            out.push_back(r);
        }
    }
    return out;
}

[[nodiscard]] inline std::string_view l4_name(Proto p) noexcept {
    return p == Proto::udp ? "udp" : "tcp";
}

[[nodiscard]] inline std::string rule_addr_text(const FlatRule& r) {
    auto s = format_ip(r.ip);
    if (r.prefix >= 0)
        s += std::format("/{}", r.prefix);
    return s;
}

// ── Verify-after-apply ──────────────────────────────────────────────────────

/// A TCP connect ends one of three ways. `refused` (an RST) is positive proof
/// the packet reached the host, so for the "is the block working" question it
/// reads like `connected`, never like `timeout`.
enum class ProbeOutcome : std::uint8_t { connected, refused, timeout };

enum class VerifyOutcome : std::uint8_t {
    verified,
    unproven,
    control_unreachable,
    probe_still_reachable,
    probe_unreachable_before_apply,
};

enum class VerifyMode : std::uint8_t { initial, update, reapply };
enum class VerifyAction : std::uint8_t { keep, rollback_to_absence, revert_to_previous, refuse };

[[nodiscard]] constexpr std::string_view to_string(ProbeOutcome o) noexcept {
    switch (o) {
    case ProbeOutcome::connected:
        return "connected";
    case ProbeOutcome::refused:
        return "refused";
    case ProbeOutcome::timeout:
        return "timeout";
    }
    return "timeout";
}

[[nodiscard]] constexpr std::string_view to_string(VerifyOutcome o) noexcept {
    switch (o) {
    case VerifyOutcome::verified:
        return "verified";
    case VerifyOutcome::unproven:
        return "unproven";
    case VerifyOutcome::control_unreachable:
        return "control_unreachable";
    case VerifyOutcome::probe_still_reachable:
        return "probe_still_reachable";
    case VerifyOutcome::probe_unreachable_before_apply:
        return "probe_unreachable_before_apply";
    }
    return "unproven";
}

/// `before` / `after` are the server-supplied probe target's outcome before the
/// mutation and after it; both nullopt when no target was configured.
[[nodiscard]] constexpr VerifyOutcome decide_verify(bool control_ok,
                                                    std::optional<ProbeOutcome> before,
                                                    std::optional<ProbeOutcome> after) noexcept {
    if (!control_ok)
        return VerifyOutcome::control_unreachable;
    if (!before || !after)
        return VerifyOutcome::unproven;
    if (*before == ProbeOutcome::timeout)
        return VerifyOutcome::probe_unreachable_before_apply;
    return *after == ProbeOutcome::timeout ? VerifyOutcome::verified
                                           : VerifyOutcome::probe_still_reachable;
}

/// What to do about a verify result, by operation. Rollback-to-absence exists
/// only for an INITIAL apply; an update reverts to the previous generation,
/// never to absence; a boot-time re-apply NEVER undoes
/// anything on an unreachable server (never auto-release on lost contact).
[[nodiscard]] constexpr VerifyAction verify_action(VerifyOutcome o, VerifyMode mode) noexcept {
    switch (o) {
    case VerifyOutcome::verified:
    case VerifyOutcome::unproven:
        return VerifyAction::keep;
    case VerifyOutcome::probe_unreachable_before_apply:
        return mode == VerifyMode::initial ? VerifyAction::refuse : VerifyAction::keep;
    case VerifyOutcome::control_unreachable:
    case VerifyOutcome::probe_still_reachable:
        if (mode == VerifyMode::initial)
            return VerifyAction::rollback_to_absence;
        return mode == VerifyMode::update ? VerifyAction::revert_to_previous
                                          : VerifyAction::keep;
    }
    return VerifyAction::keep;
}

/// `verify|control=<ok|fail>|probe=<blocked|reachable|refused|unproven>`.
[[nodiscard]] constexpr std::string_view probe_word(std::optional<ProbeOutcome> before,
                                                    std::optional<ProbeOutcome> after) noexcept {
    if (before && after && *before != ProbeOutcome::timeout)
        return *after == ProbeOutcome::timeout     ? "blocked"
               : *after == ProbeOutcome::connected ? "reachable"
                                                   : "refused";
    return "unproven";
}

[[nodiscard]] inline std::string verify_row(bool control_ok, std::optional<ProbeOutcome> before,
                                            std::optional<ProbeOutcome> after) {
    return std::format("verify|control={}|probe={}", control_ok ? "ok" : "fail",
                       probe_word(before, after));
}

// ── Probe target ────────────────────────────────────────────────────────────

struct ProbeTarget {
    IpAddr ip;
    int port = 0;
    [[nodiscard]] std::string text() const {
        return ip.v6 ? std::format("[{}]:{}", format_ip(ip), port)
                     : std::format("{}:{}", format_ip(ip), port);
    }
};

/// `ip:port` or `[v6]:port`, an IP LITERAL only: a hostname would be resolved
/// by the host being contained (the #3429 trust problem). Loopback is refused
/// because a loopback target is never blocked, so it could never verify.
[[nodiscard]] inline std::expected<ProbeTarget, std::string>
parse_probe_target(std::string_view text) {
    if (text.empty() || text.size() > 64)
        return std::unexpected("probe_target_not_literal");
    const auto port = extract_server_port(text);
    if (!port)
        return std::unexpected("probe_target_bad_port");
    const auto host = yuzu::agent::extract_server_host(text);
    const auto ip = parse_ip(host);
    if (!ip)
        return std::unexpected("probe_target_not_literal");
    if (is_loopback(*ip))
        return std::unexpected("probe_target_loopback");
    return ProbeTarget{*ip, *port};
}

/// Does an operator exception already admit the probe target (outbound, TCP, the
/// target's address and port)? Then the block could never be proven and the apply
/// would only verify `probe_still_reachable` and roll back (an update would revert,
/// flushing pf states twice): refused up front, before any mutation.
[[nodiscard]] inline bool exception_covers_probe_target(const AllowSet& set, const ProbeTarget& t) {
    for (const auto& e : set.exceptions) {
        if (e.dir != Dir::out || e.proto == Proto::udp || e.ip.v6 != t.ip.v6)
            continue;
        if (e.port != 0 && e.port != t.port)
            continue;
        if (mask_to_prefix(t.ip, e.prefix) == mask_to_prefix(e.ip, e.prefix))
            return true;
    }
    return false;
}

// ── TTL ─────────────────────────────────────────────────────────────────────

[[nodiscard]] constexpr bool validate_ttl(std::int64_t seconds) noexcept {
    return seconds >= kMinTtlSeconds && seconds <= kMaxTtlSeconds;
}

/// The `ttl_seconds` parameter: empty means off (0); otherwise digits within
/// [kMinTtlSeconds, kMaxTtlSeconds].
[[nodiscard]] inline std::expected<std::int64_t, std::string> parse_ttl_param(std::string_view s) {
    if (s.empty())
        return std::int64_t{0};
    const auto v = detail::parse_uint(s, kMaxTtlSeconds + 1);
    if (!v || !validate_ttl(*v))
        return std::unexpected("ttl_out_of_bounds");
    return *v;
}

// ── State record ────────────────────────────────────────────────────────────

enum class Phase : std::uint8_t { applying, active, releasing };
enum class BackendKind : std::uint8_t { none, nft, iptables, windows, pf };

[[nodiscard]] constexpr std::string_view to_string(Phase p) noexcept {
    switch (p) {
    case Phase::applying:
        return "applying";
    case Phase::active:
        return "active";
    case Phase::releasing:
        return "releasing";
    }
    return "applying";
}

[[nodiscard]] constexpr std::string_view to_string(BackendKind b) noexcept {
    switch (b) {
    case BackendKind::none:
        return "none";
    case BackendKind::nft:
        return "nft";
    case BackendKind::iptables:
        return "iptables";
    case BackendKind::windows:
        return "windows";
    case BackendKind::pf:
        return "pf";
    }
    return "none";
}

/// OS-specific facts the record carries between calls.
struct OsPayload {
    std::string pf_token;        // macOS: the `pfctl -E` reference token
    std::string boot_time;       // macOS: kern.boottime the token belongs to
    std::uint32_t ipt_gen = 0;   // iptables: the live chain generation
    bool ipt_v6 = false;         // iptables: ip6tables was in the apply (stack present/unknown)
    std::uint32_t rules_not_disabled = 0; // Windows: enabled rules the policy store refused to disable
    std::uint32_t stale_rules_left = 0;   // Windows: a previous generation's rules that would not delete
    bool state_flush_failed = false;      // macOS: the anchor load committed but its state flush did not
    bool ttl_unregistered = false;        // the TTL trigger could not be registered: nothing will expire it
    bool repair_unregistered = false;     // the repair trigger could not be registered: nothing re-checks the host
    friend bool operator==(const OsPayload&, const OsPayload&) = default;
};

/// Facts the record carries that keep an otherwise enforcing quarantine from being
/// reported `active`: each is a live gap (an Allow rule or an old connection that
/// the record no longer lists), so each is persisted and read back by every status
/// until a later apply clears it.
[[nodiscard]] inline bool has_residue(const OsPayload& os) noexcept {
    return os.rules_not_disabled > 0 || os.stale_rules_left > 0 || os.state_flush_failed ||
           os.ttl_unregistered || os.repair_unregistered;
}

/// The status reason for the first residue, in a fixed order.
[[nodiscard]] inline std::string_view residue_reason(const OsPayload& os) noexcept {
    if (os.rules_not_disabled > 0)
        return "rules_not_disabled";
    if (os.stale_rules_left > 0)
        return "stale_rules_left";
    if (os.state_flush_failed)
        return "state_flush_failed";
    if (os.ttl_unregistered)
        return "ttl_unregistered";
    if (os.repair_unregistered)
        return "repair_unregistered";
    return {};
}

/// `k=v` notes for every residue present.
[[nodiscard]] inline std::vector<std::string> residue_notes(const OsPayload& os) {
    std::vector<std::string> n;
    if (os.rules_not_disabled > 0)
        n.push_back(std::format("rules_not_disabled={}", os.rules_not_disabled));
    if (os.stale_rules_left > 0)
        n.push_back(std::format("stale_rules_left={}", os.stale_rules_left));
    if (os.state_flush_failed)
        n.emplace_back("state_flush_failed=1");
    if (os.ttl_unregistered)
        n.emplace_back("ttl_unregistered=1");
    if (os.repair_unregistered)
        n.emplace_back("repair_unregistered=1");
    return n;
}

struct QuarantineState {
    int version = 1;
    Phase phase = Phase::applying;
    std::uint32_t generation = 0;      // logical generation, +1 per committed update
    std::uint32_t prev_generation = 0; // the live generation an `applying` update replaces
    std::int64_t applied_at = 0;
    std::int64_t ttl_expires = 0;      // epoch seconds; 0 = no TTL
    std::string probe_target;          // canonical ProbeTarget text, or empty
    BackendKind backend = BackendKind::none;
    AllowSet allow;
    OsPayload os;
    std::string last_verify;           // free text, sanitized
    std::uint32_t repairs = 0;         // times the host was re-applied because it stopped enforcing
    std::int64_t repaired_at = 0;      // epoch seconds of the latest such repair; 0 = never
};

inline constexpr std::size_t kMaxStateBytes = 256 * 1024;

[[nodiscard]] inline std::string serialize_state(const QuarantineState& s) {
    std::string out;
    out += std::format("v={}\n", s.version);
    out += std::format("phase={}\n", to_string(s.phase));
    out += std::format("gen={}\n", s.generation);
    out += std::format("prev_gen={}\n", s.prev_generation);
    out += std::format("applied_at={}\n", s.applied_at);
    out += std::format("ttl_expires={}\n", s.ttl_expires);
    out += std::format("backend={}\n", to_string(s.backend));
    if (!s.probe_target.empty())
        out += std::format("probe={}\n", s.probe_target);
    if (!s.os.pf_token.empty())
        out += std::format("pf_token={}\n", s.os.pf_token);
    if (!s.os.boot_time.empty())
        out += std::format("boot_time={}\n", s.os.boot_time);
    if (s.os.ipt_gen != 0)
        out += std::format("ipt_gen={}\n", s.os.ipt_gen);
    if (s.os.ipt_v6)
        out += "ipt_v6=1\n";
    if (s.os.rules_not_disabled != 0)
        out += std::format("not_disabled={}\n", s.os.rules_not_disabled);
    if (s.os.stale_rules_left != 0)
        out += std::format("stale_left={}\n", s.os.stale_rules_left);
    if (s.os.state_flush_failed)
        out += "flush_failed=1\n";
    if (s.os.ttl_unregistered)
        out += "ttl_unreg=1\n";
    if (s.os.repair_unregistered)
        out += "repair_unreg=1\n";
    if (s.repairs != 0)
        out += std::format("repairs={}\n", s.repairs);
    if (s.repaired_at != 0)
        out += std::format("repaired_at={}\n", s.repaired_at);
    if (!s.last_verify.empty())
        out += std::format("verify={}\n", detail::sanitize_text(s.last_verify));
    for (const auto& c : s.allow.control)
        out += std::format("ctl={}\n", canonical(c));
    for (const auto& r : s.allow.resolvers)
        out += std::format("res={}\n", format_ip(r));
    for (const auto& e : s.allow.exceptions)
        out += std::format("exc={}\n", canonical(e));
    return out;
}

/// A duplicate scalar, a bad number, a bad value for a key this build knows or a
/// version other than 1 is "malformed" (nullopt) -- reported as
/// `degraded|state_unreadable`, never silently dropped. A key this build does not
/// know is skipped (a downgrade over a newer record must still read it).
[[nodiscard]] inline std::optional<QuarantineState> parse_state(std::string_view text) {
    if (text.empty() || text.size() > kMaxStateBytes)
        return std::nullopt;
    QuarantineState s;
    bool seen_v = false, seen_phase = false, seen_gen = false, seen_backend = false;
    bool seen_prev = false, seen_applied = false, seen_ttl = false;
    bool seen_probe = false, seen_pf = false, seen_boot = false, seen_ipt = false,
         seen_verify = false, seen_nd = false, seen_v6 = false, seen_stale = false,
         seen_flush = false, seen_ttl_unreg = false, seen_repair_unreg = false,
         seen_repairs = false, seen_repaired_at = false;
    for (const auto line : detail::split(text, '\n')) {
        if (line.empty())
            continue;
        const auto eq = line.find('=');
        if (eq == std::string_view::npos)
            return std::nullopt;
        const auto key = line.substr(0, eq);
        const auto val = line.substr(eq + 1);
        auto once = [&](bool& seen) {
            if (seen)
                return false;
            seen = true;
            return true;
        };
        if (key == "v") {
            if (!once(seen_v) || val != "1")
                return std::nullopt;
        } else if (key == "phase") {
            if (!once(seen_phase))
                return std::nullopt;
            if (val == "applying")
                s.phase = Phase::applying;
            else if (val == "active")
                s.phase = Phase::active;
            else if (val == "releasing")
                s.phase = Phase::releasing;
            else
                return std::nullopt;
        } else if (key == "gen" || key == "prev_gen" || key == "ipt_gen" ||
                   key == "not_disabled" || key == "stale_left" || key == "repairs") {
            const auto v = detail::parse_uint(val, 0x7fffffff);
            if (!v)
                return std::nullopt;
            if (key == "gen") {
                if (!once(seen_gen))
                    return std::nullopt;
                s.generation = static_cast<std::uint32_t>(*v);
            } else if (key == "prev_gen") {
                if (!once(seen_prev))
                    return std::nullopt;
                s.prev_generation = static_cast<std::uint32_t>(*v);
            } else if (key == "ipt_gen") {
                if (!once(seen_ipt))
                    return std::nullopt;
                s.os.ipt_gen = static_cast<std::uint32_t>(*v);
            } else if (key == "stale_left") {
                if (!once(seen_stale))
                    return std::nullopt;
                s.os.stale_rules_left = static_cast<std::uint32_t>(*v);
            } else if (key == "repairs") {
                if (!once(seen_repairs))
                    return std::nullopt;
                s.repairs = static_cast<std::uint32_t>(*v);
            } else {
                if (!once(seen_nd))
                    return std::nullopt;
                s.os.rules_not_disabled = static_cast<std::uint32_t>(*v);
            }
        } else if (key == "applied_at" || key == "ttl_expires" || key == "repaired_at") {
            const auto v = detail::parse_uint(val, std::int64_t{1} << 50);
            if (!v)
                return std::nullopt;
            if (key == "applied_at") {
                if (!once(seen_applied))
                    return std::nullopt;
                s.applied_at = *v;
            } else if (key == "repaired_at") {
                if (!once(seen_repaired_at))
                    return std::nullopt;
                s.repaired_at = *v;
            } else {
                if (!once(seen_ttl))
                    return std::nullopt;
                s.ttl_expires = *v;
            }
        } else if (key == "backend") {
            if (!once(seen_backend))
                return std::nullopt;
            if (val == "nft")
                s.backend = BackendKind::nft;
            else if (val == "iptables")
                s.backend = BackendKind::iptables;
            else if (val == "windows")
                s.backend = BackendKind::windows;
            else if (val == "pf")
                s.backend = BackendKind::pf;
            else
                return std::nullopt;
        } else if (key == "probe") {
            if (!once(seen_probe) || !parse_probe_target(val))
                return std::nullopt;
            s.probe_target = std::string{val};
        } else if (key == "pf_token") {
            if (!once(seen_pf) || !detail::is_digits(val, 1, 24))
                return std::nullopt;
            s.os.pf_token = std::string{val};
        } else if (key == "ipt_v6") {
            if (!once(seen_v6) || val != "1")
                return std::nullopt;
            s.os.ipt_v6 = true;
        } else if (key == "flush_failed") {
            if (!once(seen_flush) || val != "1")
                return std::nullopt;
            s.os.state_flush_failed = true;
        } else if (key == "ttl_unreg") {
            if (!once(seen_ttl_unreg) || val != "1")
                return std::nullopt;
            s.os.ttl_unregistered = true;
        } else if (key == "repair_unreg") {
            if (!once(seen_repair_unreg) || val != "1")
                return std::nullopt;
            s.os.repair_unregistered = true;
        } else if (key == "boot_time") {
            if (!once(seen_boot) || !is_safe_token(val))
                return std::nullopt;
            s.os.boot_time = std::string{val};
        } else if (key == "verify") {
            if (!once(seen_verify))
                return std::nullopt;
            s.last_verify = std::string{val};
        } else if (key == "ctl") {
            const auto e = parse_exception(val);
            if (!e || e->port == 0 || e->dir != Dir::out)
                return std::nullopt;
            s.allow.control.push_back(*e);
        } else if (key == "res") {
            const auto ip = parse_ip(val);
            if (!ip)
                return std::nullopt;
            s.allow.resolvers.push_back(*ip);
        } else if (key == "exc") {
            const auto e = parse_exception(val);
            if (!e)
                return std::nullopt;
            s.allow.exceptions.push_back(*e);
        }
        // Any other key is skipped: a newer build may add keys under the same `v=1`,
        // and refusing the record on a downgrade would strand a contained host (no
        // re-apply at start, no TTL, a pf token that release then never frees). The
        // record is this plugin's own KV entry, not an input boundary, so strictness
        // buys nothing here; a `v` bump remains the incompatibility signal.
    }
    if (!seen_v || !seen_phase || !seen_gen || !seen_backend || s.generation == 0 ||
        s.allow.control.empty() || s.allow.control.size() > kMaxControlIps ||
        s.allow.resolvers.size() > kMaxResolvers || s.allow.exceptions.size() > kMaxExceptions)
        return std::nullopt;
    (void)seen_prev;
    (void)seen_applied;
    (void)seen_ttl;
    return s;
}

/// The time limit rides the HOST WALL CLOCK, and the quarantine blocks NTP: a clock
/// stepped back after the apply keeps `now < ttl_expires` (the limit never fires, and
/// report_status says so with `clock_before_apply=1`), a clock stepped forward
/// releases early. Both are disclosed in the README; neither is a code exit.
[[nodiscard]] constexpr bool ttl_expired(const QuarantineState& s, std::int64_t now_epoch) noexcept {
    return s.ttl_expires > 0 && now_epoch >= s.ttl_expires;
}

// ── Windows: rule specs, policy image, disable list ─────────────────────────

/// One INetFwRule to create. `protocol` follows the Windows values (6 tcp,
/// 17 udp, 58 icmpv6). Ports are Windows port strings ("22") or empty for any;
/// an inbound exception sets LocalPorts, an outbound one RemotePorts.
struct WinRuleSpec {
    std::string name;
    Dir dir = Dir::out;
    int protocol = 6;
    std::string remote_addrs; // empty: any
    std::string local_ports;
    std::string remote_ports;
    std::string icmp_types;   // e.g. "133:*,134:*"; empty otherwise
    /// INetFwRule::ServiceName: scopes a rule to one Windows service's traffic. The
    /// DHCP allowances name `dhcp`, as Core Networking's own DHCP rules do, so
    /// UDP 68 -> 67 is open to the DHCP client service only, not to any process
    /// that can bind port 68. Empty: no service restriction.
    std::string service_name;
    friend bool operator==(const WinRuleSpec&, const WinRuleSpec&) = default;
};

[[nodiscard]] inline std::string win_rule_name(std::uint32_t generation, std::size_t index) {
    return std::format("{}{}_{}", kWinRulePrefix, generation, index);
}

/// The Windows firewall is stateful, so one rule per allowance covers the reply
/// path. Loopback needs no rule (Windows does not filter it). The names carry
/// the generation so an update adds a new generation's rules before the stale
/// ones are removed, and a repeated apply of the same generation is a no-op.
[[nodiscard]] inline std::vector<WinRuleSpec> win_rule_specs(const AllowSet& set,
                                                             std::uint32_t generation) {
    std::vector<WinRuleSpec> out;
    std::size_t idx = 0;
    auto add = [&](WinRuleSpec s) {
        s.name = win_rule_name(generation, ++idx);
        out.push_back(std::move(s));
    };
    for (const auto& r : flatten(set)) {
        switch (r.kind) {
        case RuleKind::loopback:
            break;
        case RuleKind::nd: {
            for (const auto d : {Dir::out, Dir::in}) {
                WinRuleSpec s;
                s.dir = d;
                s.protocol = 58;
                s.icmp_types = "133:*,134:*,135:*,136:*";
                add(std::move(s));
            }
            break;
        }
        case RuleKind::dhcp: {
            for (const auto d : {Dir::out, Dir::in}) {
                WinRuleSpec s;
                s.dir = d;
                s.protocol = 17;
                s.local_ports = "68";
                s.remote_ports = "67";
                s.service_name = "dhcp";
                add(std::move(s));
            }
            break;
        }
        case RuleKind::control:
        case RuleKind::dns:
        case RuleKind::exception: {
            WinRuleSpec s;
            s.dir = r.dir;
            s.protocol = r.l4 == Proto::udp ? 17 : 6;
            s.remote_addrs = rule_addr_text(r);
            if (r.svc_port > 0)
                (r.dir == Dir::out ? s.remote_ports : s.local_ports) = std::to_string(r.svc_port);
            add(std::move(s));
            break;
        }
        }
    }
    return out;
}

/// A rule is ours when it is in our group or carries our name prefix; the one
/// test the disable list, the removal sweep and status all share.
[[nodiscard]] constexpr bool is_our_win_rule(std::string_view name,
                                             std::string_view group) noexcept {
    return group == kWinGroup || name.starts_with(kWinRulePrefix);
}

struct WinRuleInfo {
    std::string name;
    std::string group;
    bool enabled = false;
    int direction = 0;   // INetFwRule::Direction (1 in, 2 out)
    int profiles = 0;    // INetFwRule::Profiles bitmask
    int protocol = 0;    // INetFwRule::Protocol (6 tcp, 17 udp, 256 any, ...)
    int action = -1;     // INetFwRule::Action (0 block, 1 allow); -1 unreadable
    std::string local_ports;  // INetFwRule::LocalPorts ("80,443", "*", ...)
    std::string remote_ports; // INetFwRule::RemotePorts
    std::string application;  // INetFwRule::ApplicationName
    std::string service;      // INetFwRule::ServiceName
};

/// What survives an edit of a rule: name, direction and profile mask.
[[nodiscard]] inline std::string win_rule_identity(const WinRuleInfo& r) {
    return std::format("{}|{}|{}", r.name, r.direction, r.profiles);
}

/// The key of one stock rule across a quarantine. Windows ships rules that share a
/// NAME and differ by direction, profile or any other property (File and Printer
/// Sharing, WinRM HTTP-In, and an admin's own same-named copies), one on and one
/// off. The disable list and the release match on every property the key carries
/// (win_rule_identity, then protocol, action, local and remote ports, program and
/// service), so a rule that was OFF before is never switched on by a release because
/// an ENABLED twin of it was disabled. A property that cannot be read is empty/-1 on
/// BOTH the disable and the release side, so a rule is still matched consistently.
/// Two rules differing only in addresses, interface types or edge traversal share a
/// key and are re-enabled together (README caveat 3). The key is also what an edit
/// breaks: win_release_plan falls back to the identity for that case.
[[nodiscard]] inline std::string win_rule_key(const WinRuleInfo& r) {
    return std::format("{}|{}|{}|{}|{}|{}|{}", win_rule_identity(r), r.protocol, r.action,
                       r.local_ports, r.remote_ports, r.application, r.service);
}

/// The identity a stored key was built from: everything before its last six
/// fields (protocol, action, local ports, remote ports, program, service; none of
/// them can hold a `|`, a rule name can). A string with fewer fields is not a key
/// and is returned whole, so it matches no rule.
[[nodiscard]] inline std::string win_key_identity(std::string_view key) {
    std::size_t end = key.size();
    for (int i = 0; i < 6; ++i) {
        const auto bar = key.substr(0, end).rfind('|');
        if (bar == std::string_view::npos)
            return std::string{key};
        end = bar;
    }
    return std::string{key.substr(0, end)};
}

/// One entry of the disable list: the rule's key, and whether its identity
/// (win_rule_identity) was carried by exactly ONE non-ours rule, enabled or not, at the
/// moment the key was listed. Only such a key may be found again by identity at release
/// (win_release_plan): where the identity was shared when the rule was disabled, an edit of
/// it cannot be told from its sibling's, whatever the release finds later.
struct WinListedRule {
    std::string key;
    bool sole_carrier = false;
    friend bool operator==(const WinListedRule&, const WinListedRule&) = default;
};

/// The entries of every ENABLED rule outside our group (an Allow RULE beats a
/// profile-default block, so leaving them enabled would leave the host reachable).
/// Ours are never listed, whatever their group string says. The flag counts the
/// identity's carriers over ALL non-ours rules in `rules`, enabled or not, because the
/// release's own test is "exactly one rule in total": a disabled sibling is a second carrier.
[[nodiscard]] inline std::vector<WinListedRule>
win_rules_to_disable(const std::vector<WinRuleInfo>& rules) {
    std::unordered_map<std::string, std::size_t> carriers;
    for (const auto& r : rules)
        if (!is_our_win_rule(r.name, r.group))
            ++carriers[win_rule_identity(r)];
    std::vector<WinListedRule> out;
    for (const auto& r : rules) {
        if (!r.enabled || is_our_win_rule(r.name, r.group))
            continue;
        out.push_back({win_rule_key(r), carriers[win_rule_identity(r)] == 1});
    }
    return out;
}

/// Which rules a release switches back on. `listed` is the stored disable list (a
/// win_rule_key per entry, with the sole-carrier flag win_rules_to_disable recorded when it
/// was listed); `rules` is every rule the release enumerated, enabled or not. A rule of ours
/// is never a candidate.
///
/// 1. EXACT: every disabled rule whose key is listed comes back on. A listed key that
///    matches a rule at all, enabled or not, is accounted for: a retry of an incomplete
///    release finds the rules the first attempt already switched on.
/// 2. IDENTITY FALLBACK, for a listed key no rule carries any more (someone edited its
///    program, ports, service or action during the quarantine, which changes the key), and
///    ONLY when the entry is flagged `sole_carrier`: its name|direction|profiles was carried
///    by exactly one rule when it was disabled, so an edit that keeps those three is the one
///    change that can have moved it. An unflagged key never reaches this step (step 3): its
///    identity was shared when listed, so a rule that carries it at release cannot be told
///    from a sibling that was off before the quarantine, and that includes the sibling left
///    as the sole carrier after the rule was RENAMED or re-profiled out of the identity.
///    The identity must be carried by exactly ONE rule in total at release as well, claimed
///    or not, on or off. Any second carrier is a rule the edit cannot be told apart from: a
///    sibling that was off before the quarantine, or an untouched twin an exact key already
///    claimed, and switching either on would leave the host MORE open than it was before.
///    The sole carrier is claimed either way, so a second listed key for it is unmatched
///    (two original rules cannot both be the one rule left). It then decides:
///    - switched off and not claimed: it comes back on. A best guess, so the shell reports
///      how often it was taken (`by_identity`).
///    - already on and not claimed: the edited rule an earlier attempt's fallback switched
///      on, or one switched back on by hand. Nothing to switch, no guess to report; it is
///      counted (`accounted_enabled`) so the reply still says the rule was not found by
///      its key.
///    - already claimed, on or off (an exact key or another listed key took it first):
///      unmatched.
/// 3. Otherwise the key is unmatched: it was not flagged sole-carrier when listed, no rule
///    carries its identity now, more than one does, or the only one is already claimed by
///    another listed key. Nothing is switched on for it (fail safe: a rule left off is never
///    more open than before); the release still completes (nothing of ours is left behind),
///    and is reported, never silent.
///
/// Residual, cannot be told apart: a listed rule that was the only carrier of its name,
/// direction and profile when it was disabled and then LEFT that identity during the
/// quarantine (deleted, renamed, or moved to another direction or profile), beside exactly
/// one rule that ENTERED that identity during the quarantine (created, or renamed or
/// re-profiled into it). The entering rule reads as an edit of the listed one: if it is off
/// it is switched on (`by_identity`), although it may have been off before the quarantine
/// under another name; if it is on it is accounted for (`accounted_enabled`). A listed key
/// leaving by rename or re-profile is no safer than one leaving by deletion: the key's prefix
/// IS the identity, so the fallback cannot see why nothing carries it any more. Exact twins (identical in every key property), both enabled when the
/// quarantine switched them off, share one key and the list holds it once: if one is then
/// edited, the untouched twin matches the key and comes back, the edited one stays off and
/// nothing is reported (fail safe: a rule left off is never more open than before).
struct WinReleasePlan {
    std::vector<std::size_t> reenable;        // indices into `rules`, each a disabled rule
    int by_identity = 0;                      // how many of those the fallback chose
    int accounted_enabled = 0;                // listed keys whose sole identity carrier was already on
    int unmatched = 0;                        // listed keys with no unique rule to switch on
    std::vector<std::string> unmatched_keys;  // those keys, for the agent's log
};

[[nodiscard]] inline WinReleasePlan win_release_plan(const std::vector<WinListedRule>& listed,
                                                     const std::vector<WinRuleInfo>& rules) {
    WinReleasePlan plan;
    std::unordered_map<std::string, std::vector<std::size_t>> by_key;
    std::unordered_map<std::string, std::vector<std::size_t>> same_identity;
    for (std::size_t i = 0; i < rules.size(); ++i) {
        if (is_our_win_rule(rules[i].name, rules[i].group))
            continue;
        by_key[win_rule_key(rules[i])].push_back(i);
        same_identity[win_rule_identity(rules[i])].push_back(i);
    }
    std::vector<bool> claimed(rules.size(), false);
    std::unordered_set<std::string> seen;
    std::vector<const WinListedRule*> orphans;
    for (const auto& entry : listed) {
        if (!seen.insert(entry.key).second)
            continue;
        const auto it = by_key.find(entry.key);
        if (it == by_key.end()) {
            orphans.push_back(&entry);
            continue;
        }
        for (const auto i : it->second) {
            if (!rules[i].enabled && !claimed[i])
                plan.reenable.push_back(i);
            claimed[i] = true;
        }
    }
    for (const auto* entry : orphans) {
        // Only a key that was its identity's sole carrier when listed may fall back, and
        // the identity must still be carried by exactly one rule in total (see the contract).
        const auto it = entry->sole_carrier ? same_identity.find(win_key_identity(entry->key))
                                            : same_identity.end();
        if (it != same_identity.end() && it->second.size() == 1) {
            const auto i = it->second.front();
            if (!claimed[i]) {
                claimed[i] = true;
                if (rules[i].enabled) {
                    ++plan.accounted_enabled;
                } else {
                    plan.reenable.push_back(i);
                    ++plan.by_identity;
                }
                continue;
            }
        }
        ++plan.unmatched;
        plan.unmatched_keys.push_back(entry->key);
    }
    return plan;
}

/// What one Windows release found, as counts the COM leg tallies.
struct WinReleaseTally {
    bool reenable_unread = false;     // the rule enumeration failed part-way: unknown
    int not_reenabled = 0;            // rules the policy store refused to switch back on
    int reenabled_by_identity = 0;    // rules the identity fallback chose to switch on (a guess)
    int accounted_enabled = 0;        // listed rules whose sole same-identity rule was already on
    int unmatched = 0;                // listed rules with no unique rule to switch on
    int policy_restore_failed = 0;    // profile default actions that would not restore
    bool our_rules_left = false;      // a rule of ours would not go
    bool images_not_deleted = false;  // a restore image or the disabled list would not delete
};

struct WinReleaseDecision {
    bool incomplete = false;
    bool partial = false;  // completed, but a listed rule could not be accounted for
    std::vector<std::string> notes;
};

/// Complete or not. A rule a GPO will not let us switch back on is the GPO's, not
/// our containment: it is a note on a COMPLETED release (the record is erased and
/// the next quarantine is not wedged behind `release_in_progress`). So is a listed rule
/// no unique rule answers to (`rules_unmatched`), but that one also makes the completed
/// release `partial`: the release cannot vouch that everything it switched off is on
/// again. Anything that leaves our block, our rules, a default action or a stale restore
/// image behind stays incomplete, so the record stays `releasing` and the next release
/// or start retries (the removal is idempotent on a clean host). An unmatched rule must
/// never be incomplete: no retry can match it, and the record would wedge for good.
[[nodiscard]] inline WinReleaseDecision win_release_decision(const WinReleaseTally& t) {
    WinReleaseDecision d;
    if (t.not_reenabled > 0)
        d.notes.push_back(std::format("rules_not_reenabled={}", t.not_reenabled));
    if (t.unmatched > 0)
        d.notes.push_back(std::format("rules_unmatched={}", t.unmatched));
    if (t.reenabled_by_identity > 0)
        d.notes.push_back(std::format("rules_reenabled_by_identity={}", t.reenabled_by_identity));
    if (t.accounted_enabled > 0)
        d.notes.push_back(std::format("rules_accounted_enabled={}", t.accounted_enabled));
    if (t.images_not_deleted)
        d.notes.emplace_back("images_not_deleted=1");
    d.incomplete = t.reenable_unread || t.policy_restore_failed > 0 || t.our_rules_left ||
                   t.images_not_deleted;
    d.partial = t.unmatched > 0;
    return d;
}

/// `not_configured`: the profile had NO local value for that direction (the effective
/// action came from the OS default or a lower-precedence source), so a release deletes the
/// local value instead of pinning one.
enum class WinAction : std::uint8_t { unknown, allow, block, not_configured };
struct WinProfilePolicy {
    WinAction in = WinAction::unknown;
    WinAction out = WinAction::unknown;
    friend bool operator==(const WinProfilePolicy&, const WinProfilePolicy&) = default;
};
using WinPriorPolicy = std::array<WinProfilePolicy, 3>; // Domain, Private, Public

inline constexpr std::array<std::string_view, 3> kWinProfileNames{"domain", "private", "public"};

[[nodiscard]] constexpr std::string_view to_string(WinAction a) noexcept {
    return a == WinAction::allow           ? "allow"
           : a == WinAction::block         ? "block"
           : a == WinAction::not_configured ? "notconfigured"
                                           : "unknown";
}

[[nodiscard]] constexpr bool is_complete_prior_policy(const WinPriorPolicy& p) noexcept {
    for (const auto& x : p)
        if (x.in == WinAction::unknown || x.out == WinAction::unknown)
            return false;
    return true;
}

[[nodiscard]] constexpr bool is_quarantine_shaped(const WinPriorPolicy& p) noexcept {
    for (const auto& x : p)
        if (x.in != WinAction::block || x.out != WinAction::block)
            return false;
    return true;
}

[[nodiscard]] inline std::string serialize_prior_policy(const WinPriorPolicy& p) {
    std::string out = "v=2\n";
    for (std::size_t i = 0; i < 3; ++i) {
        out += std::format("{}.in={}\n", kWinProfileNames[i], to_string(p[i].in));
        out += std::format("{}.out={}\n", kWinProfileNames[i], to_string(p[i].out));
    }
    return out;
}

/// nullopt unless all six values are present and valid: an incomplete image is
/// never replayed (a guess at the missing half could weaken the host). `v=2` added
/// `notconfigured`; a `v=1` image recorded only the effective action, so it is refused
/// rather than read as "a local value existed" or as "not configured".
[[nodiscard]] inline std::optional<WinPriorPolicy> parse_prior_policy(std::string_view text) {
    WinPriorPolicy p{};
    bool seen_v = false;
    std::array<bool, 6> seen{};
    for (const auto line : detail::split(text, '\n')) {
        if (line.empty())
            continue;
        const auto eq = line.find('=');
        if (eq == std::string_view::npos)
            return std::nullopt;
        const auto key = line.substr(0, eq);
        const auto val = line.substr(eq + 1);
        if (key == "v") {
            if (seen_v || val != "2")
                return std::nullopt;
            seen_v = true;
            continue;
        }
        WinAction a;
        if (val == "allow")
            a = WinAction::allow;
        else if (val == "block")
            a = WinAction::block;
        else if (val == "notconfigured")
            a = WinAction::not_configured;
        else
            return std::nullopt;
        bool matched = false;
        for (std::size_t i = 0; i < 3 && !matched; ++i) {
            for (int d = 0; d < 2 && !matched; ++d) {
                const auto want = std::format("{}.{}", kWinProfileNames[i], d == 0 ? "in" : "out");
                if (key != want)
                    continue;
                const auto slot = i * 2 + static_cast<std::size_t>(d);
                if (seen[slot])
                    return std::nullopt;
                seen[slot] = true;
                (d == 0 ? p[i].in : p[i].out) = a;
                matched = true;
            }
        }
        if (!matched)
            return std::nullopt;
    }
    if (!seen_v || !is_complete_prior_policy(p))
        return std::nullopt;
    return p;
}

enum class PriorStore : std::uint8_t { store, keep_existing, refuse_unrestorable, refuse_incomplete };

/// Write-once. An existing image always wins (a second quarantine must never
/// replace the pre-quarantine policy with the quarantine one); an incomplete
/// capture is refused; a block/block capture is refused ONLY when our own rule
/// group is already present (storage was lost while we stayed contained: such an
/// image is unrestorable by construction), because block/block is also a
/// legitimate hardened posture on a host we have not touched.
[[nodiscard]] constexpr PriorStore decide_prior_store(bool image_exists, bool our_group_present,
                                                      const WinPriorPolicy& captured) noexcept {
    if (image_exists)
        return PriorStore::keep_existing;
    if (!is_complete_prior_policy(captured))
        return PriorStore::refuse_incomplete;
    if (our_group_present && is_quarantine_shaped(captured))
        return PriorStore::refuse_unrestorable;
    return PriorStore::store;
}

/// `v=3`: each line is `<flag>|<escaped key>`, the flag `1` when the key's identity had
/// exactly one carrier when it was listed and `0` when it did not (WinListedRule). `v=2`
/// grew the key from name|direction|profiles to every property of the rule (win_rule_key).
/// A list of another version is `disabled_list_unreadable`, never matched on a shorter key
/// (a shorter key would re-enable a disabled twin) and never read with a flag it never
/// recorded. A line whose first two characters are not `0|` or `1|` makes the whole list
/// unreadable, so a line without the flag never parses as eligible for the identity fallback.
inline constexpr std::string_view kDisabledListHeader = "v=3";

[[nodiscard]] inline std::string serialize_disabled_rules(const std::vector<WinListedRule>& rules) {
    std::string out = std::format("{}\n", kDisabledListHeader);
    for (const auto& r : rules) {
        out += r.sole_carrier ? "1|" : "0|";
        for (char c : r.key) {
            if (c == '\\')
                out += "\\\\";
            else if (c == '\n')
                out += "\\n";
            else if (c == '\r')
                out += "\\r";
            else
                out += c;
        }
        out += '\n';
    }
    return out;
}

[[nodiscard]] inline std::optional<std::vector<WinListedRule>>
parse_disabled_rules(std::string_view text) {
    std::vector<WinListedRule> out;
    bool first = true;
    for (const auto line : detail::split(text, '\n')) {
        if (first) {
            first = false;
            if (line != kDisabledListHeader)
                return std::nullopt;
            continue;
        }
        if (line.empty())
            continue;
        if (line.size() < 2 || line[1] != '|' || (line[0] != '0' && line[0] != '1'))
            return std::nullopt;
        WinListedRule entry;
        entry.sole_carrier = line[0] == '1';
        for (std::size_t i = 2; i < line.size(); ++i) {
            if (line[i] != '\\') {
                entry.key += line[i];
                continue;
            }
            if (++i >= line.size())
                return std::nullopt;
            if (line[i] == '\\')
                entry.key += '\\';
            else if (line[i] == 'n')
                entry.key += '\n';
            else if (line[i] == 'r')
                entry.key += '\r';
            else
                return std::nullopt;
        }
        out.push_back(std::move(entry));
        if (out.size() > kMaxDisabledRules)
            return std::nullopt;
    }
    if (first)
        return std::nullopt;
    return out;
}

struct WinDisabledMerge {
    std::vector<WinListedRule> list; // the list to keep
    bool grew = false;               // it differs from what is stored: write it
    bool over_cap = false;           // more than kMaxDisabledRules: refuse the apply
};

/// The disabled-rule list across generations. `stored` is the persisted list
/// (empty when none exists), `list_exists` whether one is stored at all. The
/// FIRST apply always writes the list, even an empty one (its presence is what
/// the release keys on); later applies only ever ADD keys (a rule created or
/// re-enabled during the quarantine is disabled too), never drop one -- the
/// release must re-enable everything any generation disabled. A key already stored
/// keeps its stored flag: the flag is the state at the moment the key was first listed.
[[nodiscard]] inline WinDisabledMerge
win_merge_disabled_list(std::vector<WinListedRule> stored,
                        const std::vector<WinListedRule>& to_disable, bool list_exists) {
    WinDisabledMerge m;
    m.list = std::move(stored);
    m.grew = !list_exists;
    for (const auto& entry : to_disable)
        if (std::none_of(m.list.begin(), m.list.end(),
                         [&](const WinListedRule& have) { return have.key == entry.key; })) {
            m.list.push_back(entry);
            m.grew = true;
        }
    m.over_cap = m.list.size() > kMaxDisabledRules;
    return m;
}

/// The default action a release puts back for profile `profile_index`: the
/// captured one when an image exists, else Windows' own default (inbound block,
/// outbound allow). The shell uses the fallback ONLY when it actually removed
/// rules of ours, so a second release on an untouched host never rewrites a
/// hardened policy. An `unknown` action in an image (parse_prior_policy never
/// yields one) restores as block, the safe side; an index outside the three
/// profiles reads as no image.
[[nodiscard]] constexpr WinProfilePolicy win_release_policy(const std::optional<WinPriorPolicy>& prior,
                                                            std::size_t profile_index) noexcept {
    if (!prior || profile_index >= prior->size())
        return {WinAction::block, WinAction::allow};
    const auto& p = (*prior)[profile_index];
    return {p.in == WinAction::allow ? WinAction::allow : WinAction::block,
            p.out == WinAction::allow ? WinAction::allow : WinAction::block};
}

/// What a release does to one default-action slot: write an explicit value, or delete
/// the local value (the slot had none before the quarantine).
enum class WinSlotOp : std::uint8_t { write_allow, write_block, delete_local };

/// The decision per slot. Not configured before -> delete; an explicit value -> write it;
/// `unknown` (parse_prior_policy never yields one) and no image -> win_release_policy's
/// safe-side write, never a guess at "not configured".
[[nodiscard]] constexpr WinSlotOp win_release_slot_op(const std::optional<WinPriorPolicy>& prior,
                                                      std::size_t profile_index,
                                                      bool inbound) noexcept {
    if (prior && profile_index < prior->size()) {
        const auto& p = (*prior)[profile_index];
        if ((inbound ? p.in : p.out) == WinAction::not_configured)
            return WinSlotOp::delete_local;
    }
    const auto want = win_release_policy(prior, profile_index);
    return (inbound ? want.in : want.out) == WinAction::allow ? WinSlotOp::write_allow
                                                              : WinSlotOp::write_block;
}

inline constexpr std::array<std::string_view, 3> kWinProfileLabels{"Domain", "Private", "Public"};

/// The master switch, per profile (same order as WinPriorPolicy): `INetFwPolicy2::
/// get_FirewallEnabled` read through classify_fw_hr, so nullopt is "unreadable"
/// (S_FALSE or an error) and never a guess in either direction.
using WinSwitchReading = std::array<std::optional<bool>, 3>;
// A verdict's profile is a loop index over a reading, so this keeps the bare
// kWinProfileLabels[profile] lookups below and in read_status in range.
static_assert(std::tuple_size_v<WinSwitchReading> == kWinProfileLabels.size());

/// The policy side of the same question, per profile (same order again): `true`
/// = that profile's local rules or default actions take no effect because policy (Group Policy
/// or MDM) owns them, `false` = no policy there, nullopt = a policy store could not be read
/// (never a guess in either direction).
using WinGpoReading = std::array<std::optional<bool>, 3>;
static_assert(std::tuple_size_v<WinGpoReading> == kWinProfileLabels.size());

/// What ONE policy store holds for ONE profile: Group Policy
/// (HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\<Profile>Profile) or the MDM store
/// the Firewall CSP writes; nullopt = the value is absent. The shell reads the three
/// DWORDs; the decision lives here.
struct WinGpoProfile {
    std::optional<std::uint32_t> allow_local_policy_merge;
    std::optional<std::uint32_t> default_inbound_action;
    std::optional<std::uint32_t> default_outbound_action;
};

/// A profile is policy-controlled for our purposes when (a) `AllowLocalPolicyMerge` is
/// present and 0: the locally written allowances never merge, so the host would be
/// block/block with no allowance at all; or (b) a default action is set by policy (its
/// VALUE does not matter): our local default-block, and its restore on release, is inert
/// there. A policy that sets block/block itself is over-refused on purpose (README).
[[nodiscard]] constexpr bool win_gpo_profile_overridden(const WinGpoProfile& p) noexcept {
    return (p.allow_local_policy_merge && *p.allow_local_policy_merge == 0) ||
           p.default_inbound_action.has_value() || p.default_outbound_action.has_value();
}

/// One profile across the two policy stores, each already folded through
/// win_gpo_profile_overridden (nullopt = that store could not be read). A definite override in
/// EITHER store wins, even beside an unreadable sibling: it is what no local action can
/// change, the same ordering win_firewall_switch_verdict gives an override over an
/// unreadable profile. Otherwise an unreadable store keeps the profile unreadable, and only
/// two readable stores that both found no override read as no policy.
[[nodiscard]] constexpr std::optional<bool>
win_policy_stores_overridden(std::optional<bool> group_policy, std::optional<bool> mdm) noexcept {
    if ((group_policy && *group_policy) || (mdm && *mdm))
        return true;
    if (!group_policy || !mdm)
        return std::nullopt;
    return false;
}

struct WinSwitchVerdict {
    enum class Kind : std::uint8_t { ok, disabled, unreadable, gpo_override } kind = Kind::ok;
    std::size_t profile = 0;    // index into kWinProfileLabels; meaningful when profile_named
    bool profile_named = false; // false for ok, and for a gpo_override only the COM state saw
};

/// A profile whose firewall is switched off makes every rule and the default
/// block inert, so containment there would be a lie under `active`. The leg
/// REFUSES rather than enabling it: the switch is often policy-managed (an enable
/// is then reverted, unseen), and turning on a firewall an administrator or
/// another product turned off is not ours to undo on release. A definite "off"
/// outranks an unreadable profile: it is the actionable fact.
///
/// A host under Group Policy or MDM is refused the same way. Microsoft documents that a rule
/// or default written locally "will not take effect because the firewall is controlled
/// by Group Policy", so containment there would be a lie too (owner decision
/// 2026-11-10: refuse, never apply and report partial; any of the three profiles, since
/// the quarantine writes default-block on every one). Two signals, both of which refuse:
/// `gpo` is the per-profile policy-store reading (win_policy_stores_overridden over Group Policy
/// and MDM) and names the profile; `com_policy_overridden` is `INetFwPolicy2::LocalPolicyModifyState` ==
/// `GP_OVERRIDE`, a definite S_OK reading about the CURRENT profile only, so on its own it
/// names none. A policy-store reading that failed (as opposed to found nothing) is
/// unreadable, never "no policy". Override outranks both other kinds: it is what no local
/// action can change. There is deliberately no default for either argument.
[[nodiscard]] constexpr WinSwitchVerdict win_firewall_switch_verdict(const WinSwitchReading& enabled,
                                                                     const WinGpoReading& gpo,
                                                                     bool com_policy_overridden) noexcept {
    for (std::size_t i = 0; i < gpo.size(); ++i)
        if (gpo[i] && *gpo[i])
            return {WinSwitchVerdict::Kind::gpo_override, i, true};
    if (com_policy_overridden)
        return {WinSwitchVerdict::Kind::gpo_override, 0, false};
    for (std::size_t i = 0; i < enabled.size(); ++i)
        if (enabled[i] && !*enabled[i])
            return {WinSwitchVerdict::Kind::disabled, i, true};
    for (std::size_t i = 0; i < enabled.size(); ++i)
        if (!enabled[i] || !gpo[i])
            return {WinSwitchVerdict::Kind::unreadable, i, true};
    return {};
}

/// The refusal / failure token for a verdict (empty when the switch is on and no policy
/// controls any profile): `firewall_disabled:<Profile>`, `firewall_state_unreadable:<Profile>`,
/// `gpo_override:<Profile>`, or the bare `gpo_override` when only the COM state said so.
[[nodiscard]] inline std::string win_firewall_switch_token(const WinSwitchVerdict& v) {
    switch (v.kind) {
    case WinSwitchVerdict::Kind::ok:
        return {};
    case WinSwitchVerdict::Kind::disabled:
        return std::format("firewall_disabled:{}", kWinProfileLabels[v.profile]);
    case WinSwitchVerdict::Kind::unreadable:
        return std::format("firewall_state_unreadable:{}", kWinProfileLabels[v.profile]);
    case WinSwitchVerdict::Kind::gpo_override:
        return v.profile_named ? std::format("gpo_override:{}", kWinProfileLabels[v.profile])
                               : std::string{"gpo_override"};
    }
    return {};
}

struct WinUpdatePlan {
    std::vector<WinRuleSpec> add;      // new rules, created FIRST
    std::vector<std::string> remove;   // stale rules in our group, removed LAST
};

/// `existing` = the names currently in our rule group. Convergent from any
/// starting point (a crash mid-update, a repeated apply): rules already present
/// by name are kept, missing ones added, everything else removed.
[[nodiscard]] inline WinUpdatePlan win_update_plan(const std::vector<std::string>& existing,
                                                   const std::vector<WinRuleSpec>& next) {
    WinUpdatePlan plan;
    for (const auto& s : next)
        if (std::find(existing.begin(), existing.end(), s.name) == existing.end())
            plan.add.push_back(s);
    for (const auto& n : existing) {
        const bool wanted = std::any_of(next.begin(), next.end(),
                                        [&](const WinRuleSpec& s) { return s.name == n; });
        if (!wanted)
            plan.remove.push_back(n);
    }
    return plan;
}

// ── Linux: nftables ─────────────────────────────────────────────────────────

inline constexpr std::string_view kNftPath = "/usr/sbin/nft";
inline constexpr std::string_view kIptablesPath = "/usr/sbin/iptables";
inline constexpr std::string_view kIp6tablesPath = "/usr/sbin/ip6tables";

namespace detail {

inline void add_unique(std::vector<std::string>& v, std::string line) {
    if (std::find(v.begin(), v.end(), line) == v.end())
        v.push_back(std::move(line));
}

} // namespace detail

/// The atomic `nft -f` file: create-if-absent, flush, then the full table, in
/// ONE transaction (chains at policy drop and their rules commit together; a
/// failed load leaves the previous generation intact -- no unrestricted
/// window). Stateless: there is deliberately no `ct state established` accept,
/// so a connection that predates the quarantine is cut unless an allowance
/// matches it; each allowance therefore adds its reply path itself.
[[nodiscard]] inline std::string nft_ruleset_text(const AllowSet& set) {
    std::vector<std::string> in_rules, out_rules;
    for (const auto& r : flatten(set)) {
        if (r.kind == RuleKind::loopback) {
            detail::add_unique(in_rules, "iif lo accept");
            detail::add_unique(out_rules, "oif lo accept");
            continue;
        }
        if (r.kind == RuleKind::nd) {
            // 133-136 only: redirect (137) is not needed and is not allowed on any leg.
            const std::string nd = "icmpv6 type { nd-router-solicit, nd-router-advert, "
                                   "nd-neighbor-solicit, nd-neighbor-advert } accept";
            detail::add_unique(in_rules, nd);
            detail::add_unique(out_rules, nd);
            continue;
        }
        const auto l4 = l4_name(r.l4);
        // One stateless line: [family saddr|daddr ADDR] [l4 sport N] [l4 dport N] accept.
        // A TCP REPLY line also refuses a bare SYN (`reply`): without it, a peer that
        // sources its packets from the allowed service port would open a NEW
        // connection to any local port (the path has no conntrack on purpose). UDP
        // replies stay stateless: a UDP allowance admits datagrams from the peer's
        // service port to any local port, which README states.
        auto line = [&](bool match_src, int sport, int dport, bool reply) {
            std::vector<std::string> parts;
            if (!r.any_addr) {
                parts.push_back(r.ip.v6 ? "ip6" : "ip");
                parts.push_back(match_src ? "saddr" : "daddr");
                parts.push_back(rule_addr_text(r));
            }
            if (sport == 0 && dport == 0) {
                parts.insert(parts.end(), {"meta", "l4proto", std::string{l4}});
            } else {
                if (sport > 0)
                    parts.insert(parts.end(), {std::string{l4}, "sport", std::to_string(sport)});
                if (dport > 0)
                    parts.insert(parts.end(), {std::string{l4}, "dport", std::to_string(dport)});
            }
            if (reply && r.l4 == Proto::tcp)
                parts.emplace_back(kNftReplyFlagsMatch);
            parts.emplace_back("accept");
            std::string s;
            for (const auto& p : parts) {
                if (!s.empty())
                    s += ' ';
                s += p;
            }
            return s;
        };
        if (r.dir == Dir::out) {
            // request leaves: the peer is the destination and the service is remote;
            // the reply returns: the peer is the source and the service is the source port.
            detail::add_unique(out_rules, line(false, r.local_port, r.svc_port, false));
            detail::add_unique(in_rules, line(true, r.svc_port, r.local_port, true));
        } else {
            detail::add_unique(in_rules, line(true, r.local_port, r.svc_port, false));
            detail::add_unique(out_rules, line(false, r.svc_port, r.local_port, true));
        }
    }
    std::string t;
    const std::string table{kNftTable};
    t += "table inet " + table + " {}\n";
    t += "flush table inet " + table + "\n";
    t += "table inet " + table + " {\n";
    auto chain = [&](std::string_view name, const std::vector<std::string>& rules) {
        t += std::format("  chain {} {{\n", name);
        t += std::format("    type filter hook {} priority -100; policy drop;\n", name);
        for (const auto& r : rules)
            t += "    " + r + "\n";
        t += "  }\n";
    };
    chain("input", in_rules);
    chain("output", out_rules);
    chain("forward", {});
    t += "}\n";
    return t;
}

[[nodiscard]] inline std::vector<std::string> nft_apply_argv(std::string_view path) {
    return {std::string{kNftPath}, "-f", std::string{path}};
}
[[nodiscard]] inline std::vector<std::string> nft_delete_argv() {
    return {std::string{kNftPath}, "delete", "table", "inet", std::string{kNftTable}};
}
[[nodiscard]] inline std::vector<std::string> nft_list_argv() {
    return {std::string{kNftPath}, "list", "table", "inet", std::string{kNftTable}};
}

struct NftChainRow {
    std::string name;
    std::string hook;
    std::string policy;
};
struct NftTableListing {
    bool found = false;
    std::vector<NftChainRow> chains;
};

/// `nft list table inet yuzu_quarantine` -> the chains and their hook/policy.
[[nodiscard]] inline NftTableListing parse_nft_list_table(std::string_view text) {
    NftTableListing out;
    NftChainRow* cur = nullptr;
    for (const auto raw : detail::split(text, '\n')) {
        const auto line = detail::trim(raw);
        if (line.starts_with("table inet ") && line.find(kNftTable) != line.npos) {
            out.found = true;
            continue;
        }
        if (!out.found)
            continue;
        if (line.starts_with("chain ") && line.back() == '{') {
            const auto name = detail::trim(line.substr(6, line.size() - 7));
            out.chains.push_back({std::string{name}, {}, {}});
            cur = &out.chains.back();
            continue;
        }
        if (cur && line.starts_with("type ")) {
            if (const auto h = line.find(" hook "); h != line.npos) {
                auto rest = line.substr(h + 6);
                cur->hook = std::string{rest.substr(0, rest.find(' '))};
            }
            if (const auto p = line.find("policy "); p != line.npos) {
                auto rest = line.substr(p + 7);
                const auto end = rest.find_first_of("; ");
                cur->policy = std::string{rest.substr(0, end)};
            }
        }
    }
    return out;
}

/// Our table is enforcing iff all three base chains exist at policy drop.
[[nodiscard]] inline bool nft_listing_enforcing(const NftTableListing& l) {
    if (!l.found)
        return false;
    for (const std::string_view want : {"input", "output", "forward"}) {
        const auto it = std::find_if(l.chains.begin(), l.chains.end(),
                                     [&](const NftChainRow& c) { return c.name == want; });
        if (it == l.chains.end() || it->hook != want || it->policy != "drop")
            return false;
    }
    return true;
}

/// A failed `nft delete table` / `nft list table` of an already-absent table is a
/// clean release, not an error -- but only when NFT said so. The runner merges
/// stderr, so the text of `sudo` (`sudo: unable to ... No such file or directory`)
/// or the loader (`error while loading shared libraries: libnftables.so.1: cannot
/// open shared object file: No such file or directory`) must never read as "the
/// table is gone" while it is still in force. nft's own errors are lines that
/// START with `Error:` (`Error: No such file or directory` from a list,
/// `Error: Could not process rule: No such file or directory` from a delete);
/// both are accepted, anything else is not.
[[nodiscard]] inline bool nft_output_means_absent(std::string_view out) {
    for (const auto raw : detail::split(out, '\n')) {
        const auto line = detail::trim(raw);
        if (!line.starts_with("Error:"))
            continue;
        if (line.find("No such file or directory") != line.npos ||
            line.find("does not exist") != line.npos)
            return true;
    }
    return false;
}

// ── Linux: iptables generation chains ───────────────────────────────────────

[[nodiscard]] inline std::string ipt_chain(std::uint32_t gen) {
    return std::format("{}{}", kIptablesChainPrefix, gen);
}
[[nodiscard]] inline std::string ipt_fwd_chain(std::uint32_t gen) { return ipt_chain(gen) + "-f"; }

using Argv = std::vector<std::string>;

/// The rules of one generation chain for one address family. INPUT and OUTPUT
/// share the chain (direction is implicit in which address is local), FORWARD
/// jumps to a chain holding only a DROP.
[[nodiscard]] inline std::vector<Argv> iptables_build_plan(const AllowSet& set,
                                                           std::string_view tool,
                                                           std::uint32_t gen, bool v6) {
    std::vector<Argv> plan;
    const std::string chain = ipt_chain(gen);
    const std::string fwd = ipt_fwd_chain(gen);
    auto cmd = [&](std::initializer_list<std::string_view> args) {
        Argv a{std::string{tool}};
        for (const auto x : args)
            a.emplace_back(x);
        return a;
    };
    plan.push_back(cmd({"-N", chain}));
    auto append = [&](std::vector<std::string> rule) {
        Argv a{std::string{tool}, "-A", chain};
        for (auto& x : rule)
            a.push_back(std::move(x));
        if (std::find(plan.begin(), plan.end(), a) == plan.end())
            plan.push_back(std::move(a));
    };
    for (const auto& r : flatten(set)) {
        if (r.kind == RuleKind::loopback) {
            append({"-i", "lo", "-j", "ACCEPT"});
            append({"-o", "lo", "-j", "ACCEPT"});
            continue;
        }
        if (r.kind == RuleKind::nd) {
            if (!v6)
                continue;
            // 133-136: router/neighbour solicit and advert. 137 (redirect) is not needed
            // for neighbour discovery and would let a router steer traffic.
            for (int t = 133; t <= 136; ++t)
                append({"-p", "icmpv6", "--icmpv6-type", std::to_string(t), "-j", "ACCEPT"});
            continue;
        }
        if (!r.any_addr && r.ip.v6 != v6)
            continue;
        if (r.any_addr && r.v6 != v6)
            continue;
        const std::string l4{l4_name(r.l4)};
        // `flags` is empty, or the two tcp-flags arguments (mask, comparison).
        auto rule = [&](bool match_src, int sport, int dport,
                        std::vector<std::string> flags = {}) {
            std::vector<std::string> a;
            if (!r.any_addr) {
                a.push_back(match_src ? "-s" : "-d");
                a.push_back(rule_addr_text(r));
            }
            a.push_back("-p");
            a.push_back(l4);
            if (sport > 0) {
                a.push_back("--sport");
                a.push_back(std::to_string(sport));
            }
            if (dport > 0) {
                a.push_back("--dport");
                a.push_back(std::to_string(dport));
            }
            if (!flags.empty()) {
                a.push_back("--tcp-flags");
                for (auto& f : flags)
                    a.push_back(std::move(f));
            }
            a.push_back("-j");
            a.push_back("ACCEPT");
            return a;
        };
        // A TCP REPLY refuses a bare SYN (see nft_ruleset_text). `! --syn` cannot be
        // an argv token (`!` is outside the charset that confines the privileged
        // call), so the same set is two positive rules: ACK set (SYN-ACK, ACK, FIN-ACK,
        // data) or RST set; a bare SYN matches neither. Same refusal as
        // kNftReplyFlagsMatch (SYN|RST and RST pass on both legs; see the note there for
        // the one class of non-reply segment the two spell differently).
        auto reply = [&](bool match_src, int sport, int dport) {
            if (r.l4 != Proto::tcp) {
                append(rule(match_src, sport, dport));
                return;
            }
            append(rule(match_src, sport, dport, {"ACK", "ACK"}));
            append(rule(match_src, sport, dport, {"RST", "RST"}));
        };
        if (r.dir == Dir::out) {
            append(rule(false, r.local_port, r.svc_port));
            reply(true, r.svc_port, r.local_port);
        } else {
            append(rule(true, r.local_port, r.svc_port));
            reply(false, r.svc_port, r.local_port);
        }
    }
    plan.push_back(Argv{std::string{tool}, "-A", chain, "-j", "DROP"});
    plan.push_back(cmd({"-N", fwd}));
    plan.push_back(Argv{std::string{tool}, "-A", fwd, "-j", "DROP"});
    return plan;
}

[[nodiscard]] inline std::optional<std::uint32_t> ipt_chain_gen(std::string_view name) {
    if (!name.starts_with(kIptablesChainPrefix))
        return std::nullopt;
    auto rest = name.substr(kIptablesChainPrefix.size());
    if (rest.size() > 2 && rest.substr(rest.size() - 2) == "-f")
        rest.remove_suffix(2);
    const auto v = detail::parse_uint(rest, 0x7fffffff);
    if (!v)
        return std::nullopt;
    return static_cast<std::uint32_t>(*v);
}

/// What `iptables -S` shows of us.
inline constexpr std::array<std::string_view, 3> kIptBuiltins{"INPUT", "OUTPUT", "FORWARD"};

struct IptablesListing {
    std::vector<std::string> chains;                          // yuzu-fwq-* user chains
    std::vector<std::pair<std::string, std::string>> jumps;   // {builtin, our chain}
    std::uint32_t max_gen = 0;
    /// The target of the FIRST `-A <builtin>` rule of INPUT / OUTPUT / FORWARD, empty
    /// when that rule has no `-j` (or the chain has no rule). A jump of ours that is
    /// present but not first does not govern: dockerd re-inserts its own FORWARD jump
    /// at position 1 on restart, ahead of our DROP.
    std::array<std::string, 3> first_target{};
    /// Our generation chains whose LAST rule is `-A <chain> -j DROP`. A jump to a
    /// chain that is referenced but EMPTY (the jump delete failed under xtables lock
    /// contention while the flush succeeded) blocks nothing, so a jump alone is not
    /// enforcement.
    std::vector<std::string> dropping;
    [[nodiscard]] bool first_is_ours(std::size_t builtin) const {
        return builtin < first_target.size() && ipt_chain_gen(first_target[builtin]).has_value();
    }
    /// The first rule of the built-in chain jumps to one of our chains AND that chain
    /// still ends in the DROP: the only state that denies anything we can read. It does not
    /// prove that nothing ahead of the DROP accepts: a root-written ACCEPT inserted before
    /// it, or a conditional first rule, still reads enforcing (the pf leg documents the same
    /// limit for a `pass quick` ahead of its anchor).
    [[nodiscard]] bool first_is_ours_and_denies(std::size_t builtin) const {
        return first_is_ours(builtin) &&
               std::find(dropping.begin(), dropping.end(), first_target[builtin]) != dropping.end();
    }
};

[[nodiscard]] inline IptablesListing parse_iptables_listing(std::string_view text) {
    IptablesListing out;
    std::array<bool, 3> seen_first{};
    for (const auto raw : detail::split(text, '\n')) {
        const auto line = detail::trim(raw);
        const auto f = detail::split(line, ' ');
        if (f.size() == 2 && f[0] == "-N") {
            if (const auto g = ipt_chain_gen(f[1])) {
                out.chains.emplace_back(f[1]);
                out.max_gen = std::max(out.max_gen, *g);
            }
        } else if (f.size() == 4 && f[0] == "-A" && f[2] == "-j") {
            if (ipt_chain_gen(f[3]))
                out.jumps.emplace_back(std::string{f[1]}, std::string{f[3]});
        }
        // The terminal DROP of one of OUR generation chains (`-A yuzu-fwq-N -j DROP`;
        // the allow rules in front of it carry more fields). `-S` lists a chain's rules
        // in order, so every later rule of the chain withdraws the claim: a DROP that
        // something was appended after is not terminal.
        if (f.size() >= 2 && f[0] == "-A" && ipt_chain_gen(f[1])) {
            std::erase(out.dropping, std::string{f[1]});
            if (f.size() == 4 && f[2] == "-j" && f[3] == "DROP")
                out.dropping.emplace_back(std::string{f[1]});
        }
        // The first rule of each built-in chain, whatever it is: `-S` lists a chain's
        // rules in order, so the first `-A <builtin>` line is the one that governs.
        if (f.size() >= 2 && f[0] == "-A") {
            for (std::size_t b = 0; b < kIptBuiltins.size(); ++b) {
                if (f[1] != kIptBuiltins[b] || seen_first[b])
                    continue;
                seen_first[b] = true;
                for (std::size_t i = 2; i + 1 < f.size(); ++i)
                    if (f[i] == "-j")
                        out.first_target[b] = std::string{f[i + 1]};
            }
        }
    }
    return out;
}

/// The root-owned helper the sudoers file grants in place of iptables, ip6tables and a file-taking
/// nft (#7634): `scripts/install-agent-user.sh` writes it (root:root 0755) and names this path in
/// sudoers with no argument and no wildcard. An agent that is not root never runs those tools
/// itself. This is the Linux path; kFwHelperPathMacos is the macOS one, for the pf anchor load.
inline constexpr std::string_view kFwHelperPath = "/usr/local/sbin/yuzu-fw-helper";

/// The same helper as the installer writes it on macOS (root:wheel 0755, in the directory Apple
/// keeps root-run helpers in), named in sudoers with no argument and no wildcard. It carries the
/// pf anchor load (`pf load <staged file>`); a macOS agent that is not root never runs `pfctl -f`
/// itself.
inline constexpr std::string_view kFwHelperPathMacos = "/Library/PrivilegedHelperTools/yuzu-fw-helper";

/// How a leg reaches the privileged tool. `helper`: through the root-owned helper (kFwHelperPath on
/// Linux, kFwHelperPathMacos on macOS), the one program the sudoers file lets a non-root agent run
/// for the work that takes a file name or a variable argument. `direct`: the agent is root, which
/// sudo_wrap already treats as needing no sudo and which has no sudoers grant to bound, so the leg
/// runs the tool itself and does not need the helper installed. A static decision on the euid,
/// made by the shell (make_leg) and passed in; this header never reads the euid, and a leg is
/// never built without saying which.
enum class ToolAccess : std::uint8_t { direct, helper };

/// The argv that has the helper load a staged nft ruleset (`<helper> nft load <staged file>`). The
/// path is checked by Exec::call_staged like any staged path, and again by the helper, which
/// accepts only `.../firewall-staging/yuzu-fwq-<token>.nft` and then only the ruleset text that
/// nft_ruleset_text emits (the staging name is the stem and suffix NftLeg::apply hands to its
/// Stage).
[[nodiscard]] inline std::vector<std::string> nft_helper_load_argv(std::string_view path) {
    return {std::string{kFwHelperPath}, "nft", "load", std::string{path}};
}

/// The macOS twin: the argv that has the helper load a staged pf anchor ruleset
/// (`<helper> pf load <staged file>`). The helper accepts only
/// `.../firewall-staging/yuzu-fwq-<token>.pf` (the stem and suffix PfLeg::apply hands to its
/// Stage) and then only the ruleset text pf_anchor_ruleset emits; it loads it into the one anchor
/// kPfAnchor, which is its own literal.
[[nodiscard]] inline std::vector<std::string> pf_helper_load_argv(std::string_view path) {
    return {std::string{kFwHelperPathMacos}, "pf", "load", std::string{path}};
}

namespace detail {

/// `yuzu-fwq-<generation>[-f]`: the generation is 1 to 10 digits and at most 0x7fffffff.
[[nodiscard]] inline bool helper_ours(std::string_view c) {
    if (!c.starts_with(kIptablesChainPrefix))
        return false;
    auto gen = c.substr(kIptablesChainPrefix.size());
    if (gen.ends_with("-f"))
        gen.remove_suffix(2);
    return is_digits(gen, 1, 10) && parse_uint(gen, 0x7fffffff).has_value();
}

/// The chain a jump of ours sits in (a `-D` takes it from the `-S` listing): 1 to 28 token
/// characters, not starting with `-`.
[[nodiscard]] constexpr bool helper_from_chain(std::string_view c) noexcept {
    return c.size() <= 28 && !c.starts_with('-') && is_safe_token(c);
}

/// Plain decimal 1 to 65535: no sign, no leading zero.
[[nodiscard]] inline bool helper_port(std::string_view p) {
    return is_digits(p, 1, 5) && p.front() != '0' && parse_uint(p, 65535).has_value();
}

/// An IPv4 literal (four decimal parts of 0 to 255, no leading zero: parse_ipv4) or an IPv6 literal
/// (lower-case hex and colons, two or more colons, no `:::`), then an optional `/<1 to 3 digits>`
/// with no leading zero (`0` alone is allowed) and not above 32 or 128; at most 43 characters in
/// all. The IPv4 half is a full parse, so no host name and no out-of-range quad (`999.1.1.1`) can
/// pass for an address; the IPv6 half stays a charset-and-shape check (a name has no two colons
/// and no all-hex-and-colon form the tool would resolve).
[[nodiscard]] inline bool helper_addr(std::string_view t) {
    if (t.size() > 43)
        return false;
    auto addr = t;
    std::string_view prefix;
    bool has_prefix = false;
    if (const auto slash = t.find('/'); slash != std::string_view::npos) {
        addr = t.substr(0, slash);
        prefix = t.substr(slash + 1);
        has_prefix = true;
        if (!is_digits(prefix, 1, 3) || (prefix.size() > 1 && prefix.front() == '0'))
            return false;
    }
    const auto colons = static_cast<std::size_t>(std::count(addr.begin(), addr.end(), ':'));
    std::int64_t limit = 0;
    if (colons >= 2) {
        if (addr.find_first_not_of("0123456789abcdef:") != std::string_view::npos ||
            addr.find(":::") != std::string_view::npos)
            return false;
        limit = 128;
    } else if (colons == 1) {
        return false;
    } else {
        if (!parse_ipv4(addr))
            return false;
        limit = 32;
    }
    return !has_prefix || parse_uint(prefix, limit).has_value();
}

/// The tokens of an `-A <ours>` rule: one of `-j DROP`, `-i lo -j ACCEPT`, `-o lo -j ACCEPT`,
/// `-p icmpv6 --icmpv6-type 133..136 -j ACCEPT`, or
/// `[-s|-d <addr>] -p tcp|udp [--sport <p>] [--dport <p>] [--tcp-flags ACK ACK|RST RST] -j ACCEPT`
/// (the flags only with tcp): exactly what iptables_build_plan emits.
[[nodiscard]] inline bool helper_rule(const Argv& a, std::size_t first) {
    const std::size_t n = a.size() - first;
    const auto at = [&](std::size_t i) -> std::string_view { return a[first + i]; };
    if (n < 2)
        return false;
    if (at(0) == "-j")
        return n == 2 && at(1) == "DROP";
    if (at(0) == "-i" || at(0) == "-o")
        return n == 4 && at(1) == "lo" && at(2) == "-j" && at(3) == "ACCEPT";
    std::size_t i = 0;
    bool has_addr = false;
    if (at(0) == "-s" || at(0) == "-d") {
        if (!helper_addr(at(1)))
            return false;
        has_addr = true;
        i = 2;
    }
    if (n < i + 4 || at(i) != "-p")
        return false;
    const auto proto = at(i + 1);
    if (proto == "icmpv6") {
        const auto type = at(i + 3);
        return !has_addr && n == 6 && at(i + 2) == "--icmpv6-type" &&
               (type == "133" || type == "134" || type == "135" || type == "136") &&
               at(i + 4) == "-j" && at(i + 5) == "ACCEPT";
    }
    if (proto != "tcp" && proto != "udp")
        return false;
    i += 2;
    for (const std::string_view opt : {"--sport", "--dport"}) {
        if (i + 1 < n && at(i) == opt) {
            if (!helper_port(at(i + 1)))
                return false;
            i += 2;
        }
    }
    if (i + 2 < n && at(i) == "--tcp-flags") {
        if (proto != "tcp" || at(i + 1) != at(i + 2) || (at(i + 1) != "ACK" && at(i + 1) != "RST"))
            return false;
        i += 3;
    }
    return n == i + 2 && at(i) == "-j" && at(i + 1) == "ACCEPT";
}

} // namespace detail

/// The argv that runs one iptables / ip6tables plan command through the root-owned helper
/// (`<helper> iptables|ip6tables <the plan's tokens after the tool>`), or nothing when the plan argv
/// is not one of the shapes the helper accepts. This is the SINGLE statement of those shapes on the
/// agent side; the helper (scripts/install-agent-user.sh) enforces the same grammar itself, and
/// tests/test_legacy_quarantine_plugin_removed_lexical.py runs it against the same cases.
///   {tool, -S}                                      list
///   {tool, -N, ours}                                create a generation chain
///   {tool, -A, ours, rule...}                       append a rule (helper_rule) to a generation chain
///   {tool, -I, INPUT|OUTPUT|FORWARD, 1, -j, ours}   insert the jump at the head
///   {tool, -D, chain, -j, ours}                     remove a jump (the chain comes from the listing)
///   {tool, -F, ours} / {tool, -X, ours}             flush / delete a generation chain
/// where `tool` is `kIptablesPath` or `kIp6tablesPath` and `ours` is a `yuzu-fwq-<gen>[-f]` chain.
/// Anything else (-P, a bare -F, -A on a built-in chain, -t raw, -m, an option glued to a value,
/// another tool) yields nothing. Every call of the iptables leg goes through here; a refusal is
/// `unsafe_argv` and nothing is spawned.
[[nodiscard]] inline std::optional<Argv> iptables_helper_argv(const Argv& plan) {
    if (plan.size() < 2)
        return std::nullopt;
    std::string_view family;
    if (plan[0] == kIptablesPath)
        family = "iptables";
    else if (plan[0] == kIp6tablesPath)
        family = "ip6tables";
    else
        return std::nullopt;
    const std::string& op = plan[1];
    const std::size_t n = plan.size();
    bool ok = false;
    if (op == "-S")
        ok = n == 2;
    else if (op == "-N" || op == "-F" || op == "-X")
        ok = n == 3 && detail::helper_ours(plan[2]);
    else if (op == "-A")
        ok = n >= 5 && detail::helper_ours(plan[2]) && detail::helper_rule(plan, 3);
    else if (op == "-I")
        ok = n == 6 && (plan[2] == "INPUT" || plan[2] == "OUTPUT" || plan[2] == "FORWARD") &&
             plan[3] == "1" && plan[4] == "-j" && detail::helper_ours(plan[5]);
    else if (op == "-D")
        ok = n == 5 && detail::helper_from_chain(plan[2]) && plan[3] == "-j" &&
             detail::helper_ours(plan[4]);
    if (!ok)
        return std::nullopt;
    Argv out;
    out.reserve(n + 1);
    out.emplace_back(kFwHelperPath);
    out.emplace_back(family);
    out.insert(out.end(), plan.begin() + 1, plan.end());
    return out;
}

/// Insert the new generation's jumps. The caller removes the old generation
/// only after these succeed, so both chains exist during the swap and the new
/// one (first in each built-in chain) governs from the first insert.
[[nodiscard]] inline std::vector<Argv> iptables_activate_plan(std::string_view tool,
                                                              std::uint32_t gen) {
    return {Argv{std::string{tool}, "-I", "INPUT", "1", "-j", ipt_chain(gen)},
            Argv{std::string{tool}, "-I", "OUTPUT", "1", "-j", ipt_chain(gen)},
            Argv{std::string{tool}, "-I", "FORWARD", "1", "-j", ipt_fwd_chain(gen)}};
}

/// Remove every yuzu-fwq-* generation EXCEPT `keep_gen` (0: remove all): jumps
/// first, then flush and delete the chains.
[[nodiscard]] inline std::vector<Argv> iptables_remove_plan(std::string_view tool,
                                                            const IptablesListing& listing,
                                                            std::uint32_t keep_gen) {
    std::vector<Argv> plan;
    auto kept = [&](const std::string& chain) {
        const auto g = ipt_chain_gen(chain);
        return keep_gen != 0 && g && *g == keep_gen;
    };
    for (const auto& [from, to] : listing.jumps)
        if (!kept(to))
            plan.push_back(Argv{std::string{tool}, "-D", from, "-j", to});
    for (const auto& c : listing.chains) {
        if (kept(c))
            continue;
        plan.push_back(Argv{std::string{tool}, "-F", c});
        plan.push_back(Argv{std::string{tool}, "-X", c});
    }
    return plan;
}

// ── macOS: pf anchor (pure pieces; the leg itself is PfLeg, below) ───────────

inline constexpr std::string_view kPfctlPath = "/sbin/pfctl";

/// The sub-anchor ruleset (design note section 2.2). Every rule is `quick`.
///  - `no nat all` / `no rdr all` come first: Apple's main ruleset has
///    `nat-anchor`/`rdr-anchor "com.apple/*"`, translation is first-match, and a
///    `nat pass` / `rdr pass` in another anchor would otherwise skip the filter.
///    Translation rules must precede filter rules in a pf file.
///  - Loopback is `no state`, first among the filter rules: there is no lo0 state
///    to die (the commit 672896112 incident class).
///  - The control channel is STATELESS in both directions. A state rebuilt from a
///    mid-stream packet (`flags any`) lacks the TCP window-scaling factor and
///    would stall the live stream after the state flush; with `no state` the
///    flush cannot touch it, and `flags S/SA` is not applied to a `no state` rule.
///  - DHCP leaves only toward the broadcast address: macOS lets an unprivileged
///    process bind below 1024, so `to any port 67` would be an exit to anything.
///    The reply direction stays `from any port 67` (inbound only, no exit).
///  - ICMPv6 neighbour discovery is 133-136; redirect (137) is not needed.
///  - `block drop quick all` is last so nothing later can override containment.
/// This text is also the grammar of the root-owned helper's `pf load` action
/// (scripts/install-agent-user.sh): it accepts exactly the line forms emitted here and rebuilds
/// every line itself, so a change to a line form is a change to the helper, and the golden text in
/// tests/unit/test_firewall_quarantine_parsers.cpp (kGoldenPfRuleset) is run through the helper's
/// own text by tests/test_legacy_quarantine_plugin_removed_lexical.py.
[[nodiscard]] inline std::string pf_anchor_ruleset(const AllowSet& set) {
    std::vector<std::string> lines;
    lines.emplace_back("no nat all");
    lines.emplace_back("no rdr all");
    lines.emplace_back("pass quick on lo0 all no state");
    for (const auto& r : flatten(set)) {
        switch (r.kind) {
        case RuleKind::loopback:
            break;
        case RuleKind::nd:
            lines.emplace_back("pass quick inet6 proto icmp6 icmp6-type { 133, 134, 135, 136 } "
                               "no state");
            break;
        case RuleKind::dhcp:
            lines.emplace_back("pass out quick inet proto udp from any port 68 to 255.255.255.255 "
                               "port 67 keep state");
            lines.emplace_back("pass in quick inet proto udp from any port 67 to any port 68 "
                               "keep state");
            break;
        case RuleKind::control: {
            const auto fam = r.ip.v6 ? "inet6" : "inet";
            const auto addr = rule_addr_text(r);
            lines.push_back(std::format("pass out quick {} proto tcp from any to {} port {} no state",
                                        fam, addr, r.svc_port));
            lines.push_back(std::format("pass in quick {} proto tcp from {} port {} to any no state",
                                        fam, addr, r.svc_port));
            break;
        }
        default: {
            std::string s = r.dir == Dir::out ? "pass out quick" : "pass in quick";
            s += r.ip.v6 ? " inet6" : " inet";
            s += std::format(" proto {}", l4_name(r.l4));
            const auto addr = rule_addr_text(r);
            if (r.dir == Dir::out) {
                s += std::format(" from any to {}", addr);
                if (r.svc_port > 0)
                    s += std::format(" port {}", r.svc_port);
            } else {
                s += std::format(" from {} to any", addr);
                if (r.svc_port > 0)
                    s += std::format(" port {}", r.svc_port);
            }
            s += " keep state";
            lines.push_back(std::move(s));
            break;
        }
        }
    }
    lines.emplace_back("block drop quick all");
    std::vector<std::string> unique;
    for (auto& l : lines)
        detail::add_unique(unique, std::move(l));
    std::string out;
    for (const auto& l : unique)
        out += l + "\n";
    return out;
}

[[nodiscard]] inline Argv pfctl_load_argv(std::string_view path) {
    return {std::string{kPfctlPath}, "-a", std::string{kPfAnchor}, "-f", std::string{path}};
}
[[nodiscard]] inline Argv pfctl_flush_states_argv() { return {std::string{kPfctlPath}, "-F", "states"}; }
[[nodiscard]] inline Argv pfctl_enable_argv() { return {std::string{kPfctlPath}, "-E"}; }
[[nodiscard]] inline Argv pfctl_release_argv(std::string_view token) {
    return {std::string{kPfctlPath}, "-X", std::string{token}};
}
/// Empty OUR anchor only. `-a <anchor> -F all` is not used: pfctl scopes only
/// rules, nat and tables by anchor; `-F states`, `Sources`, `info` and `osfp` are
/// global whatever `-a` says, so `-F all` would cut every host connection a second
/// time at release and zero the global counters.
[[nodiscard]] inline Argv pfctl_flush_anchor_rules_argv() {
    return {std::string{kPfctlPath}, "-a", std::string{kPfAnchor}, "-F", "rules"};
}
[[nodiscard]] inline Argv pfctl_flush_anchor_nat_argv() {
    return {std::string{kPfctlPath}, "-a", std::string{kPfAnchor}, "-F", "nat"};
}
[[nodiscard]] inline Argv pfctl_info_argv() { return {std::string{kPfctlPath}, "-s", "info"}; }
[[nodiscard]] inline Argv pfctl_rules_argv() { return {std::string{kPfctlPath}, "-s", "rules"}; }
/// The state and rules reads' top-level anchor list. Not pfctl_siblings_argv: `-a com.apple -s
/// Anchors` lists only the com.apple children, a different answer with its own grant line.
[[nodiscard]] inline Argv pfctl_anchors_argv() { return {std::string{kPfctlPath}, "-s", "Anchors"}; }
[[nodiscard]] inline Argv pfctl_anchor_rules_argv() {
    return {std::string{kPfctlPath}, "-a", std::string{kPfAnchor}, "-s", "rules"};
}
[[nodiscard]] inline Argv pfctl_siblings_argv() {
    return {std::string{kPfctlPath}, "-a", std::string{kPfAnchorParent}, "-s", "Anchors"};
}
[[nodiscard]] inline Argv pfctl_references_argv() {
    return {std::string{kPfctlPath}, "-s", "References"};
}

/// `pfctl -E` reports the enable-reference token on stderr as `Token : <digits>`.
[[nodiscard]] inline std::optional<std::string> parse_pfctl_token(std::string_view text) {
    for (const auto raw : detail::split(text, '\n')) {
        const auto line = detail::trim(raw);
        if (!line.starts_with("Token"))
            continue;
        const auto colon = line.find(':');
        if (colon == std::string_view::npos)
            continue;
        const auto v = detail::trim(line.substr(colon + 1));
        if (detail::is_digits(v, 1, 24))
            return std::string{v};
    }
    return std::nullopt;
}

/// Live enable references from `pfctl -s References` ("pid/name of enabler,
/// token, timestamp", pfctl(8)). The column order is unverified on a live host
/// (design note, open question 3), so a line counts once when ANY of its fields
/// is a 15-24 digit decimal -- a token; a pid and an epoch timestamp are shorter.
[[nodiscard]] inline std::vector<std::string> parse_pf_references(std::string_view text) {
    std::vector<std::string> out;
    for (const auto raw : detail::split(text, '\n')) {
        std::string_view rest = detail::trim(raw);
        while (!rest.empty()) {
            const auto sp = rest.find_first_of(" \t");
            const auto field = rest.substr(0, sp);
            if (detail::is_digits(field, 15, 24)) {
                out.emplace_back(field);
                break;
            }
            if (sp == std::string_view::npos)
                break;
            rest = detail::trim(rest.substr(sp));
        }
    }
    return out;
}

/// Is Apple's wildcard anchor reference in the main ruleset (`pfctl -s rules`)?
/// Without it a sub-anchor is never evaluated: the quarantine would be dangling.
/// The WHOLE line must match: a qualified `anchor "com.apple/*" on en0 ...` only
/// covers one interface, so a prefix match would call it live. A reference is
/// necessary, not sufficient (a `pass quick` before it still wins).
[[nodiscard]] inline bool pf_anchor_referenced(std::string_view rules_text) {
    for (const auto raw : detail::split(rules_text, '\n')) {
        const auto line = detail::trim(raw);
        if (line == "anchor \"com.apple/*\" all" ||
            line == "anchor \"com.apple/000.yuzu_quarantine\" all")
            return true;
    }
    return false;
}

/// Does our anchor hold the containment? (`pfctl -a <anchor> -s rules`): the
/// closing `block drop quick all` is there. An empty anchor reads as absent.
[[nodiscard]] inline bool pf_anchor_enforcing(std::string_view anchor_rules_text) {
    for (const auto raw : detail::split(anchor_rules_text, '\n'))
        if (detail::trim(raw).starts_with("block drop quick all"))
            return true;
    return false;
}

/// Siblings of our anchor under `com.apple` that pf evaluates BEFORE it, from
/// `pfctl -a com.apple -s Anchors`. A line counts only if it is one token that is
/// a direct child (`com.apple/<leaf>` or a bare `<leaf>`); anything else (a
/// banner, a deeper path) is ignored, so a misread cannot flag a healthy host.
/// The printed form is unverified on a live host (design note, open question 6).
[[nodiscard]] inline std::vector<std::string> pf_siblings_before(std::string_view anchors_text) {
    std::vector<std::string> out;
    constexpr std::string_view prefix = "com.apple/";
    for (const auto raw : detail::split(anchors_text, '\n')) {
        auto name = detail::trim(raw);
        if (name.empty() || name.find_first_of(" \t") != std::string_view::npos)
            continue;
        if (name.starts_with(prefix))
            name.remove_prefix(prefix.size());
        if (name.find('/') != std::string_view::npos || !is_safe_token(name))
            continue;
        if (name < kPfAnchorLeaf)
            out.emplace_back(name);
    }
    std::sort(out.begin(), out.end());
    return out;
}

[[nodiscard]] inline bool pf_enabled(std::string_view info_text) {
    for (const auto raw : detail::split(info_text, '\n'))
        if (detail::trim(raw).starts_with("Status: Enabled"))
            return true;
    return false;
}

/// What the leg does about pf's enable reference (design note 2.4).
///  - enable: no token stored, or the token is from another boot (the kernel's
///    reference count reset at reboot, the token means nothing): take a fresh `-E`.
///  - reuse:  a token for THIS boot and pf is on: a second `-E` would take a
///    second reference we would then have to track.
///  - repair: a token for THIS boot but pf is OFF: someone ran `pfctl -d`, so the
///    token is dead. Release it best-effort (it may be gone) and take a fresh `-E`.
enum class PfEnablePlan : std::uint8_t { enable, reuse, repair };

[[nodiscard]] inline PfEnablePlan pf_enable_plan(const OsPayload& os, std::string_view current_boot,
                                                 bool pf_is_enabled) noexcept {
    if (os.pf_token.empty() || os.boot_time != current_boot)
        return PfEnablePlan::enable;
    return pf_is_enabled ? PfEnablePlan::reuse : PfEnablePlan::repair;
}

// ── Resolvers ───────────────────────────────────────────────────────────────

/// `nameserver` values of a resolv.conf (comments `#`/`;` ignored, duplicates
/// dropped, order kept). Entries are returned raw; build_allow_set validates.
[[nodiscard]] inline std::vector<std::string> parse_resolv_conf(std::string_view text) {
    std::vector<std::string> out;
    for (const auto raw : detail::split(text, '\n')) {
        auto line = detail::trim(raw);
        if (line.empty() || line.front() == '#' || line.front() == ';')
            continue;
        if (!line.starts_with("nameserver"))
            continue;
        line.remove_prefix(10);
        if (line.empty() || (line.front() != ' ' && line.front() != '\t'))
            continue;
        auto v = detail::trim(line);
        if (const auto c = v.find_first_of("#; \t"); c != std::string_view::npos)
            v = v.substr(0, c);
        if (v.empty())
            continue;
        if (std::find(out.begin(), out.end(), std::string{v}) == out.end())
            out.emplace_back(v);
    }
    return out;
}

/// The resolvers to allow. A loopback entry is a local stub (systemd-resolved's
/// 127.0.0.53) that forwards from THIS host to the real upstreams, so the real
/// upstream list (/run/systemd/resolve/resolv.conf) is followed one hop and
/// appended; the stub itself stays (loopback is allowed anyway). Capped.
[[nodiscard]] inline std::vector<std::string>
resolver_chain(std::string_view primary_text, std::string_view systemd_upstream_text) {
    auto out = parse_resolv_conf(primary_text);
    bool stub = false;
    for (const auto& r : out)
        if (const auto ip = parse_ip(r); ip && is_loopback(*ip))
            stub = true;
    if (stub)
        for (auto& u : parse_resolv_conf(systemd_upstream_text)) {
            const auto ip = parse_ip(u);
            if (ip && is_loopback(*ip))
                continue;
            if (std::find(out.begin(), out.end(), u) == out.end())
                out.push_back(std::move(u));
        }
    if (out.size() > kMaxResolvers)
        out.resize(kMaxResolvers);
    return out;
}

// ── The injected OS seam ────────────────────────────────────────────────────

/// A command's outcome, independent of the agent's runner type so the core
/// stays free of it. `ok()` is the only success.
struct ToolResult {
    bool ran = false;
    int exit_code = -1;
    bool timed_out = false;
    bool truncated = false;
    std::string output;
    [[nodiscard]] bool ok() const noexcept {
        return ran && exit_code == 0 && !timed_out && !truncated;
    }
};

using Runner = std::function<ToolResult(const Argv& argv, std::chrono::milliseconds budget)>;
using TcpProbe =
    std::function<ProbeOutcome(const std::string& ip, int port, std::chrono::milliseconds timeout)>;

/// A staged ruleset file; `keepalive` owns its deletion. `dir` is the private
/// staging directory the file was created in (is_safe_staged_path checks the path
/// against it).
struct StagedFile {
    std::string path;
    std::shared_ptr<void> keepalive;
    std::string dir;
};
using Stage = std::function<std::optional<StagedFile>(std::string_view stem,
                                                      std::string_view suffix,
                                                      std::string_view contents)>;
/// Status read of our nft table over netlink; nullopt when it was refused.
using NftChainReader = std::function<std::optional<NftTableListing>()>;
using PersistOs = std::function<bool(const OsPayload&)>;
/// macOS: the current boot's identity (`kern.boottime`), or nullopt when unreadable.
using BootTime = std::function<std::optional<std::string>()>;

/// One operation's deadline (kOperationBudget bounds the apply plan). The undo of
/// a failed initial apply gets a fresh one and the verification a fresh
/// kVerifyBudget (see fresh()), so one quarantine is bounded by about 60 s + 10 s
/// when it succeeds and 60 s + 10 s + 60 s when it fails and is undone; a boot-time
/// re-apply by the first two. The clock is injectable so a test advances it from a
/// fake runner instead of sleeping.
class Deadline {
public:
    using Clock = std::chrono::steady_clock;
    using NowFn = std::function<Clock::time_point()>;

    explicit Deadline(std::chrono::milliseconds budget = kOperationBudget, NowFn now = {})
        : now_(now ? std::move(now) : NowFn{[] { return Clock::now(); }}), end_(now_() + budget) {}

    [[nodiscard]] std::chrono::milliseconds remaining() const {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(end_ - now_());
        return left.count() > 0 ? left : std::chrono::milliseconds{0};
    }
    [[nodiscard]] bool expired() const { return remaining().count() <= 0; }
    [[nodiscard]] std::chrono::milliseconds cap(std::chrono::milliseconds per_call) const {
        return std::min(per_call, remaining());
    }
    /// A new deadline on the same clock. Cleanup and verification get their own
    /// budget so a slow apply cannot starve the step that makes it safe.
    [[nodiscard]] Deadline fresh(std::chrono::milliseconds budget) const { return Deadline(budget, now_); }

private:
    NowFn now_;
    Clock::time_point end_;
};

inline constexpr std::chrono::milliseconds kVerifyBudget{10'000};

struct StepResult {
    bool ok = false;
    std::string reason;  // token on failure
    std::string detail;  // sanitized first line of tool output, optional
    bool partial = false; // applied, but not completely (e.g. rules_not_disabled)
    /// The step failed before the leg's first write attempt, to the host or to its own stored
    /// keys. Read only by apply_and_verify, which then refuses without a rollback: there is
    /// nothing to undo, and a removal would take out a containment this apply did not make.
    bool untouched = false;
    std::vector<std::string> notes;

    [[nodiscard]] static StepResult success() {
        StepResult r;
        r.ok = true;
        return r;
    }
    [[nodiscard]] static StepResult fail(std::string reason, std::string detail = {}) {
        StepResult r;
        r.reason = std::move(reason);
        r.detail = std::move(detail);
        return r;
    }
};

enum class OsState : std::uint8_t { enforcing, not_enforcing, unreadable };
struct LegStatus {
    OsState state = OsState::unreadable;
    bool partial = false;
    std::string reason; // policy_not_blocking | pf_disabled | anchor_not_referenced | ...
    /// False when re-applying cannot repair what is wrong (a dangling anchor, a
    /// sibling that sorts first): a retried `quarantine` then answers
    /// `degraded|<reason>` instead of re-applying, which would flush every pf
    /// state again on each retry.
    bool reapply_helps = true;
    std::vector<std::string> notes;
};

/// The master-switch part of a Windows status read. A verdict other than `ok`
/// settles the status and returns true: a switched-off profile makes every rule
/// and the default block inert, so nothing is enforced and re-applying cannot help
/// (it refuses the same way); a host under Group Policy or MDM enforces nothing of ours
/// and re-applying cannot help either (`gpo_override`, `reapply_helps=false` keeps
/// the repair tick from looping); an unreadable switch or policy store is
/// unreadable, never a guess either way. Every verdict that names a profile adds
/// `note|firewall_profile=<Profile>`; a `gpo_override` only the COM state saw names none.
/// Returns false when the switch is on everywhere, no policy controls a profile, and
/// the read goes on.
[[nodiscard]] inline bool win_switch_status(const WinSwitchVerdict& v, LegStatus& st) {
    if (v.kind == WinSwitchVerdict::Kind::ok)
        return false;
    if (v.profile_named)
        st.notes.push_back(std::format("firewall_profile={}", kWinProfileLabels[v.profile]));
    if (v.kind == WinSwitchVerdict::Kind::unreadable) {
        st.state = OsState::unreadable;
        return true;
    }
    st.state = OsState::not_enforcing;
    st.reason = v.kind == WinSwitchVerdict::Kind::gpo_override ? "gpo_override" : "firewall_disabled";
    st.reapply_helps = false;
    return true;
}

/// What one OS mechanism can do. Windows implements it over COM in the plugin;
/// the nft, iptables and pf legs are implemented here over Runner.
class Leg {
public:
    virtual ~Leg() = default;
    [[nodiscard]] virtual BackendKind kind() const = 0;
    /// A reason to refuse before any mutation (the iptables leg without a usable IPv6
    /// path; the Windows leg when the firewall is switched off or under policy).
    [[nodiscard]] virtual std::optional<std::string> preflight(Deadline& dl) = 0;
    /// Make `next` the effective generation. On failure the previously effective
    /// generation must still be in force (an initial apply may leave partial
    /// state, which the caller removes with remove() unless the result is
    /// `untouched`). A leg that cannot meet
    /// that after its commit point (the pf anchor load) reports success with
    /// `partial` for an update (`prev_gen != 0`), so the record and the output
    /// describe what is in force. `prev_gen == 0` means only "the driver rolls an
    /// initial apply back to absence on failure": a convergence or a recovery
    /// never does, so it passes the generation it replaces (replaced_generation).
    [[nodiscard]] virtual StepResult apply(const AllowSet& next, std::uint32_t gen,
                                           std::uint32_t prev_gen, OsPayload& os, Deadline& dl,
                                           const PersistOs& persist) = 0;
    /// Remove everything this leg created and restore what it replaced. Idempotent.
    [[nodiscard]] virtual StepResult remove(OsPayload& os, Deadline& dl) = 0;
    [[nodiscard]] virtual LegStatus read_status(const OsPayload& os, Deadline& dl) = 0;
};

/// A plugin-KV key's presence as the C ABI reports it (`yuzu_ctx_storage_exists`:
/// 0 present, 1 absent, negative on error). A fault is `unknown` and must never be
/// folded into `absent`: acting on an absent record or restore image means starting
/// a fresh generation-1 record over the stored one, skipping the re-apply at start,
/// or restoring a prior policy from nothing.
enum class KvPresence : std::uint8_t { present, absent, unknown };

[[nodiscard]] constexpr KvPresence kv_presence(int abi_rc) noexcept {
    if (abi_rc == 0)
        return KvPresence::present;
    if (abi_rc == 1)
        return KvPresence::absent;
    return KvPresence::unknown;
}

/// What a release does about the captured profile-policy image. Only a CONFIRMED absence may
/// fall back to the OS default; an image that is present but cannot be parsed (an old v=1, a
/// malformed v=2, a get that failed after the presence read) is as unknown as a failed presence
/// read: restoring the OS default over it would silently weaken a hardened policy.
enum class PriorImageStep : std::uint8_t { restore_image, fallback_no_image, unreadable_image, unknown_presence };

[[nodiscard]] constexpr PriorImageStep prior_image_step(KvPresence presence, bool parsed) noexcept {
    switch (presence) {
    case KvPresence::present:
        return parsed ? PriorImageStep::restore_image : PriorImageStep::unreadable_image;
    case KvPresence::absent:
        return PriorImageStep::fallback_no_image;
    default:
        return PriorImageStep::unknown_presence;
    }
}

struct StateLoad {
    enum class Kind : std::uint8_t { absent, ok, unreadable } kind = Kind::absent;
    QuarantineState state;
};

class StateStore {
public:
    virtual ~StateStore() = default;
    [[nodiscard]] virtual StateLoad load() = 0;
    [[nodiscard]] virtual bool save(const QuarantineState& s) = 0;
    [[nodiscard]] virtual bool erase() = 0;
};

namespace detail {

[[nodiscard]] inline std::string first_line(std::string_view out) {
    const auto nl = out.find('\n');
    return sanitize_text(detail::trim(out.substr(0, nl)), 80);
}

/// pfctl prints a warning about flushing system rules on every `-f` (success or
/// not); the useful line of a failure is the first one that is not that boilerplate.
[[nodiscard]] inline std::string pf_error_line(std::string_view out) {
    for (const auto raw : split(out, '\n')) {
        const auto line = trim(raw);
        if (line.empty() || line.starts_with("pfctl: Use of -f option") ||
            line.starts_with("present in the main ruleset") ||
            line.starts_with("See /etc/pf.conf"))
            continue;
        return sanitize_text(line, 80);
    }
    return {};
}

/// Every command goes through here: argv charset check, then the deadline.
///
/// Two refusals to run and one outcome that is NOT a refusal:
///  - `unsafe_argv`, `deadline_exceeded` (checked BEFORE the call): nothing ran.
///  - `call_timed_out`: the command RAN and did not finish inside its budget. A
///    mutating tool (`nft -f`, `pfctl -f`, an iptables insert) may have committed
///    anyway, so the OS state is UNKNOWN; drivers treat it as an ambiguous commit,
///    never as a clean failure that left the previous state intact.
class Exec {
public:
    Exec(const Runner& run, Deadline& dl) : run_(run), dl_(dl) {}
    [[nodiscard]] std::optional<ToolResult> call(const Argv& argv) {
        if (!all_tokens_safe(argv)) {
            reason_ = "unsafe_argv";
            return std::nullopt;
        }
        return run(argv);
    }
    /// An iptables / ip6tables command, given as the plan argv the builders above emit. A plan argv
    /// outside the helper's grammar (iptables_helper_argv) is `unsafe_argv` and nothing is
    /// spawned, in both modes. `helper` runs the helper's argv; `direct` (a root agent) runs the
    /// plan argv as it is. The grammar is stricter than is_safe_token, so the charset check call()
    /// makes is not repeated.
    [[nodiscard]] std::optional<ToolResult> call_iptables(const Argv& plan, ToolAccess access) {
        auto helper = iptables_helper_argv(plan);
        if (!helper) {
            reason_ = "unsafe_argv";
            return std::nullopt;
        }
        return run(access == ToolAccess::helper ? *helper : plan);
    }
    /// A command whose LAST token is a staged file: that one token is checked with
    /// is_safe_staged_path (a space in the data directory is fine), every other with
    /// the strict charset.
    [[nodiscard]] std::optional<ToolResult> call_staged(const Argv& argv, const StagedFile& staged) {
        if (argv.size() < 2 || argv.back() != staged.path ||
            !is_safe_staged_path(staged.path, staged.dir) ||
            !all_tokens_safe(Argv(argv.begin(), argv.end() - 1))) {
            reason_ = "unsafe_argv";
            return std::nullopt;
        }
        return run(argv);
    }
    [[nodiscard]] const std::string& reason() const noexcept { return reason_; }

private:
    [[nodiscard]] std::optional<ToolResult> run(const Argv& argv) {
        if (dl_.expired()) {
            reason_ = "deadline_exceeded";
            return std::nullopt;
        }
        auto r = run_(argv, dl_.cap(kCallBudget));
        if (r.timed_out) {
            reason_ = "call_timed_out";
            return std::nullopt;
        }
        return r;
    }

    const Runner& run_;
    Deadline& dl_;
    std::string reason_;
};

} // namespace detail

// ── Linux legs ──────────────────────────────────────────────────────────────

/// Can the Linux agent run the privileged tool at all? The packaged systemd unit
/// runs as `yuzu-agent` with NoNewPrivileges=true, no CAP_NET_ADMIN in its bounding set and
/// no sudoers grant, so `sudo` cannot elevate: every containment tool call would
/// fail AFTER the `applying` record was written, and the failed delete would then
/// strand it. A non-root agent under no_new_privs is refused up front, before any
/// record, `privilege_unavailable` (the packaged unit has no privilege path; the
/// server ends such a record with a forced DELETE). `no_new_privs`
/// is prctl(PR_GET_NO_NEW_PRIVS): 1 set, 0 clear, negative when it could not be
/// read, which is NOT a refusal (sudo will say so itself).
[[nodiscard]] constexpr std::optional<std::string_view> linux_privilege_refusal(bool euid_root,
                                                                               int no_new_privs) noexcept {
    if (!euid_root && no_new_privs == 1)
        return std::string_view{"privilege_unavailable"};
    return std::nullopt;
}

class NftLeg final : public Leg {
public:
    /// `access` says how the ruleset load reaches nft: through the helper (a non-root agent) or
    /// as `nft -f <staged file>` (a root agent). `delete` and `list` are the same in both.
    NftLeg(Runner run, Stage stage, ToolAccess access, NftChainReader reader = {})
        : run_(std::move(run)), stage_(std::move(stage)), access_(access),
          reader_(std::move(reader)) {}

    [[nodiscard]] BackendKind kind() const override { return BackendKind::nft; }

    // Nothing to refuse on: nft tables are ours by name, and an unreadable host state
    // must not block containment.
    [[nodiscard]] std::optional<std::string> preflight(Deadline&) override { return std::nullopt; }

    [[nodiscard]] StepResult apply(const AllowSet& next, std::uint32_t, std::uint32_t, OsPayload&,
                                   Deadline& dl, const PersistOs&) override {
        const auto text = nft_ruleset_text(next);
        if (!is_safe_ruleset_text(text))
            return StepResult::fail("unsafe_ruleset");
        const auto staged = stage_("yuzu-fwq-", ".nft", text);
        if (!staged)
            return StepResult::fail("stage_failed");
        detail::Exec ex(run_, dl);
        const auto argv = access_ == ToolAccess::helper ? nft_helper_load_argv(staged->path)
                                                        : nft_apply_argv(staged->path);
        const auto r = ex.call_staged(argv, *staged);
        if (!r)
            return StepResult::fail(ex.reason());
        if (!r->ok())
            return StepResult::fail("nft_load_failed", detail::first_line(r->output));
        return StepResult::success();
    }

    [[nodiscard]] StepResult remove(OsPayload&, Deadline& dl) override {
        detail::Exec ex(run_, dl);
        const auto r = ex.call(nft_delete_argv());
        if (!r)
            return StepResult::fail(ex.reason());
        if (r->ok() || nft_output_means_absent(r->output))
            return StepResult::success();
        return StepResult::fail("nft_delete_failed", detail::first_line(r->output));
    }

    [[nodiscard]] LegStatus read_status(const OsPayload&, Deadline& dl) override {
        LegStatus st;
        if (reader_) {
            if (const auto listing = reader_()) {
                st.state = nft_listing_enforcing(*listing) ? OsState::enforcing
                                                           : OsState::not_enforcing;
                if (st.state == OsState::not_enforcing)
                    st.reason = "policy_not_blocking";
                return st;
            }
        }
        detail::Exec ex(run_, dl);
        const auto r = ex.call(nft_list_argv());
        if (!r)
            return st;
        if (r->ok()) {
            st.state = nft_listing_enforcing(parse_nft_list_table(r->output))
                           ? OsState::enforcing
                           : OsState::not_enforcing;
        } else if (nft_output_means_absent(r->output)) {
            st.state = OsState::not_enforcing;
        } else {
            return st;
        }
        if (st.state == OsState::not_enforcing)
            st.reason = "policy_not_blocking";
        return st;
    }

private:
    Runner run_;
    Stage stage_;
    ToolAccess access_;
    NftChainReader reader_;
};

/// What the iptables leg does about IPv6, from two independent facts: is the
/// `ip6tables` binary there, and does the host have an IPv6 stack that could carry
/// traffic (nullopt = could not be determined). A missing tool is NOT a missing
/// stack, and an unreadable stack is NOT an absent one: containment that covers
/// only IPv4 on a host that may route IPv6 would read `active` over an open path,
/// so those cells refuse before anything is mutated.
enum class V6Mode : std::uint8_t {
    cover,                  // build the ip6tables mirror
    v4_only,                // IPv4 only: stack off (apply) or no ip6tables to read (release/status)
    refuse_tool_missing,    // a stack exists but ip6tables does not
    refuse_stack_unknown,   // no ip6tables and the stack could not be read
};

[[nodiscard]] constexpr V6Mode iptables_v6_plan(bool has_ip6_tool, std::optional<bool> stack) noexcept {
    if (stack && !*stack)
        return V6Mode::v4_only;
    if (has_ip6_tool)
        return V6Mode::cover; // stack present, or unknown and `ip6tables -S` will decide
    return stack ? V6Mode::refuse_tool_missing : V6Mode::refuse_stack_unknown;
}

/// The refusal token for a mode (empty when the mode applies).
[[nodiscard]] constexpr std::string_view v6_refusal(V6Mode m) noexcept {
    switch (m) {
    case V6Mode::refuse_tool_missing:
        return "ip6tables_missing";
    case V6Mode::refuse_stack_unknown:
        return "ipv6_stack_unknown";
    case V6Mode::cover:
    case V6Mode::v4_only:
        break;
    }
    return {};
}

class IptablesLeg final : public Leg {
public:
    IptablesLeg(Runner run, V6Mode v6, ToolAccess access)
        : run_(std::move(run)), v6_(v6), access_(access) {}

    [[nodiscard]] BackendKind kind() const override { return BackendKind::iptables; }

    [[nodiscard]] std::optional<std::string> preflight(Deadline&) override {
        if (const auto why = v6_refusal(v6_); !why.empty())
            return std::string{why};
        return std::nullopt;
    }

    [[nodiscard]] StepResult apply(const AllowSet& next, std::uint32_t gen, std::uint32_t,
                                   OsPayload& os, Deadline& dl, const PersistOs&) override {
        // An init re-apply and an update do not pass through preflight.
        if (const auto why = v6_refusal(v6_); !why.empty())
            return StepResult::fail(std::string{why});
        struct Fam {
            std::string_view tool;
            bool v6;
            IptablesListing before;
        };
        std::vector<Fam> fams{{kIptablesPath, false, {}}};
        if (cover_v6())
            fams.push_back({kIp6tablesPath, true, {}});
        detail::Exec ex(run_, dl);
        std::uint32_t max_gen = 0;
        for (auto& f : fams) {
            const auto r = ex.call_iptables({std::string{f.tool}, "-S"}, access_);
            if (!r)
                return StepResult::fail(ex.reason());
            if (!r->ok())
                return StepResult::fail("iptables_list_failed", detail::first_line(r->output));
            f.before = parse_iptables_listing(r->output);
            max_gen = std::max(max_gen, f.before.max_gen);
        }
        // A chain of this generation can already exist (an interrupted attempt):
        // never reuse a name, always go one past everything seen.
        const std::uint32_t eff = std::max(gen, max_gen + 1);

        auto run_all = [&](const std::vector<Argv>& plan, std::string& why,
                           std::string& detail_out) {
            for (const auto& a : plan) {
                const auto r = ex.call_iptables(a, access_);
                if (!r) {
                    why = ex.reason();
                    return false;
                }
                if (!r->ok()) {
                    why = "iptables_command_failed";
                    detail_out = detail::first_line(r->output);
                    return false;
                }
            }
            return true;
        };
        // Best-effort cleanup runs on its own budget: a slow build must not
        // starve the step that removes its half-built chains.
        auto drop_new = [&](bool with_jumps) {
            auto cleanup_dl = dl.fresh(kVerifyBudget);
            detail::Exec cx(run_, cleanup_dl);
            for (const auto& f : fams) {
                std::vector<Argv> plan;
                if (with_jumps) {
                    plan.push_back({std::string{f.tool}, "-D", "INPUT", "-j", ipt_chain(eff)});
                    plan.push_back({std::string{f.tool}, "-D", "OUTPUT", "-j", ipt_chain(eff)});
                    plan.push_back({std::string{f.tool}, "-D", "FORWARD", "-j", ipt_fwd_chain(eff)});
                }
                for (const auto& c : {ipt_chain(eff), ipt_fwd_chain(eff)}) {
                    plan.push_back({std::string{f.tool}, "-F", c});
                    plan.push_back({std::string{f.tool}, "-X", c});
                }
                for (const auto& a : plan)
                    (void)cx.call_iptables(a, access_);
            }
        };

        std::string why, det;
        for (const auto& f : fams) {
            if (!run_all(iptables_build_plan(next, f.tool, eff, f.v6), why, det)) {
                drop_new(false);
                return StepResult::fail(why, det);
            }
        }
        for (const auto& f : fams) {
            if (!run_all(iptables_activate_plan(f.tool, eff), why, det)) {
                drop_new(true);
                return StepResult::fail(why, det);
            }
        }
        StepResult ok = StepResult::success();
        // The new generation governs from the first insert; removing the old one
        // is tidying, so a failure here is a note, not a failed update.
        for (const auto& f : fams) {
            for (const auto& a : iptables_remove_plan(f.tool, f.before, eff)) {
                const auto r = ex.call_iptables(a, access_);
                if (!r || !r->ok()) {
                    ok.notes.emplace_back("old_generation_left=1");
                    break;
                }
            }
        }
        os.ipt_gen = eff;
        os.ipt_v6 = cover_v6();
        return ok;
    }

    [[nodiscard]] StepResult remove(OsPayload& os, Deadline& dl) override {
        detail::Exec ex(run_, dl);
        std::vector<std::string_view> tools{kIptablesPath};
        if (cover_v6())
            tools.push_back(kIp6tablesPath);
        for (int pass = 0; pass < 2; ++pass) {
            bool clean = true;
            for (const auto tool : tools) {
                const auto r = ex.call_iptables({std::string{tool}, "-S"}, access_);
                if (!r)
                    return StepResult::fail(ex.reason());
                if (!r->ok()) {
                    // A host with the ip6tables binary but no IPv6 stack cannot list
                    // it; that is fine unless we put something there.
                    if (tool == kIp6tablesPath && !os.ipt_v6)
                        continue;
                    return StepResult::fail("iptables_list_failed", detail::first_line(r->output));
                }
                const auto listing = parse_iptables_listing(r->output);
                if (listing.chains.empty() && listing.jumps.empty())
                    continue;
                clean = false;
                for (const auto& a : iptables_remove_plan(tool, listing, 0)) {
                    const auto c = ex.call_iptables(a, access_);
                    if (!c && ex.reason() == "deadline_exceeded")
                        return StepResult::fail(ex.reason());
                }
            }
            if (clean) {
                os.ipt_gen = 0;
                return StepResult::success();
            }
        }
        return StepResult::fail("remove_incomplete");
    }

    [[nodiscard]] LegStatus read_status(const OsPayload& os, Deadline& dl) override {
        LegStatus st;
        detail::Exec ex(run_, dl);
        std::vector<std::string_view> tools{kIptablesPath};
        // v6 is read only where the apply covered it (ipt_v6).
        if (cover_v6() && os.ipt_v6)
            tools.push_back(kIp6tablesPath);
        bool all = true;
        for (const auto tool : tools) {
            const auto r = ex.call_iptables({std::string{tool}, "-S"}, access_);
            if (!r || !r->ok())
                return st;
            const auto l = parse_iptables_listing(r->output);
            // Our jump must be the FIRST rule of each built-in chain: a jump that merely
            // exists behind another (dockerd re-inserts its own at position 1) does not
            // govern, and a retried quarantine repairs it by inserting a new generation
            // at position 1. It must also point at a chain that still holds the terminal
            // DROP: a referenced but empty chain blocks nothing and must read as not
            // enforcing, so the self-check re-applies.
            all = all && l.first_is_ours_and_denies(0) && l.first_is_ours_and_denies(1) &&
                  l.first_is_ours_and_denies(2);
        }
        st.state = all ? OsState::enforcing : OsState::not_enforcing;
        if (!all)
            st.reason = "policy_not_blocking";
        return st;
    }

private:
    [[nodiscard]] bool cover_v6() const noexcept { return v6_ == V6Mode::cover; }

    Runner run_;
    V6Mode v6_;
    ToolAccess access_;
};

// ── macOS leg ───────────────────────────────────────────────────────────────

/// The pf sub-anchor leg (docs/quarantine-macos-pf-anchor-design.md). The main
/// ruleset is never loaded or rewritten: everything lives in the anchor
/// `com.apple/000.yuzu_quarantine`, reached through Apple's own wildcard.
///
/// One apply, in this order (each step under the operation deadline):
///   1. `-s info`: is pf on?
///   2. enable reference (pf_enable_plan): reuse, fresh `-E`, or release a dead token
///      then `-E`. The token is handed to `persist` IMMEDIATELY, before anything
///      else depends on pf being on. The `applying` record already exists (the
///      driver wrote it first), so a crash between `-E` and `persist` leaks one
///      reference until reboot -- the one residual, visible as `pf_references`.
///   3. `-s rules`: the main ruleset must reference the wildcard, else fail
///      `anchor_not_referenced` (before anything is loaded or flushed).
///   4. `-a com.apple -s Anchors`: a sibling that sorts before ours makes the
///      result partial (`anchor_not_first`), never a clean success.
///   5. `-a <anchor> -f <staged file>`: atomic per anchor. A non-root agent has the helper
///      do it (`<helper> pf load <staged file>`), which loads the same anchor.
///   6. `-F states`: pf passes a state-matched packet without evaluating any rule,
///      so pre-existing connections would survive the load. Retried once. A
///      failure on an INITIAL apply is a FAILED apply (`state_flush_failed`), never
///      `active`. On an UPDATE (`prev_gen != 0`) the anchor already holds the new
///      generation and the previous one flushed the states at its own apply, so
///      the leg reports success with `partial` and `state_flush_failed=1`: the
///      driver then records and reports the generation actually in force. The
///      control channel is stateless, so the flush cannot touch it.
/// A failure before step 5 gives back a reference taken in this call. After the
/// anchor is loaded the reference is kept: pf stays on, and the driver either
/// removes the anchor (initial apply) or records the new generation.
class PfLeg final : public Leg {
public:
    /// `access` says how the anchor load reaches pfctl: through the helper (a non-root agent) or
    /// as `pfctl -a <anchor> -f <staged file>` (a root agent). Every other pfctl call is the same
    /// in both modes, including the release of the enable reference.
    PfLeg(Runner run, Stage stage, BootTime boot, ToolAccess access)
        : run_(std::move(run)), stage_(std::move(stage)), boot_(std::move(boot)), access_(access) {}

    [[nodiscard]] BackendKind kind() const override { return BackendKind::pf; }

    // Our pf rules live in a sub-anchor and leave no marker in `pfctl -s rules` that
    // could be refused on (design note section 3).
    [[nodiscard]] std::optional<std::string> preflight(Deadline&) override { return std::nullopt; }

    [[nodiscard]] StepResult apply(const AllowSet& next, std::uint32_t, std::uint32_t prev_gen,
                                   OsPayload& os, Deadline& dl, const PersistOs& persist) override {
        const auto text = pf_anchor_ruleset(next);
        if (!is_safe_ruleset_text(text))
            return StepResult::fail("unsafe_ruleset");
        const auto boot = boot_ ? boot_() : std::nullopt;
        if (!boot || !is_safe_token(*boot))
            return StepResult::fail("boot_time_unreadable");
        // Stage and vet the file BEFORE the first pfctl call: an unusable staged path
        // must fail here, not after `-E` has taken a reference that then has to be
        // given back (a packaged macOS data directory contains a space).
        const auto staged = stage_("yuzu-fwq-", ".pf", text);
        if (!staged)
            return StepResult::fail("stage_failed");
        if (!is_safe_staged_path(staged->path, staged->dir))
            return StepResult::fail("unsafe_argv");
        detail::Exec ex(run_, dl);

        const OsPayload before = os;
        bool took = false;
        auto give_back = [&](StepResult r) {
            if (took) {
                auto cdl = dl.fresh(kVerifyBudget);
                detail::Exec cx(run_, cdl);
                (void)cx.call(pfctl_release_argv(os.pf_token));
                os = before;
                (void)persist(os);
            }
            return r;
        };

        const auto info = ex.call(pfctl_info_argv());
        if (!info)
            return StepResult::fail(ex.reason());
        const auto plan = pf_enable_plan(os, *boot, info->ok() && pf_enabled(info->output));
        if (plan == PfEnablePlan::repair) {
            // pf was switched off behind our back: the token is dead. A vanished
            // token is expected, so the release is best-effort.
            if (!ex.call(pfctl_release_argv(os.pf_token)))
                return StepResult::fail(ex.reason());
            os.pf_token.clear();
            os.boot_time.clear();
        }
        if (plan != PfEnablePlan::reuse) {
            const auto en = ex.call(pfctl_enable_argv());
            if (!en)
                return StepResult::fail(ex.reason());
            if (!en->ok())
                return StepResult::fail("pf_enable_failed", detail::pf_error_line(en->output));
            const auto token = parse_pfctl_token(en->output);
            if (!token)
                return StepResult::fail("pf_enable_no_token");
            os.pf_token = *token;
            os.boot_time = *boot;
            took = true;
            if (!persist(os))
                return give_back(StepResult::fail("state_not_persisted"));
        }

        const auto rules = ex.call(pfctl_rules_argv());
        if (!rules)
            return give_back(StepResult::fail(ex.reason()));
        if (!rules->ok())
            return give_back(StepResult::fail("pf_rules_unreadable", detail::pf_error_line(rules->output)));
        if (!pf_anchor_referenced(rules->output))
            return give_back(StepResult::fail("anchor_not_referenced"));

        StepResult ok = StepResult::success();
        const auto sib = ex.call(pfctl_siblings_argv());
        if (!sib)
            return give_back(StepResult::fail(ex.reason()));
        if (!sib->ok()) {
            ok.notes.emplace_back("pf_siblings_unreadable=1");
        } else if (!pf_siblings_before(sib->output).empty()) {
            ok.partial = true;
            ok.notes.emplace_back("anchor_not_first=1");
        }

        const auto ld = ex.call_staged(access_ == ToolAccess::helper ? pf_helper_load_argv(staged->path)
                                                                     : pfctl_load_argv(staged->path),
                                       *staged);
        if (!ld)
            return give_back(StepResult::fail(ex.reason()));
        if (!ld->ok())
            return give_back(StepResult::fail("pf_load_failed", detail::pf_error_line(ld->output)));

        bool flushed = false;
        for (int attempt = 0; attempt < 2 && !flushed; ++attempt) {
            const auto fl = ex.call(pfctl_flush_states_argv());
            if (!fl)
                break; // the deadline is spent: no retry
            flushed = fl->ok();
        }
        if (!flushed) {
            // The anchor load already committed `next`, and putting `prev` back would
            // need its allow set, which Leg::apply is not given: an update or a
            // recovery therefore reports the generation that IS in force, partial.
            // What may live on is whatever pf already held: on a quarantine_allow
            // update, the removed allowances' old streams; on a recovery that found
            // our anchor not in force (a reboot, an external `pfctl -d`), every state
            // created since it last was -- including, when another holder had pf on
            // since boot, connections opened between boot and agent start. The next
            // quarantine_allow (or a later repair) flushes again; a later agent start
            // does not (recover_at_init leaves an enforcing anchor alone). The gap is
            // recorded on the state record (OsPayload::state_flush_failed), so every
            // status reads `partial` until a flush succeeds.
            if (prev_gen == 0)
                return StepResult::fail("state_flush_failed");
            ok.partial = true;
            ok.notes.emplace_back("state_flush_failed=1");
        }
        os.state_flush_failed = !flushed;
        return ok;
    }

    /// Empty OUR anchor (filter rules, then translation rules), then release our
    /// enable token. Never `-F all`, never `-d`, never a main-ruleset load. A token
    /// pf no longer knows (after `pfctl -d`, a reboot) fails to release: that is a
    /// note, not a failed release -- the reference is not ours any more.
    [[nodiscard]] StepResult remove(OsPayload& os, Deadline& dl) override {
        detail::Exec ex(run_, dl);
        for (const auto& argv : {pfctl_flush_anchor_rules_argv(), pfctl_flush_anchor_nat_argv()}) {
            const auto r = ex.call(argv);
            if (!r)
                return StepResult::fail(ex.reason());
            if (!r->ok() && !anchor_gone(ex))
                return StepResult::fail("pf_anchor_flush_failed", detail::pf_error_line(r->output));
        }
        StepResult ok = StepResult::success();
        const bool had_token = !os.pf_token.empty();
        if (had_token) {
            const auto r = ex.call(pfctl_release_argv(os.pf_token));
            if (!r && ex.reason() == "deadline_exceeded")
                return StepResult::fail(ex.reason());
            if (!r || !r->ok())
                ok.notes.emplace_back("pf_token_release_failed=1");
            os.pf_token.clear();
            os.boot_time.clear();
        }
        if (!had_token)
            if (const auto info = ex.call(pfctl_info_argv()); info && info->ok() && pf_enabled(info->output))
                ok.notes.emplace_back("pf_left_enabled_no_token=1");
        if (const auto refs = ex.call(pfctl_references_argv()); refs && refs->ok())
            ok.notes.push_back(std::format("pf_references={}", parse_pf_references(refs->output).size()));
        return ok;
    }

    /// Enforcing needs ALL of: pf on, our anchor holding the closing block, the
    /// wildcard reference in the main ruleset, no sibling anchor sorting before ours.
    [[nodiscard]] LegStatus read_status(const OsPayload& os, Deadline& dl) override {
        LegStatus st;
        detail::Exec ex(run_, dl);
        const auto info = ex.call(pfctl_info_argv());
        if (!info || !info->ok())
            return st;
        const auto rules = ex.call(pfctl_rules_argv());
        if (!rules || !rules->ok())
            return st;
        // pfctl and sudo work (the two reads above), so a failure to read just our
        // anchor means the anchor does not exist -- after a reboot, say.
        const auto anchor = ex.call(pfctl_anchor_rules_argv());
        const bool anchor_read = anchor && anchor->ok();
        if (anchor && !anchor->ok())
            st.notes.emplace_back("pf_anchor_read_failed=1");
        const bool loaded = anchor_read && pf_anchor_enforcing(anchor->output);
        if (const auto refs = ex.call(pfctl_references_argv()); refs && refs->ok())
            st.notes.push_back(std::format("pf_references={}", parse_pf_references(refs->output).size()));
        bool sibling_first = false;
        if (const auto sib = ex.call(pfctl_siblings_argv()); sib && sib->ok())
            sibling_first = !pf_siblings_before(sib->output).empty();
        else
            st.notes.emplace_back("pf_siblings_unreadable=1");

        st.state = OsState::not_enforcing;
        if (!loaded) {
            st.reason = "policy_not_blocking";
        } else if (!pf_enabled(info->output)) {
            st.reason = "pf_disabled";
            if (!os.pf_token.empty())
                st.notes.emplace_back("pf_token_dead=1");
        } else if (!pf_anchor_referenced(rules->output)) {
            st.reason = "anchor_not_referenced";
            st.reapply_helps = false;
        } else if (sibling_first) {
            st.reason = "anchor_not_first";
            st.reapply_helps = false;
        } else {
            st.state = OsState::enforcing;
        }
        return st;
    }

private:
    /// A flush that failed is still a clean release when our anchor cannot be
    /// addressed at all (pf is readable, the anchor read fails) or holds no
    /// containment: there is nothing left to flush.
    [[nodiscard]] bool anchor_gone(detail::Exec& ex) {
        const auto info = ex.call(pfctl_info_argv());
        if (!info || !info->ok())
            return false;
        const auto a = ex.call(pfctl_anchor_rules_argv());
        if (!a)
            return false;
        return !a->ok() || !pf_anchor_enforcing(a->output);
    }

    Runner run_;
    Stage stage_;
    BootTime boot_;
    ToolAccess access_;
};

// ── Drivers ─────────────────────────────────────────────────────────────────

struct Env {
    Leg& leg;
    StateStore& store;
    TcpProbe probe;
    std::function<std::int64_t()> epoch_now;
    /// The address the agent's control channel really uses now (`agent.server_peer`,
    /// published by agents/core from the stream the server answered on), or empty when
    /// no Register has happened yet (agent start). When set, the verification proves THIS
    /// endpoint and nothing else; when empty it falls back to the listed scan.
    std::optional<Endpoint> live_control;
};

struct Outcome {
    std::string status;                 // active|active_unproven|partial|degraded|inactive|
                                        // rolled_back|update_failed|busy|refused
    std::string reason;
    std::vector<std::string> notes;     // "k=v"
    std::optional<std::string> verify;  // the verify| row, when verification ran
    std::optional<QuarantineState> state; // the effective record after the operation
    [[nodiscard]] int rc() const noexcept {
        return (status == "refused" || status == "rolled_back" || status == "update_failed" ||
                status == "busy" || (status == "degraded" && reason == "exception"))
                   ? 1
                   : 0;
    }
};

/// A refusal: nothing was touched.
[[nodiscard]] inline Outcome refused(std::string reason) {
    Outcome o;
    o.status = "refused";
    o.reason = std::move(reason);
    return o;
}

namespace detail {

/// The live generation a record's successor replaces. An `active` record IS the
/// live one; an interrupted `applying` one names the one it was replacing, and an
/// interrupted INITIAL apply (none recorded) is replaced by itself. Never 0: the
/// legs read `prev_gen == 0` as "the driver rolls back to absence", which a
/// convergence or a recovery never does -- they only move the record forward.
[[nodiscard]] inline std::uint32_t replaced_generation(const QuarantineState& st) noexcept {
    if (st.phase == Phase::active)
        return st.generation;
    return st.prev_generation != 0 ? st.prev_generation : st.generation;
}

/// Applied but not completely: the leg said so, or the record remembers a gap
/// (rules the policy store refused to disable, a stale generation's rules that
/// would not delete, a pf state flush that failed).
[[nodiscard]] inline bool is_partial(const QuarantineState& st, const StepResult& ap) noexcept {
    return ap.partial || has_residue(st.os);
}

/// Whether the control channel still answers, and against which endpoint: `live` is the
/// endpoint the agent is connected through right now (the only one that matters: a listed
/// endpoint that still answers says nothing about the path in use), `listed` is the scan of
/// the allow set used when no live peer is known (agent start). Which of the two a check
/// used is `env.live_control ? "live" : "listed"` (VerifyResult::proved).
[[nodiscard]] inline bool control_reachable(Env& env, const AllowSet& set, Deadline& dl) {
    if (env.live_control) {
        const auto& c = *env.live_control;
        return !dl.expired() &&
               env.probe(format_ip(c.ip), c.port, dl.cap(kProbeTimeout)) == ProbeOutcome::connected;
    }
    int tried = 0;
    for (const auto& c : set.control) {
        if (tried++ >= 4 || dl.expired())
            break;
        if (env.probe(format_ip(c.ip), c.port, dl.cap(kProbeTimeout)) == ProbeOutcome::connected)
            return true;
    }
    return false;
}

struct VerifyResult {
    std::string_view proved = "listed"; // `live` when the check ran against env.live_control
    bool control_ok = false;
    std::optional<ProbeOutcome> before, after;
    VerifyOutcome outcome = VerifyOutcome::unproven;
    std::string row;
};

/// Control check plus (when a target is stored) the post-mutation probe, on a
/// verification budget of its own.
[[nodiscard]] inline VerifyResult run_verify(Env& env, const QuarantineState& st,
                                             std::optional<ProbeOutcome> before, Deadline& dl) {
    auto vdl = dl.fresh(kVerifyBudget);
    VerifyResult v;
    v.control_ok = control_reachable(env, st.allow, vdl);
    v.proved = env.live_control ? "live" : "listed";
    v.before = before;
    if (const auto t = parse_probe_target(st.probe_target))
        v.after = env.probe(format_ip(t->ip), t->port, vdl.cap(kProbeTimeout));
    v.outcome = decide_verify(v.control_ok, v.before, v.after);
    v.row = verify_row(v.control_ok, v.before, v.after);
    return v;
}

/// The record's `last_verify` text: tokens only (the serializer flattens `=` / `|`).
[[nodiscard]] inline std::string verify_text(const VerifyResult& v) {
    return std::format("{} control_{} probe_{}", to_string(v.outcome), v.control_ok ? "ok" : "fail",
                       probe_word(v.before, v.after));
}

[[nodiscard]] inline bool has_note(const Outcome& o, std::string_view note) {
    return std::find(o.notes.begin(), o.notes.end(), note) != o.notes.end();
}

/// A note the outcome already carries is not repeated: a leg's live read and the
/// record's residue can name the same fact, and one row says it once.
inline void add_notes(Outcome& o, const std::vector<std::string>& n) {
    for (const auto& note : n)
        if (!has_note(o, note))
            o.notes.push_back(note);
}

/// `control_proved=live|listed`: which endpoint the verification's control check
/// connected to (the verify row and `last_verify` keep their shape).
inline void note_proof(Outcome& o, const VerifyResult& v) {
    o.notes.push_back(std::format("control_proved={}", v.proved));
}

/// `active` only when the record's proof STARTS with `verified`. Every other
/// proof text (`control_unreachable ...`, `probe_still_reachable ...`, `unproven
/// ...`, none at all) is `active_unproven`: a substring test for one failing
/// spelling read `active` over a proof that had failed. The one rule behind every
/// status path.
[[nodiscard]] inline std::string_view active_token(const QuarantineState& st) noexcept {
    return st.last_verify.starts_with("verified") ? std::string_view{"active"}
                                                  : std::string_view{"active_unproven"};
}

/// The status of a finished apply, convergence or recovery: `partial` (with the
/// recorded residue as its reason) when the leg or the record names a gap, else
/// `active` / `active_unproven` from the verification.
inline void finish_status(Outcome& o, const QuarantineState& st, const StepResult& ap,
                          const VerifyResult& v) {
    if (is_partial(st, ap)) {
        o.status = "partial";
        if (has_residue(st.os))
            o.reason = std::string{residue_reason(st.os)};
    } else {
        o.status = v.outcome == VerifyOutcome::verified ? "active" : "active_unproven";
    }
}

/// The apply took hold, fully or in part: a note that only a success can carry (a
/// repair, a converged retry) is never written over a refusal or a degraded read.
/// Deliberately not the set settle_triggers (no `partial`) or log_level (also
/// `inactive`) test.
[[nodiscard]] inline bool settled(const Outcome& o) {
    return o.status == "active" || o.status == "active_unproven" || o.status == "partial";
}

/// What the record alone earns when no live read says more: recorded residue is
/// `partial` (its reason and notes), any phase but `active` is
/// `partial|operation_in_progress`, and the rest is `active` / `active_unproven`.
/// Every caller but the TTL tick (which reads no leg) holds `phase == active` (a
/// retried quarantine, an exception update, a status after its applying/releasing
/// returns, the repair tick), so the middle rung is the tick's alone.
inline void status_from_record_only(Outcome& o, const QuarantineState& st) {
    if (has_residue(st.os)) {
        o.status = "partial";
        o.reason = std::string{residue_reason(st.os)};
        add_notes(o, residue_notes(st.os));
    } else if (st.phase != Phase::active) {
        o.status = "partial";
        o.reason = "operation_in_progress";
    } else {
        o.status = std::string{active_token(st)};
    }
}

/// What an `active` record earns against one live read of its leg: the ONE ladder
/// behind `quarantine_status` and a retried `quarantine`, so the two answer alike
/// over the same host -- except that a retry re-applies (`repaired=1`) a gap a
/// re-apply can repair instead of reporting it. An unreadable host is `degraded`,
/// one that is not enforcing is `degraded`, recorded residue or a leg-reported gap
/// is `partial`, and only the rest is `active` (`active_unproven` when the apply
/// could not prove the block).
inline void status_from_record(Outcome& o, const QuarantineState& st, const LegStatus& ls) {
    if (ls.state == OsState::unreadable) {
        o.status = "degraded";
        o.reason = "os_unreadable";
    } else if (ls.state == OsState::not_enforcing) {
        o.status = "degraded";
        o.reason = ls.reason.empty() ? "policy_not_blocking" : ls.reason;
    } else if (ls.partial && !has_residue(st.os)) {
        o.status = "partial";
        o.reason = ls.reason;
    } else {
        status_from_record_only(o, st);
    }
    // The unattended self-check's work is never invisible: a record that was ever
    // re-applied by it says how often and when, on every read.
    if (st.repairs > 0) {
        o.notes.push_back(std::format("repairs={}", st.repairs));
        o.notes.push_back(std::format("last_repair_at={}", st.repaired_at));
    }
}

/// Undo an initial apply. The release intent is saved FIRST, exactly as an explicit
/// release does: a crash after the rules are gone, or an erase that fails, then
/// leaves `releasing`, which boot recovery finishes -- never `applying`, which it
/// would re-apply, bringing back the containment that just failed its own control
/// check. A failed intent write is a note and the removal still proceeds: undoing a
/// containment whose control channel failed is the safety path, never skipped. The
/// record is dropped only when the removal and the erase both completed. The removal is
/// the same one a release makes, so what it learned rides the outcome on both arms (a
/// Windows rule it left off or could not match, a stale image): `rolled_back` is never
/// the whole story of a rollback that left the host short of clean.
inline Outcome roll_back(Env& env, QuarantineState st, std::string reason, std::string det,
                         Deadline& dl, Outcome o) {
    st.phase = Phase::releasing;
    bool saved = env.store.save(st);
    auto cdl = dl.fresh(kOperationBudget);
    const auto rm = env.leg.remove(st.os, cdl);
    o.state = st;
    if (!rm.ok) {
        saved = env.store.save(st); // remove() may have changed the leg's facts
        o.notes.emplace_back("rollback_incomplete=1");
        if (!rm.detail.empty()) // `detail=` below is the apply's; this is the removal's own
            o.notes.push_back("rollback_detail=" + rm.detail);
    } else if (env.store.erase()) {
        o.state.reset();
    } else {
        o.notes.emplace_back("state_not_erased=1");
    }
    detail::add_notes(o, rm.notes);
    if (rm.ok && rm.partial) // removed, but the leg could not vouch for all of it
        o.notes.emplace_back("rollback_partial=1");
    if (o.state && !saved)
        o.notes.emplace_back("state_not_persisted=1");
    o.status = "rolled_back";
    o.reason = std::move(reason);
    if (!det.empty())
        o.notes.push_back("detail=" + det);
    return o;
}

[[nodiscard]] inline Outcome converge(Env& env, QuarantineState prev, const AllowSet& next,
                                      Deadline& dl, bool repaired = false);

} // namespace detail

/// The note an apply carries when the device kept its stored allow set instead of applying
/// the requested one: the device's own record is `active` and the requested operator
/// EXCEPTIONS differ from the ones in force, as a set (order is not a difference). Not when
/// only the control peer or the resolvers differ: the live peer leads a new request's control
/// set and the resolvers are re-read, so those differ on a healthy retry. Any other record
/// (applying, releasing, unreadable, absent) has no stored set to keep, so no note. The
/// server keys on this note to learn that a new record's whitelist was not applied (the
/// stored set was kept). It rides the two answers that call this helper, the `active` branch
/// of apply_and_verify and the self-host refusal in do_quarantine, so the condition and the
/// text cannot drift apart; the other refusals of an apply to an active record (the allow-set
/// errors, `privilege_unavailable`, `unsupported_platform`, `staging_unavailable`) do not
/// carry it (#8519).
[[nodiscard]] inline std::optional<std::string_view>
allow_set_unchanged_note(const StateLoad& stored,
                         const std::vector<Endpoint>& requested_exceptions) {
    if (stored.kind != StateLoad::Kind::ok || stored.state.phase != Phase::active)
        return std::nullopt;
    const auto& in_force = stored.state.allow.exceptions;
    if (std::is_permutation(in_force.begin(), in_force.end(), requested_exceptions.begin(),
                            requested_exceptions.end()))
        return std::nullopt;
    return "allow_set_unchanged_use_quarantine_allow=1";
}

struct ApplyRequest {
    AllowSet allow;
    std::string probe_target; // "ip:port" | "[v6]:port" | empty
    std::int64_t ttl_seconds = 0;
};

/// `quarantine`. Order matters: validate, preflight, probe the target BEFORE
/// touching anything, write the `applying` record, only then mutate; verify; on
/// failure of an initial apply remove our own rules and the record. The one
/// exception is a result the leg marks `untouched`: the record goes, the host is
/// left alone.
[[nodiscard]] inline Outcome apply_and_verify(Env& env, const ApplyRequest& req, Deadline& dl) {
    std::optional<ProbeTarget> target;
    if (!req.probe_target.empty()) {
        auto t = parse_probe_target(req.probe_target);
        if (!t)
            return refused(t.error());
        target = *t;
    }
    if (req.allow.control.empty())
        return refused("control_set_empty");
    if (req.ttl_seconds != 0 && !validate_ttl(req.ttl_seconds))
        return refused("ttl_out_of_bounds");
    if (target && exception_covers_probe_target(req.allow, *target))
        return refused("probe_target_covered_by_exception");

    const auto loaded = env.store.load();
    if (loaded.kind == StateLoad::Kind::unreadable)
        return refused("state_unreadable");
    if (loaded.kind == StateLoad::Kind::ok) {
        const auto& cur = loaded.state;
        if (cur.phase == Phase::releasing)
            return refused("release_in_progress");
        if (cur.phase == Phase::active) {
            // An `active` record is only true while the OS still enforces it: another
            // actor may have undone it (pf switched off, a table deleted, profile
            // defaults restored). Re-apply the STORED allow set -- a retry never
            // rewrites a contained host's allow list (a missing live control peer is
            // the one addition, converge's repair rule) -- instead of answering
            // `already_active`. A read that fails changes nothing, and a defect a
            // re-apply cannot fix (a dangling anchor, an earlier sibling, a
            // switched-off profile) is reported, not re-applied on every retry.
            const auto ls = env.leg.read_status(cur.os, dl);
            Outcome o;
            if (ls.state == OsState::not_enforcing && ls.reapply_helps) {
                o = detail::converge(env, cur, cur.allow, dl, /*repaired=*/true);
                if (detail::settled(o))
                    o.notes.emplace_back("repaired=1");
            } else {
                // Nothing a re-apply would repair: answer what `quarantine_status`
                // would (residue, an unreadable host and a failed proof included),
                // never `active` over a known gap, notes and all.
                detail::add_notes(o, ls.notes);
                detail::status_from_record(o, cur, ls);
                o.state = cur;
                if (o.status != "degraded")
                    o.notes.emplace_back("already_active=1");
            }
            if (const auto note = allow_set_unchanged_note(loaded, req.allow.exceptions))
                o.notes.emplace_back(*note);
            // Same rule for the TTL: a retry never rewrites a contained host's expiry.
            if (req.ttl_seconds != 0)
                o.notes.emplace_back("ttl_unchanged_release_then_quarantine=1");
            return o;
        }
        // An earlier apply never finished: converge to the requested set. Unlike an
        // `active` host (whose expiry a retry must not rewrite), an incomplete apply
        // has no settled TTL or probe to protect, so the request's own are taken: a
        // retry that names a time limit gets one, and a changed probe target is
        // proven reachable FIRST, exactly as the initial apply does, so a dead target
        // can never read as a proven block.
        QuarantineState seed = cur;
        std::vector<std::string> overlay;
        if (req.ttl_seconds != 0) {
            seed.ttl_expires = env.epoch_now() + req.ttl_seconds;
            overlay.emplace_back("ttl_from_retry=1");
        }
        if (target && target->text() != cur.probe_target) {
            const auto before = env.probe(format_ip(target->ip), target->port, dl.cap(kProbeTimeout));
            if (before == ProbeOutcome::timeout)
                return refused("probe_unreachable_before_apply");
            seed.probe_target = target->text();
            overlay.emplace_back("probe_from_retry=1");
        }
        auto o = detail::converge(env, seed, req.allow, dl);
        if (detail::settled(o))
            o.notes.emplace_back("incomplete_apply_converged=1");
        detail::add_notes(o, overlay);
        return o;
    }

    if (auto why = env.leg.preflight(dl))
        return refused(*why);

    std::optional<ProbeOutcome> before;
    if (target) {
        before = env.probe(format_ip(target->ip), target->port, dl.cap(kProbeTimeout));
        if (*before == ProbeOutcome::timeout)
            return refused("probe_unreachable_before_apply");
    }

    QuarantineState st;
    st.phase = Phase::applying;
    st.generation = 1;
    st.applied_at = env.epoch_now();
    st.ttl_expires = req.ttl_seconds > 0 ? st.applied_at + req.ttl_seconds : 0;
    st.probe_target = target ? target->text() : std::string{};
    st.backend = env.leg.kind();
    st.allow = req.allow;
    // No OS mutation without a recovery record.
    if (!env.store.save(st))
        return refused("state_not_persisted");

    Outcome o;
    o.state = st;
    const PersistOs persist = [&](const OsPayload& os) {
        auto t = st;
        t.os = os;
        return env.store.save(t);
    };
    const auto ap = env.leg.apply(st.allow, st.generation, 0, st.os, dl, persist);
    if (!ap.ok && ap.untouched) {
        // Nothing was written, so there is nothing to undo, and the host may already be
        // contained with its record and restore image lost: a rollback would lift containment
        // this apply did not make (with no image the Windows removal restores the default
        // policy). Drop only the record written above. No record is handed on, so no trigger
        // (the time limit's included) is registered.
        auto r = refused(ap.reason);
        if (!ap.detail.empty())
            r.notes.push_back("detail=" + ap.detail);
        if (!env.store.erase())
            r.notes.emplace_back("state_not_erased=1");
        return r;
    }
    if (!ap.ok)
        return detail::roll_back(env, st, "apply_failed:" + ap.reason, ap.detail, dl, std::move(o));
    detail::add_notes(o, ap.notes);

    const auto v = detail::run_verify(env, st, before, dl);
    o.verify = v.row;
    detail::note_proof(o, v);
    if (verify_action(v.outcome, VerifyMode::initial) == VerifyAction::rollback_to_absence)
        return detail::roll_back(env, st, std::string{to_string(v.outcome)}, {}, dl, std::move(o));

    st.phase = Phase::active;
    st.last_verify = detail::verify_text(v);
    detail::finish_status(o, st, ap, v);
    if (!env.store.save(st)) {
        // Contained but the record still says `applying`: boot recovery re-applies.
        o.status = "partial";
        o.notes.emplace_back("state_not_persisted=1");
    }
    o.state = st;
    return o;
}

namespace detail {

/// Move from `prev` (active, or an incomplete `applying`) to `next` as a new
/// generation: the previous generation stays effective until the new one has
/// committed and verified; a failure removes only what the update added. `repaired`
/// marks a convergence that repairs a host which stopped enforcing the stored set:
/// the record then counts it (repairs, repaired_at) -- on success only, so a failed
/// attempt never reads as a repair -- admits the agent's live control peer into the
/// set when it is missing, and keeps what it applied when the proof fails.
[[nodiscard]] inline Outcome converge(Env& env, QuarantineState prev, const AllowSet& next,
                                      Deadline& dl, bool repaired) {
    Outcome o;
    // A repair re-applies the stored set, but the verification below connects to the
    // endpoint the agent really uses NOW, and a server re-addressed since the quarantine
    // began is not in that set: the proof would fail against a set that cannot pass it.
    // The live peer is admitted the way build_allow_set admits it (published by
    // agents/core from the authenticated stream, never chosen by the host); one that
    // would push the set past the cap is left out, and said.
    AllowSet target = next;
    if (repaired && env.live_control) {
        // Membership, not order: the proof connects to the live peer wherever it sits in the
        // set, so one already listed is left where it is (no reorder, no note, no new
        // generation for a pure reorder). build_allow_set's front-of-set rule is the contract
        // of a NEW set only.
        const auto& live = *env.live_control;
        if (std::find(next.control.begin(), next.control.end(), live) == next.control.end()) {
            if (next.control.size() >= kMaxControlIps) {
                o.notes.emplace_back("control_live_peer_over_cap=1");
            } else {
                target.control.insert(target.control.begin(), live);
                o.notes.push_back(live_peer_note(live));
            }
        }
    }
    QuarantineState cand = prev;
    cand.phase = Phase::applying;
    cand.prev_generation = replaced_generation(prev);
    cand.generation = prev.generation + 1;
    cand.allow = target;
    if (!env.store.save(cand))
        return refused("state_not_persisted");

    const PersistOs persist = [&](const OsPayload& os) {
        auto t = cand;
        t.os = os;
        return env.store.save(t);
    };
    const auto ap = env.leg.apply(cand.allow, cand.generation, cand.prev_generation, cand.os, dl,
                                  persist);
    if (!ap.ok && ap.reason == "call_timed_out") {
        // A mutating tool ran and overran its budget: it may have committed the new
        // set, so neither generation is known to be the one in force. The candidate
        // record stays `applying` (with the OS facts the leg learned) and says so; a
        // retried `quarantine` or the next start converges, which re-applies the full
        // set. Putting the previous record back would describe a host that may no
        // longer match it.
        if (!env.store.save(cand))
            o.notes.emplace_back("state_not_persisted=1");
        if (!ap.detail.empty())
            o.notes.push_back("detail=" + ap.detail);
        o.status = "update_failed";
        o.reason = "commit_unknown";
        o.state = cand;
        return o;
    }
    if (!ap.ok) {
        // The previous generation is still in force: put its record back. The leg's
        // OS facts are carried over: a pf enable token taken before the failure is
        // held by the host, and the record is the only way to release it.
        auto back = prev;
        back.os = cand.os;
        if (!env.store.save(back))
            o.notes.emplace_back("state_restore_failed=1");
        if (!ap.detail.empty())
            o.notes.push_back("detail=" + ap.detail);
        o.status = "update_failed";
        o.reason = ap.reason;
        o.state = back;
        return o;
    }
    add_notes(o, ap.notes);

    // The probe target was proven reachable when the quarantine was first
    // applied, so the "before" side of an update is a reachable placeholder.
    std::optional<ProbeOutcome> before;
    if (!cand.probe_target.empty())
        before = ProbeOutcome::connected;
    const auto v = run_verify(env, cand, before, dl);
    o.verify = v.row;
    note_proof(o, v);
    // A repair never reverts: it re-applies the set the record already holds, so the
    // "previous" generation IS that set and a revert would flush and re-apply it
    // again on every tick for as long as the proof keeps failing. It keeps what it
    // applied and records the failed proof (`active_unproven`); the next tick reads
    // the host as enforcing and does not converge again. An update to a new set
    // still reverts to the set that was proven.
    const auto mode = repaired ? VerifyMode::reapply : VerifyMode::update;
    if (verify_action(v.outcome, mode) == VerifyAction::revert_to_previous) {
        QuarantineState back = cand;
        back.generation = cand.generation + 1;
        back.prev_generation = cand.generation;
        back.allow = prev.allow;
        const auto rv = env.leg.apply(back.allow, back.generation, back.prev_generation, back.os,
                                      dl, [&](const OsPayload& os) {
                                          auto t = back;
                                          t.os = os;
                                          return env.store.save(t);
                                      });
        o.status = "update_failed";
        if (rv.ok) {
            back.phase = Phase::active;
            if (!env.store.save(back))
                o.notes.emplace_back("state_restore_failed=1");
            o.reason = std::string{to_string(v.outcome)};
            o.state = back;
        } else {
            // The failed generation is what is in force; its record stays
            // `applying` so boot recovery retries.
            o.reason = "revert_failed:" + rv.reason;
            o.state = cand;
        }
        return o;
    }

    cand.phase = Phase::active;
    cand.last_verify = verify_text(v);
    if (repaired) {
        if (cand.repairs < 0x7fffffff)
            ++cand.repairs;
        cand.repaired_at = env.epoch_now();
    }
    finish_status(o, cand, ap, v);
    if (!env.store.save(cand)) {
        o.status = "partial";
        o.notes.emplace_back("state_not_persisted=1");
    }
    o.state = cand;
    return o;
}

} // namespace detail

/// `quarantine_allow`. The cap is cumulative; a mandatory allowance is never
/// removed; an unchanged set is a no-op (no mutation, no new generation).
[[nodiscard]] inline Outcome update(Env& env, bool add, const std::vector<Endpoint>& exceptions,
                                    Deadline& dl) {
    const auto loaded = env.store.load();
    if (loaded.kind == StateLoad::Kind::unreadable)
        return refused("state_unreadable");
    if (loaded.kind == StateLoad::Kind::absent || loaded.state.phase != Phase::active)
        return refused("not_active");
    const auto& cur = loaded.state;

    AllowSet next;
    int changed = 0;
    if (add) {
        auto r = add_exceptions(cur.allow, exceptions);
        if (!r)
            return refused(r.error());
        if (const auto t = parse_probe_target(cur.probe_target);
            t && exception_covers_probe_target(*r, *t))
            return refused("probe_target_covered_by_exception");
        changed = static_cast<int>(r->exceptions.size()) -
                  static_cast<int>(cur.allow.exceptions.size());
        next = std::move(*r);
    } else {
        auto r = remove_exceptions(cur.allow, exceptions);
        if (!r)
            return refused(r.error());
        changed = r->removed;
        next = std::move(r->set);
    }
    if (changed == 0) {
        Outcome o;
        // Still no mutation, but never `active` over a gap: answer what
        // `quarantine_status` would, from one live read of the leg (a switched-off
        // profile, a Group Policy that arrived mid-quarantine) AND the record's own
        // residue -- the same ladder a retried `quarantine` uses over an unchanged host.
        const auto ls = env.leg.read_status(cur.os, dl);
        detail::add_notes(o, ls.notes);
        detail::status_from_record(o, cur, ls);
        o.state = cur;
        o.notes.emplace_back("exceptions_unchanged=1");
        return o;
    }
    return detail::converge(env, cur, next, dl);
}

struct ReleaseRequest {
    bool if_ttl_expired = false;
};

/// `release`. Lifting containment is the safe direction, so it is never blocked
/// by a state-write failure or a damaged record: the OS is cleaned regardless.
[[nodiscard]] inline Outcome release(Env& env, const ReleaseRequest& req, Deadline& dl) {
    Outcome o;
    const auto loaded = env.store.load();
    if (req.if_ttl_expired) {
        if (loaded.kind != StateLoad::Kind::ok) {
            o.status = loaded.kind == StateLoad::Kind::unreadable ? "degraded" : "inactive";
            if (loaded.kind == StateLoad::Kind::unreadable)
                o.reason = "state_unreadable";
            return o;
        }
        if (!ttl_expired(loaded.state, env.epoch_now())) {
            // The 30-second tick reads no leg (deliberately: no tool call per tick),
            // so it answers from the record alone and never `active` over a gap or a
            // failed proof the record remembers.
            const auto& st = loaded.state;
            detail::status_from_record_only(o, st);
            o.state = st;
            o.notes.emplace_back("ttl_not_expired=1");
            return o;
        }
        // The limit lapsed and nothing defers it: this release is the expiry. The note
        // rides the outcome into the agent's one log line for it, the ONLY record of an
        // expiry release until the server records them (the trigger's output is dropped).
        o.notes.emplace_back("ttl_expired=1");
    }
    OsPayload os;
    if (loaded.kind == StateLoad::Kind::ok) {
        auto st = loaded.state;
        os = st.os;
        st.phase = Phase::releasing;
        if (!env.store.save(st))
            o.notes.emplace_back("state_not_persisted=1");
        o.state = st;
    } else if (loaded.kind == StateLoad::Kind::unreadable) {
        o.notes.emplace_back("state_unreadable=1");
    } else {
        o.notes.emplace_back("no_state_record=1");
    }
    const auto rm = env.leg.remove(os, dl);
    if (!rm.ok) {
        o.status = "partial";
        o.reason = "release_failed:" + rm.reason;
        if (!rm.detail.empty())
            o.notes.push_back("detail=" + rm.detail);
        detail::add_notes(o, rm.notes); // what the leg learned (e.g. images_not_deleted=1)
        return o;
    }
    detail::add_notes(o, rm.notes);
    if (loaded.kind != StateLoad::Kind::absent && !env.store.erase()) {
        o.notes.emplace_back("state_not_erased=1");
        o.status = "partial";
        o.reason = "state_not_erased";
        return o;
    }
    // Completed, but the leg could not vouch for every rule it was meant to switch back on
    // (Windows `rules_unmatched`): the record is gone either way, so the caller is told here.
    o.status = rm.partial ? "partial" : "inactive";
    if (rm.partial)
        o.reason = "rules_unmatched";
    o.state.reset();
    return o;
}

/// Agent start (init(): after the KV store opens, before Register). Completes an
/// interrupted release; re-applies an `applying`/`active` record as a generation
/// update when the OS is not enforcing it (a reboot, a release by hand). It never
/// rolls back and never releases: an unreachable server at boot must not lift
/// containment. A re-apply that fails puts the record back as it was (an `active`
/// one then reads through the leg on every later status; one already `applying`
/// stays so). A put-back that cannot be saved is `state_restore_failed=1` and
/// leaves what the attempt last wrote, `applying`.
[[nodiscard]] inline Outcome recover_at_init(Env& env, Deadline& dl) {
    Outcome o;
    const auto loaded = env.store.load();
    if (loaded.kind == StateLoad::Kind::absent) {
        o.status = "inactive";
        o.notes.emplace_back("nothing_to_recover=1");
        return o;
    }
    if (loaded.kind == StateLoad::Kind::unreadable) {
        o.status = "degraded";
        o.reason = "state_unreadable";
        return o;
    }
    auto st = loaded.state;
    if (st.phase == Phase::releasing)
        return release(env, ReleaseRequest{}, dl);
    // A time limit that lapsed while the agent was down is released, not re-applied
    // (re-containing a host only to lift it one tick later flushes every pf state).
    if (ttl_expired(st, env.epoch_now()))
        return release(env, ReleaseRequest{.if_ttl_expired = true}, dl);

    const auto ls = env.leg.read_status(st.os, dl);
    const bool enforcing = ls.state == OsState::enforcing;
    StepResult ap = StepResult::success();
    if (!(st.phase == Phase::active && enforcing)) {
        // A record exists, so mutating is permitted; a failed write is a note.
        QuarantineState cand = st;
        cand.phase = Phase::applying;
        cand.prev_generation = detail::replaced_generation(st);
        cand.generation = st.generation + 1;
        if (!env.store.save(cand))
            o.notes.emplace_back("state_not_persisted=1");
        ap = env.leg.apply(cand.allow, cand.generation, cand.prev_generation, cand.os, dl,
                           [&](const OsPayload& os) {
                               auto t = cand;
                               t.os = os;
                               return env.store.save(t);
                           });
        if (!ap.ok) {
            // The failed re-apply FINISHED: nothing of its generation is in force, so
            // the record goes back to what it was, exactly as a failed convergence
            // does. An `active` record then reads through the leg on every later
            // status (degraded|firewall_disabled, policy_not_blocking, os_unreadable)
            // and the next start re-applies it; a record already `applying` (a crash
            // mid-operation) stays `applying`, which IS an operation in progress. The
            // leg's OS facts carry over: a pf token the attempt took is held by the
            // host and the record is the only way to release it.
            auto back = st;
            back.os = cand.os;
            if (!env.store.save(back))
                o.notes.emplace_back("state_restore_failed=1");
            o.status = "degraded";
            o.reason = "reapply_failed:" + (ap.reason == "call_timed_out" ? std::string{"commit_unknown"}
                                                                          : ap.reason);
            o.state = back;
            return o;
        }
        st = cand;
        o.notes.emplace_back("reapplied=1");
    }
    detail::add_notes(o, ap.notes);

    // Informational only: record what the probe saw; never act on it.
    std::optional<ProbeOutcome> before;
    if (!st.probe_target.empty())
        before = ProbeOutcome::connected;
    const auto v = detail::run_verify(env, st, before, dl);
    o.verify = v.row;
    detail::note_proof(o, v);
    if (st.last_verify.empty() && !v.control_ok) {
        // The record's initial apply never completed (no proof was ever recorded) and
        // the control set does not answer: promoting it to `active` would present an
        // unproven containment as settled, and nothing would ever revisit it. It
        // stays `applying` -- `partial|operation_in_progress` -- and the next
        // retried `quarantine` converges and verifies it. Rolling back at boot stays
        // excluded by design: the network may simply not be up yet.
        st.phase = Phase::applying;
        if (!env.store.save(st))
            o.notes.emplace_back("state_not_persisted=1");
        o.status = "partial";
        o.reason = "operation_in_progress";
        o.notes.emplace_back("control_unreachable_unproven=1");
        o.state = st;
        return o;
    }
    st.phase = Phase::active;
    st.last_verify = detail::verify_text(v);
    // A host the leg reads as enforcing but PARTIAL (a gap the leg itself reports) is not
    // `active` here either: the start-time summary says what the next status read will.
    if (enforcing && ls.partial)
        ap.partial = true;
    detail::finish_status(o, st, ap, v);
    if (o.status == "partial" && o.reason.empty() && enforcing && ls.partial)
        o.reason = ls.reason;
    if (!env.store.save(st))
        o.notes.emplace_back("state_not_persisted=1");
    o.state = st;
    return o;
}

// ── Unattended self-check ───────────────────────────────────────────────────

/// The agent-local periodic check (kRepairTriggerId, every kRepairPollSeconds) that
/// notices a host which stopped enforcing its stored containment -- a flushed table, a
/// restored profile default, pf switched off -- without waiting for a status read or a
/// restart. It is NOT a bare `quarantine`: that would start a fresh containment with no
/// record (a trigger outliving a release would re-contain the host) and converge an
/// `applying` record every minute. It only ever moves an `active` record forward, with
/// the record's own STORED allow set (a repair never rewrites a contained host's list
/// beyond admitting the live control peer converge adds when it is missing, so the proof
/// can pass), through the same converge a retried `quarantine` uses, and the shell calls it
/// inside the MutationGate (busy answers, never waits behind another mutation).
///
/// Never acts on an unreadable store (a fault is not "no record"), never converges a
/// record that is not `active`, never re-applies over a read that says a re-apply
/// cannot help. One leg read per call; every outcome carries `repair_tick=1` and every mutation is counted
/// on the record and says `repaired=1`.
[[nodiscard]] inline Outcome repair(Env& env, Deadline& dl) {
    Outcome o;
    o.notes.emplace_back("repair_tick=1");
    const auto loaded = env.store.load();
    if (loaded.kind == StateLoad::Kind::unreadable) {
        o.status = "degraded";
        o.reason = "state_unreadable";
        return o;
    }
    if (loaded.kind == StateLoad::Kind::absent) {
        o.status = "inactive";
        o.notes.emplace_back("nothing_to_repair=1");
        return o;
    }
    const auto& st = loaded.state;
    o.state = st;
    if (st.phase != Phase::active) {
        o.status = "partial";
        o.reason = st.phase == Phase::applying ? "operation_in_progress" : "release_incomplete";
        o.notes.emplace_back("repair_skipped=1");
        return o;
    }
    const auto ls = env.leg.read_status(st.os, dl);
    if (ls.state == OsState::not_enforcing && ls.reapply_helps) {
        auto r = detail::converge(env, st, st.allow, dl, /*repaired=*/true);
        if (detail::settled(r))
            r.notes.emplace_back("repaired=1");
        r.notes.emplace_back("repair_tick=1");
        return r;
    }
    detail::add_notes(o, ls.notes);
    detail::status_from_record(o, st, ls);
    return o;
}

// ── Trigger enforcement (the time limit and the repair self-check) ──────────

/// The agent's trigger engine as the core sees it; the plugin implements it over
/// its PluginContext. Two methods, each a plain success flag.
class TriggerRegistry {
public:
    virtual ~TriggerRegistry() = default;
    [[nodiscard]] virtual bool register_trigger(std::string_view id, std::string_view type,
                                                std::string_view config_json) = 0;
    [[nodiscard]] virtual bool unregister_trigger(std::string_view id) = 0;
};

/// The TTL trigger's config: every `kTtlPollSeconds` the agent dispatches
/// `firewall.release` with `if_ttl_expired=1`, a no-op until the record's TTL has
/// passed. The shape agents/core's parse_trigger_config accepts.
[[nodiscard]] inline std::string ttl_trigger_config() {
    return std::format(
        R"({{"interval_seconds":{},"plugin":"firewall","action":"release","parameters":{{"if_ttl_expired":"1"}}}})",
        kTtlPollSeconds);
}

/// The repair trigger's config: every `kRepairPollSeconds` the agent dispatches
/// `firewall.quarantine` with `repair=1`, which the plugin routes to repair() (no allow
/// set is built, no limit parsed). A `repair=1` dispatch that also carries `ttl_seconds`,
/// `exceptions` or `probe_target` is not that trigger and is refused
/// `repair_with_containment_parameters`.
[[nodiscard]] inline std::string repair_trigger_config() {
    return std::format(
        R"({{"interval_seconds":{},"plugin":"firewall","action":"quarantine","parameters":{{"repair":"1"}}}})",
        kRepairPollSeconds);
}

/// A time limit is enforced by the TTL interval trigger, and every containment record
/// is watched by the repair trigger. Any outcome that leaves a record behind keeps
/// them registered (a failed boot-time re-apply included: the limit still bounds the
/// quarantine, and the expiry release works on a record in any phase); a completed
/// release removes both. A failed registration keeps the quarantine (lifting
/// containment is never the safe response to a bookkeeping failure) and says so
/// PERSISTENTLY: it is recorded as residue on the state record (`ttl_unregistered`,
/// `repair_unregistered`), so every later status reads `partial|<reason>` until a
/// registration succeeds, instead of `active` over a safeguard nothing runs. A no-op
/// poll of either trigger (`ttl_not_expired`, `repair_tick`) registers nothing: both
/// are already in place, and re-registering every 30 or 60 s logs a replace and a fire
/// each time. A poll that found no record (`inactive`) unregisters both, so a trigger
/// that outlived a release stops, as does any stateless `partial` over a record that
/// reads absent (a release that erased it).
inline void settle_triggers(Outcome& o, TriggerRegistry& triggers, StateStore& store) {
    // The triggers go with the record. A `partial` outcome that still has one carries it in
    // `o.state`; a stateless one is a release that completed with rules it could not account
    // for (`rules_unmatched`, the record erased) or a failure with nothing stored, and only a
    // positive read of an ABSENT record says which. An unreadable store keeps them: a
    // bookkeeping failure never lifts a safeguard. The read runs only on a stateless
    // `partial`, never on the 30 or 60 s ticks (they carry the record).
    if (o.status == "inactive" ||
        (o.status == "partial" && !o.state && store.load().kind == StateLoad::Kind::absent)) {
        (void)triggers.unregister_trigger(kRepairTriggerId);
        (void)triggers.unregister_trigger(kTtlTriggerId);
        return;
    }
    if (!o.state || detail::has_note(o, "ttl_not_expired=1") || detail::has_note(o, "repair_tick=1"))
        return;
    auto& st = *o.state;
    bool failed = false;
    bool changed = false;
    const auto settle = [&](std::string_view id, const std::string& config, bool& flag,
                            std::string fail_note, const std::string& residue_note) {
        if (!triggers.register_trigger(id, "interval", config)) {
            o.notes.push_back(std::move(fail_note));
            failed = true;
            changed = changed || !flag;
            flag = true;
        } else if (flag) {
            flag = false;
            changed = true;
            std::erase(o.notes, residue_note); // no longer a residue note of this reply
        }
    };
    settle(kRepairTriggerId, repair_trigger_config(), st.os.repair_unregistered,
           "repair_trigger_unregistered=1", "repair_unregistered=1");
    if (st.ttl_expires > 0)
        settle(kTtlTriggerId, ttl_trigger_config(), st.os.ttl_unregistered,
               "ttl_trigger_unregistered=1", "ttl_unregistered=1");
    if (changed && !store.save(st))
        o.notes.emplace_back("state_not_persisted=1");
    if (failed && (o.status == "active" || o.status == "active_unproven"))
        o.status = "partial";
    // The reason follows the record: a failure names the first residue it left, and a
    // reason that was one of the two trigger residues is recomputed once one cleared.
    const auto trigger_reason = [](std::string_view r) {
        return r == "ttl_unregistered" || r == "repair_unregistered";
    };
    if (o.status == "partial" && (o.reason.empty() ? failed : trigger_reason(o.reason))) {
        const auto why = residue_reason(st.os);
        if (why.empty()) {
            o.reason.clear();
            o.status = std::string{detail::active_token(st)};
        } else {
            o.reason = std::string{why};
        }
    }
}

/// What a throw out of an action leaves: `degraded|exception`, never `refused`
/// (which means nothing was changed -- a throw can follow the `applying` record and
/// part of the mutation). The record, when it loads, is attached so the TTL trigger
/// of an `applying` record is still registered; `quarantine_status` reads the rest.
[[nodiscard]] inline Outcome exception_outcome(const StateLoad& loaded) {
    Outcome o;
    o.status = "degraded";
    o.reason = "exception";
    if (loaded.kind == StateLoad::Kind::ok)
        o.state = loaded.state;
    return o;
}

/// `quarantine_status`: record x live OS. Never mutates, never takes the gate.
[[nodiscard]] inline Outcome report_status(Env& env, Deadline& dl) {
    Outcome o;
    const auto loaded = env.store.load();
    const auto ls = env.leg.read_status(
        loaded.kind == StateLoad::Kind::ok ? loaded.state.os : OsPayload{}, dl);
    detail::add_notes(o, ls.notes);
    if (loaded.kind == StateLoad::Kind::unreadable) {
        o.status = "degraded";
        o.reason = "state_unreadable";
        return o;
    }
    if (loaded.kind == StateLoad::Kind::absent) {
        if (ls.state == OsState::enforcing) {
            o.status = "degraded";
            o.reason = "state_missing_rules_present";
        } else {
            o.status = ls.state == OsState::unreadable ? "degraded" : "inactive";
            if (ls.state == OsState::unreadable)
                o.reason = "os_unreadable";
        }
        return o;
    }
    const auto& st = loaded.state;
    o.state = st;
    // The limit rides the host wall clock (NTP is blocked): a clock behind the apply
    // time means it will not fire until the clock catches up. Said, not acted on.
    if (st.ttl_expires > 0 && env.epoch_now() < st.applied_at)
        o.notes.emplace_back("clock_before_apply=1");
    if (st.phase == Phase::applying) {
        o.status = "partial";
        o.reason = "operation_in_progress";
        return o;
    }
    if (st.phase == Phase::releasing) {
        o.status = "partial";
        o.reason = "release_incomplete";
        return o;
    }
    detail::status_from_record(o, st, ls);
    return o;
}

// ── Output rows and result status ───────────────────────────────────────────

/// `status|<token>[|<reason>]`, an extra `refused|` / `rolled_back|` row for the
/// two outcomes callers key on, the verify row, the allow set and the facts an
/// operator audits (backend, generation, ttl, probe target).
[[nodiscard]] inline std::vector<std::string> render_rows(const Outcome& o) {
    std::vector<std::string> rows;
    rows.push_back(o.reason.empty() ? std::format("status|{}", o.status)
                                    : std::format("status|{}|{}", o.status, o.reason));
    if ((o.status == "refused" || o.status == "rolled_back") && !o.reason.empty())
        rows.push_back(std::format("{}|{}", o.status, o.reason));
    if (o.verify)
        rows.push_back(*o.verify);
    if (o.state) {
        const auto& s = *o.state;
        rows.push_back(std::format("note|backend={}", to_string(s.backend)));
        rows.push_back(std::format("note|generation={}", s.generation));
        if (s.ttl_expires > 0)
            rows.push_back(std::format("note|ttl_expires={}", s.ttl_expires));
        if (!s.probe_target.empty())
            rows.push_back(std::format("note|probe_target={}", s.probe_target));
        rows.emplace_back("allow|loopback|lo");
        for (const auto& c : s.allow.control)
            rows.push_back(std::format("allow|control|{}", canonical(c)));
        rows.emplace_back("allow|dhcp|udp/67-68");
        for (const auto& r : s.allow.resolvers)
            rows.push_back(std::format("allow|resolver|{}", format_ip(r)));
        rows.emplace_back("allow|nd|icmpv6/133-136");
        for (const auto& e : s.allow.exceptions)
            rows.push_back(std::format("allow|exception|{}", canonical(e)));
    }
    for (const auto& n : o.notes)
        rows.push_back("note|" + n);
    return rows;
}

struct ResultKind {
    enum class Kind : std::uint8_t { ok, unavailable, constrained } kind = Kind::ok;
    bool partial = false;
    std::string provenance; // firewall:<token>
};

[[nodiscard]] inline ResultKind result_kind(const Outcome& o) {
    ResultKind r;
    r.provenance = "firewall:" + o.status;
    if (o.status == "active" || o.status == "inactive") {
        r.kind = ResultKind::Kind::ok;
    } else if (o.status == "active_unproven") {
        r.kind = ResultKind::Kind::ok;
        r.partial = true;
    } else if (o.status == "partial" || o.status == "degraded") {
        r.kind = ResultKind::Kind::constrained;
        r.partial = true;
    } else {
        r.kind = ResultKind::Kind::unavailable;
        r.partial = true;
    }
    return r;
}

// ── The agent's log line for an outcome ─────────────────────────────────────

enum class LogLevel : std::uint8_t { none, info, warn, error };

/// What the agent logs for an outcome (the core logs nothing itself; the plugin maps
/// this onto spdlog). A thrown action is `error`. The two unattended ticks are quiet
/// unless they did or found something: the 30 s time-limit poll before expiry logs
/// nothing; a repair tick logs when it re-applied the host (`info`, `repaired=1`) or
/// when it found the host degraded or failed to repair (`warn`), and stays silent for a healthy host, an operation in progress and a
/// residue the record already carries (a persistent partial must not warn every
/// minute). Every other action logs a state change at `info` (`quarantine_status` is a
/// read and logs nothing when it is fine) and anything not OK at `warn`.
[[nodiscard]] inline LogLevel log_level(std::string_view action, const Outcome& o) {
    if (o.status == "degraded" && o.reason == "exception")
        return LogLevel::error;
    if (detail::has_note(o, "ttl_not_expired=1"))
        return LogLevel::none;
    if (detail::has_note(o, "repair_tick=1")) {
        if (detail::has_note(o, "repaired=1"))
            return LogLevel::info;
        const bool quiet = o.status == "active" || o.status == "active_unproven" ||
                           o.status == "inactive" || o.status == "partial";
        return quiet ? LogLevel::none : LogLevel::warn;
    }
    if (o.status == "active" || o.status == "inactive")
        return action == "quarantine_status" ? LogLevel::none : LogLevel::info;
    return LogLevel::warn;
}

/// `firewall: <action> -> <status>[:<reason>][ <note>...]`. The notes ride the line:
/// an expiry release reads `firewall: release -> inactive ttl_expired=1`, and that line
/// is the agent's own record of it (the server's is its own status read). Notes are `k=v`
/// tokens built by the core and the legs (free text is sanitised at its source).
[[nodiscard]] inline std::string log_line(std::string_view action, const Outcome& o) {
    if (o.status == "degraded" && o.reason == "exception")
        return std::format("firewall: {} threw; outcome degraded:exception", action);
    auto line = std::format("firewall: {} -> {}{}{}", action, o.status, o.reason.empty() ? "" : ":",
                            o.reason);
    for (const auto& n : o.notes) {
        line += ' ';
        line += n;
    }
    return line;
}

} // namespace yuzu::firewall::quarantine
