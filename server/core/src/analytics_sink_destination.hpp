#pragma once

/// @file analytics_sink_destination.hpp
/// Pure parse and shape checks for the ClickHouse analytics sink's operator-set destination
/// (`--clickhouse-url`, `--clickhouse-database`, `--clickhouse-table`; #8277, refs #663). No I/O.
///
/// The sink's destination is process configuration (argv / environment); there is no runtime setter.
/// `parse_clickhouse_url` refuses a value the sink could never deliver to or must never log, and
/// returns the REBUILT origin (`scheme://host:port`): every later judgement and log line uses that
/// origin, never the text the operator typed. The address-class judgement itself is
/// `outbound_destination_guard.hpp` (one classifier, `DestinationPolicy::legacy_delivery()`); this
/// file adds no second one. A name is not resolved here: the delivery-time vet covers real names.
///
/// What the parse refuses: an empty value, control bytes, userinfo (`user:pass@`; credentials go in
/// `--clickhouse-user` / `--clickhouse-password`), a scheme other than http or https, any query or
/// fragment (so a `?user=&password=` credential form cannot ride in the URL), any path other than
/// empty or `/`, a host outside `[A-Za-z0-9._-]` or a bracketed IPv6 literal, an unbracketed IPv6
/// literal, a malformed IPv6 literal, a missing or out-of-range port, and a literal destination in
/// the never-allowed address tier or a numeric spelling the resolver reads as an address.
/// Loopback and private ranges are accepted: an on-prem ClickHouse is the intended deployment.

#include "outbound_destination_guard.hpp"

#include <cstddef>
#include <expected>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::server {

inline constexpr int kClickHouseDefaultPort = 8123;

struct ClickHouseTarget {
    std::string scheme;   ///< "http" or "https"
    std::string host;     ///< bare host (no brackets, no port)
    int port{kClickHouseDefaultPort};
    /// `scheme://host:port` (IPv6 hosts bracketed): the ONLY form judged, connected to and logged.
    std::string origin;
};

namespace detail {

[[nodiscard]] inline bool is_clickhouse_host_char(char c) noexcept {
    return is_ascii_alpha(c) || is_ascii_digit(c) || c == '.' || c == '_' || c == '-';
}

} // namespace detail

/// `--clickhouse-url` text -> the target, or the reason it is refused (a fixed phrase, never the
/// value).
[[nodiscard]] inline std::expected<ClickHouseTarget, std::string>
parse_clickhouse_url(std::string_view url) {
    using Err = std::unexpected<std::string>;
    if (url.empty())
        return Err("the URL is empty");
    if (url_has_control_bytes(url))
        return Err("the URL contains a control byte");

    ClickHouseTarget t;
    std::string_view rest = url;
    if (const auto se = rest.find("://"); se != std::string_view::npos) {
        std::string scheme(rest.substr(0, se));
        for (auto& c : scheme)
            if (c >= 'A' && c <= 'Z')
                c = static_cast<char>(c - 'A' + 'a');
        if (scheme != "http" && scheme != "https")
            return Err("the scheme must be http or https");
        t.scheme = std::move(scheme);
        rest.remove_prefix(se + 3);
    } else {
        t.scheme = "http";
    }

    const auto end = detail::authority_end(rest);
    const std::string_view authority = rest.substr(0, end);
    const std::string_view tail = end == std::string_view::npos ? std::string_view{} : rest.substr(end);
    if (tail.find_first_of("?#") != std::string_view::npos)
        return Err("the URL must not carry a query or fragment");
    if (!tail.empty() && tail != "/")
        return Err("the URL must not carry a path");
    if (authority.find('@') != std::string_view::npos)
        return Err("the URL must not carry credentials (use --clickhouse-user and "
                   "--clickhouse-password)");
    if (authority.empty())
        return Err("the URL has no host");

    std::string_view host_text;
    std::string_view port_text;
    bool has_port = false;
    bool bracketed = false;
    if (authority.front() == '[') {
        const auto close = authority.find(']');
        if (close == std::string_view::npos || close == 1)
            return Err("the IPv6 literal is malformed");
        host_text = authority.substr(1, close - 1);
        bracketed = true;
        const auto after = authority.substr(close + 1);
        if (!after.empty()) {
            if (after.front() != ':')
                return Err("the IPv6 literal is malformed");
            has_port = true;
            port_text = after.substr(1);
        }
        for (char c : host_text)
            if (!(detail::is_ascii_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') ||
                  c == ':'))
                return Err("the IPv6 literal is malformed");
        if (!oidc::egress::classify_literal(host_text))
            return Err("the IPv6 literal is malformed");
    } else {
        const auto colon = authority.find(':');
        if (colon != std::string_view::npos) {
            if (authority.find(':', colon + 1) != std::string_view::npos)
                return Err("an IPv6 literal must be written in brackets");
            has_port = true;
            port_text = authority.substr(colon + 1);
            host_text = authority.substr(0, colon);
        } else {
            host_text = authority;
        }
        if (host_text.empty())
            return Err("the URL has no host");
        if (host_text.size() > 253)
            return Err("the host is longer than 253 bytes");
        for (char c : host_text)
            if (!detail::is_clickhouse_host_char(c))
                return Err("the host contains a character outside A-Z a-z 0-9 . _ -");
    }

    if (has_port) {
        if (port_text.empty() || port_text.size() > 5)
            return Err("the port is not a number from 1 to 65535");
        int port = 0;
        for (char c : port_text) {
            if (!detail::is_ascii_digit(c))
                return Err("the port is not a number from 1 to 65535");
            port = port * 10 + (c - '0');
        }
        if (port < 1 || port > 65535)
            return Err("the port is not a number from 1 to 65535");
        t.port = port;
    }

    t.host = std::string(host_text);
    t.origin = t.scheme + "://" + (bracketed ? "[" + t.host + "]" : t.host) + ":" +
               std::to_string(t.port);
    // The rebuilt origin only: never the text the operator typed.
    if (url_literal_destination_refused(t.origin))
        return Err("the destination is an address the server never delivers to (link-local, "
                   "cloud metadata, unspecified, multicast or reserved)");
    return t;
}

/// True when the sink would send over plain http to a PUBLIC vetted address: the events and the
/// ClickHouse credential header would cross the network unencrypted. Advice only (a throttled
/// warning), never a refusal. Judges the vetted answer: the pinned addresses of a resolved name, or
/// the literal host.
[[nodiscard]] inline bool is_plain_http_to_public(const ClickHouseTarget& t,
                                                   const VettedDestination& vetted) {
    if (t.scheme != "http")
        return false;
    const auto is_public = [](std::string_view addr) {
        const auto c = oidc::egress::classify_literal(addr);
        return c && *c == oidc::egress::AddressClass::Public;
    };
    if (vetted.pinned_ips.empty())
        return is_public(vetted.host);
    for (const auto& ip : vetted.pinned_ips)
        if (is_public(ip))
            return true;
    return false;
}

/// `--clickhouse-database` / `--clickhouse-table` are concatenated into the request target, so
/// they are refused unless they are plain identifiers: `[A-Za-z0-9_]`, 1..128 bytes. A table may
/// also be a `db.table` name (`allow_dot`: exactly one interior dot, never leading, trailing or
/// doubled). The database is sent as a query value, where `-` is URL-unreserved and adds no
/// injection surface (`allow_hyphen`); the table is concatenated unquoted into the INSERT
/// statement, so it never takes a hyphen.
[[nodiscard]] inline bool is_valid_clickhouse_identifier(std::string_view s, bool allow_dot,
                                                         bool allow_hyphen = false) noexcept {
    if (s.empty() || s.size() > 128)
        return false;
    std::size_t dots = 0;
    for (std::size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '.' && allow_dot) {
            if (i == 0 || i + 1 == s.size() || ++dots > 1)
                return false;
            continue;
        }
        if (!(detail::is_ascii_alpha(c) || detail::is_ascii_digit(c) || c == '_' ||
              (allow_hyphen && c == '-')))
            return false;
    }
    return true;
}

/// True when the connection object's host and port are exactly the judged target's. A client that
/// could not parse the origin falls back to its whole text as a host on port 80; such a client
/// must never send.
[[nodiscard]] inline bool client_matches_target(std::string_view client_host, int client_port,
                                                std::string_view target_host,
                                                int target_port) noexcept {
    return client_host == target_host && client_port == target_port;
}

/// A response-body prefix for a log line: printable ASCII kept, every other byte written as
/// `\xNN`, so a peer cannot forge or split a log record.
[[nodiscard]] inline std::string escape_body_prefix_for_log(std::string_view s) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        const auto u = static_cast<unsigned char>(c);
        if (u >= 0x20 && u < 0x7f && c != '\\') {
            out.push_back(c);
        } else {
            out += "\\x";
            out.push_back(kHex[u >> 4]);
            out.push_back(kHex[u & 0x0f]);
        }
    }
    return out;
}

} // namespace yuzu::server
