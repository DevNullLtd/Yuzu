#pragma once

/// @file client_key_http.hpp
///
/// The httplib / metrics glue around the pure resolver (client_key.hpp). ONE helper per
/// decision, called from the sites that key login work on the client (#8307): the pre-routing
/// rate limiter in server.cpp (through `limiter_key_for`) and `AuthRoutes::acquire_pbkdf2`
/// (through `resolve_login_client_key`). Extend them, never fork a second resolution at a third
/// site, or the limiter and the PBKDF2 budget would disagree about who a client is. The unit
/// tests call these same functions, so they exercise the production glue.
///
/// The LOGIN bucket, the PBKDF2 budget and the per-source password lockout (its lock, address
/// recognition and `auth.lockout.*` detail) use the trust-resolved key. The API and probe
/// buckets use `canonical_peer_key` (the same /64 collapse, no trust logic, no header read) and
/// every audit `source_ip` is the raw TCP peer (`req.remote_addr`).

#include "client_key.hpp"
#include "rate_limiter.hpp"

#include <yuzu/metrics.hpp>

#include <httplib.h>
#include <spdlog/spdlog.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace yuzu::server::client_key {

/// The `X-Forwarded-For` header with repeated lines joined in order with ", " (an HTTP list
/// header sent as several lines is one list; httplib's `get_header_value` would return only the
/// first line, and a client could place its own line before the proxy's).
[[nodiscard]] inline std::string joined_forwarded_for(const httplib::Request& req) {
    std::string out;
    auto range = req.headers.equal_range("X-Forwarded-For");
    for (auto it = range.first; it != range.second; ++it) {
        if (!out.empty())
            out += ", ";
        out += it->second;
    }
    return out;
}

/// The client key for the login limiter and the PBKDF2 budget. No side effects: the caller that
/// owns the metrics counts `Result::note` (the pre-routing limiter does, once per login-bucket
/// request; `acquire_pbkdf2` does not, so a login is never counted twice).
[[nodiscard]] inline Result resolve_login_client_key(const httplib::Request& req,
                                                     const TrustedProxyConfig& cfg) {
    return resolve_client_key_with(req.remote_addr, cfg,
                                   [&] { return joined_forwarded_for(req); });
}

/// The pre-routing limiter's key: the trust-resolved client for the LOGIN bucket (`is_login`),
/// the pure /64 canonical peer (no trust logic, no header) for every other bucket.
[[nodiscard]] inline Result limiter_key_for(const httplib::Request& req, bool is_login,
                                            const TrustedProxyConfig& cfg) {
    if (is_login)
        return resolve_login_client_key(req, cfg);
    return {canonical_peer_key(req.remote_addr), Note::kOk, is_reserved_peer(req.remote_addr, cfg)};
}

/// Key ceiling of each reserved-source limiter instance. The reserved list bounds who can reach
/// them; this bounds their memory.
inline constexpr std::size_t kReservedMaxBuckets = std::size_t{1} << 16;

/// The pre-routing limiters: the two ordinary ones, the two only reserved sources use, and the
/// known-device cookie's (#8307).
struct LimiterSet {
    RateLimiter& login;
    RateLimiter& api;
    RateLimiter& login_reserved;
    RateLimiter& api_reserved;
    /// #8307: POST /login and /login/mfa carrying a verified known-device cookie.
    RateLimiter& login_device;
};

[[nodiscard]] inline RateLimiter& limiter_for(const LimiterSet& set, bool is_login, bool reserved) {
    if (reserved)
        return is_login ? set.login_reserved : set.api_reserved;
    return is_login ? set.login : set.api;
}

struct Admission {
    bool admitted{false};
    Result key;
    /// Admitted only by a known-device cookie's bucket (#8307): the handler must refuse with the
    /// same 429 unless the account it is about is the cookie's.
    bool device_only{false};
};

/// The pre-routing rate-limit decision: one key, one limiter, one token. A reserved source has
/// its own limiter instance (same rate), so keys created by other sources can neither fill its
/// map nor spend its overflow bucket (#10879). It is still rate limited. `device_key` is
/// non-empty only for a login request whose known-device cookie verified (#8307): when such a
/// request's unreserved source bucket refuses, it may still spend a token of the cookie's own
/// instance, and is then marked `device_only`.
[[nodiscard]] inline Admission admit_rate_limit(const LimiterSet& set, const httplib::Request& req,
                                                bool is_login, const TrustedProxyConfig& cfg,
                                                const std::string& device_key = {}) {
    auto key = limiter_key_for(req, is_login, cfg);
    // The source's bucket is charged first, whether or not a cookie came with the request, so a
    // cookie can only add admission, never take it away.
    if (limiter_for(set, is_login, key.reserved).allow(key.key))
        return {true, std::move(key)};
    const bool device =
        is_login && !key.reserved && !device_key.empty() && set.login_device.allow(device_key);
    return {device, std::move(key), device};
}

/// The boot log of the resolved posture: a WARN for each trusted range wider than /16 (IPv4) or
/// /48 (IPv6), then the trusted-proxy line and the reserved-source line. With no proxy configured
/// the first is a WARN while a reserved list or the account lockout is active: behind a proxy on
/// this host every client is then one loopback address. Called where the server installs the
/// configuration: the log file sink exists by then, and a `Config` built without `main.cpp` is
/// logged too.
inline void log_client_key_posture(const TrustedProxyConfig& cfg, bool lockout_active) {
    for (const auto& wide : cfg.wide_ranges())
        spdlog::warn("--auth-trusted-proxy-cidr '{}' is wider than /16 (IPv4) or /48 (IPv6): "
                     "every host in it is trusted to choose its own login rate-limit and "
                     "password-hash key through X-Forwarded-For. Name the proxy addresses "
                     "(or a narrow range) instead.",
                     wide);
    const auto reserved = cfg.reserved_sources().network_count();
    if (cfg.enabled())
        spdlog::info("Login client key: {} trusted proxy range(s), proxy count {}: a peer inside "
                     "one is keyed on its X-Forwarded-For entry {} place(s) from the right; any "
                     "other peer on its own address (IPv6 on its /64). Audit source_ip is the "
                     "TCP peer; the API and probe rate limits never read the header.",
                     cfg.network_count(), cfg.count(), cfg.count());
    else if (reserved > 0 || lockout_active)
        spdlog::warn("Login client key: no trusted proxy configured; every client is its TCP peer "
                     "(IPv6 on its /64). Behind a proxy, load balancer or NAT all users share one "
                     "key{}: set --auth-trusted-proxy-cidr and --auth-trusted-proxy-count if there "
                     "is one. Ignore this if clients connect to this server directly.",
                     is_reserved_peer("127.0.0.1", cfg) || is_reserved_peer("::1", cfg)
                         ? ", and behind a proxy on this host every client is loopback, so every "
                           "client counts as a reserved source"
                         : "");
    else
        spdlog::info("Login client key: no trusted proxy configured; every client is its TCP peer "
                     "(IPv6 on its /64).");
    std::string list;
    for (const auto& entry : cfg.reserved_sources().entries())
        list += (list.empty() ? "" : ", ") + entry;
    spdlog::info("Reserved sources (--auth-reserved-source-cidr): {} range(s): {}", reserved,
                 reserved == 0 ? "none, so no address keeps login capacity of its own" : list);
}

/// At most one WARN per 60 s: a trusted, reserved peer sent no X-Forwarded-For entry.
inline void warn_no_claim_from_reserved_peer() {
    static std::atomic<std::int64_t> next_ms{0};
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now().time_since_epoch())
                         .count();
    auto due = next_ms.load(std::memory_order_relaxed);
    if (now < due || !next_ms.compare_exchange_strong(due, now + 60'000))
        return;
    spdlog::warn("A trusted proxy address that is also a reserved source sent no X-Forwarded-For "
                 "header; the request is keyed on that address and treated as reserved. Expected "
                 "for a client on the proxy host connecting directly. If the proxy forwards "
                 "clients without the header, every client behind it is reserved and shares one "
                 "key: configure the proxy to append X-Forwarded-For.");
}

/// Count a degraded outcome in `yuzu_auth_client_key_degraded_total{reason}` (closed label set,
/// the key is never a label). `kOk` counts nothing.
inline void count_degraded(yuzu::MetricsRegistry& metrics, Note note) {
    if (note == Note::kOk)
        return;
    metrics.counter("yuzu_auth_client_key_degraded_total", {{"reason", to_string(note)}})
        .increment();
    if (note == Note::kNoClaimReservedPeer)
        warn_no_claim_from_reserved_peer();
}

} // namespace yuzu::server::client_key
