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
/// Only the LOGIN bucket and the PBKDF2 budget use the trust-resolved key. The API and probe
/// buckets use `canonical_peer_key` (the same /64 collapse, no trust logic, no header read) and
/// every audit `source_ip` is the raw TCP peer (`req.remote_addr`).

#include "client_key.hpp"

#include <yuzu/metrics.hpp>

#include <httplib.h>
#include <spdlog/spdlog.h>

#include <string>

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
    return {canonical_peer_key(req.remote_addr), Note::kOk};
}

/// The boot log of the resolved posture: a WARN for each trusted range wider than /16 (IPv4) or
/// /48 (IPv6), then one INFO line. Called where the server installs the configuration: the log
/// file sink exists by then, and a `Config` built without `main.cpp` is logged too.
inline void log_client_key_posture(const TrustedProxyConfig& cfg) {
    for (const auto& wide : cfg.wide_ranges())
        spdlog::warn("--auth-trusted-proxy-cidr '{}' is wider than /16 (IPv4) or /48 (IPv6): "
                     "every host in it is trusted to choose its own login rate-limit and "
                     "password-hash key through X-Forwarded-For. Name the proxy addresses "
                     "(or a narrow range) instead.",
                     wide);
    if (cfg.enabled())
        spdlog::info("Login client key: {} trusted proxy range(s), proxy count {}: a peer inside "
                     "one is keyed on its X-Forwarded-For entry {} place(s) from the right; any "
                     "other peer on its own address (IPv6 on its /64). Audit source_ip is the "
                     "TCP peer; the API and probe rate limits never read the header.",
                     cfg.network_count(), cfg.count(), cfg.count());
    else
        spdlog::info("Login client key: no trusted proxy configured; every client is its TCP peer "
                     "(IPv6 on its /64). Behind a proxy, load balancer or NAT all users share one "
                     "key: set --auth-trusted-proxy-cidr and --auth-trusted-proxy-count.");
}

/// Count a degraded outcome in `yuzu_auth_client_key_degraded_total{reason}` (closed label set,
/// the key is never a label). `kOk` counts nothing.
inline void count_degraded(yuzu::MetricsRegistry& metrics, Note note) {
    if (note == Note::kOk)
        return;
    metrics.counter("yuzu_auth_client_key_degraded_total", {{"reason", to_string(note)}})
        .increment();
}

} // namespace yuzu::server::client_key
