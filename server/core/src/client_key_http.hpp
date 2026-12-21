#pragma once

/// @file client_key_http.hpp
///
/// The httplib glue around the pure resolver (client_key.hpp). ONE helper, called from BOTH
/// sites that key login work on the client (#8307): the pre-routing LOGIN rate-limiter bucket
/// in server.cpp and `AuthRoutes::acquire_pbkdf2`. Extend it, never fork a second resolution at
/// a third site, or the limiter and the PBKDF2 budget would disagree about who a client is.
///
/// Only the LOGIN bucket and the PBKDF2 budget use the resolved key. The API rate-limit bucket,
/// the probe bucket and every audit `source_ip` stay the TCP peer (`req.remote_addr`).

#include "client_key.hpp"

#include <httplib.h>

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

} // namespace yuzu::server::client_key
