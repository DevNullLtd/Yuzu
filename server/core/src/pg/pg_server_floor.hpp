#pragma once

/// @file pg_server_floor.hpp
/// The ONE PostgreSQL server version floor, checked once at boot (server.cpp, right after the
/// probe checkout) and never again per store. Store-free: no libpq call, no pool, no store type, so
/// the predicate and the message are unit-testable without a database.
///
/// Why 16. The documented floor is PostgreSQL 16. The first server code that needs a feature a
/// supported version could lack is the removals claim repair, a `MERGE` (PostgreSQL 15 and later);
/// on 14 every prune pass would fail for good with an hourly error and nothing deleted. One shared
/// floor replaces a per-store check, so a store added later does not decide its own minimum.
///
/// Why at boot and not in the pool. A pool-level check would fail every connect and be retried with
/// backoff: the server would keep running against a database it must not use. The boot probe is the
/// one place that can refuse to start (`startup_failed_`).
///
/// The version is libpq's `PQserverVersion` form: 160000 is 16.0, 150012 is 15.12. It is 0 when the
/// connection is not usable, which the message tells apart from "too old".

#include <string>

namespace yuzu::server::pg {

/// The oldest PostgreSQL server the server starts against (PQserverVersion form: 160000 is 16.0).
inline constexpr int kMinPgServerVersion = 160000;

/// True when `server_version` (PQserverVersion) is at or above `kMinPgServerVersion`. 0 (the value
/// libpq returns for a connection that is not usable) is never supported.
[[nodiscard]] constexpr bool pg_server_version_supported(int server_version) noexcept {
    return server_version >= kMinPgServerVersion;
}

/// The major.minor text of a PQserverVersion value (160004 is "16.4": from PostgreSQL 10 on libpq
/// encodes major * 10000 + minor). A value of 0 or below is "unknown".
[[nodiscard]] inline std::string pg_server_version_text(int server_version) {
    if (server_version <= 0)
        return "unknown";
    return std::to_string(server_version / 10000) + "." + std::to_string(server_version % 10000);
}

/// The one refusal message, naming the floor. An empty string when `server_version` is supported.
/// A version of 0 reads "could not read the PostgreSQL server version" (the connection is not
/// usable), never "too old".
[[nodiscard]] inline std::string pg_server_floor_message(int server_version) {
    if (pg_server_version_supported(server_version))
        return {};
    const std::string floor = std::to_string(kMinPgServerVersion / 10000);
    if (server_version <= 0)
        return "could not read the PostgreSQL server version (the connection is not usable); "
               "the server needs PostgreSQL " +
               floor + " or newer";
    return "PostgreSQL server version " + pg_server_version_text(server_version) +
           " is older than " + floor + ": the server needs PostgreSQL " + floor + " or newer";
}

} // namespace yuzu::server::pg
