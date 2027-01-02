#pragma once

/// @file request_credential_pin.hpp
/// One credential per HTTP request.
///
/// A request can carry more than one credential (a session cookie, `Authorization: Bearer`,
/// `X-Yuzu-Token`) and `AuthRoutes::resolve_session` takes the first that still works. Gates and
/// handlers each resolve again, so without a pin a second credential answers when the first one
/// dies in the middle of the request, and two credentials' authority combine.
///
/// The first successful resolution of a request pins its credential
/// (`stream_attach::credential_id`). Every later resolution of that request yields the same
/// credential or nothing. Role, elevation and MFA proof age are not part of the credential, so a
/// step-up or a JIT elevation does not change it.
///
/// Lifetime: the pin is per worker thread and lives only inside a request scope. Pre-routing opens
/// it (`begin_request`), post-routing ends it (`detail::finish_step_up_pass`), and `TestRouteSink`
/// opens and ends one per dispatch. Outside a scope nothing is pinned or refused, so a held-open
/// response provider (which httplib runs after post-routing) and a background thread are not
/// covered. The three SSE execution streams compare the attach credential on each recheck
/// themselves (`stream_attach.hpp`), and the two MCP stream pumps open a scope pinned to it for
/// each recheck (`mcp::revalidate_attached`). A resolution made on another thread during a request
/// is not covered either. The pin is not keyed on the `httplib::Request` address: a copy of the
/// request resolved on the same thread is held to the same credential.

#include "stream_attach.hpp"

#include <yuzu/server/auth_types.hpp>

#include <spdlog/spdlog.h>

#include <atomic>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::server::request_pin {

struct Pin {
    bool open{false};
    /// The session of the first successful resolution in this scope.
    std::optional<auth::Session> first;
    std::string first_id;
    /// Account of the first refused session naming someone other than `first`. Audit only.
    std::string refused_other;
    /// The role of the last resolution a gate acted on. Audit labelling only.
    std::optional<auth::Role> gate_role;
};

[[nodiscard]] inline Pin& current() {
    thread_local Pin pin;
    return pin;
}

inline void end_request() noexcept {
    Pin& pin = current();
    pin.open = false;
    pin.first.reset();
    pin.first_id.clear();
    pin.refused_other.clear();
    pin.gate_role.reset();
}

/// Drops whatever an earlier request on this thread left and opens a new scope.
inline void begin_request() noexcept {
    end_request();
    current().open = true;
}

/// Whether `session` may answer for this request. Pins it when it is the first one.
[[nodiscard]] inline bool admits(const auth::Session& session) {
    Pin& pin = current();
    if (!pin.open)
        return true;
    std::string id = stream_attach::credential_id(session);
    if (!pin.first) {
        pin.first = session;
        pin.first_id = std::move(id);
        return true;
    }
    if (id == pin.first_id)
        return true;
    if (pin.refused_other.empty() && session.username != pin.first->username)
        pin.refused_other = session.username;
    // One sampled line with a fixed text: no username, no credential.
    static std::atomic<std::uint64_t> refused{0};
    constexpr std::uint64_t kLogEvery = 100;
    if (refused.fetch_add(1, std::memory_order_relaxed) % kLogEvery == 0) {
        try {
            spdlog::warn("request credential pin: a session resolution was refused because it is "
                         "not the credential this request was first authenticated with (1 log per "
                         "{} occurrences)",
                         kLogEvery);
        } catch (...) { // NOLINT(bugprone-empty-catch)
        }
    }
    return false;
}

/// `admits`, for a caller that has made an authorization decision on `session` and needs the
/// request held to it even if no scope is open.
[[nodiscard]] inline bool bind(const auth::Session& session) {
    current().open = true;
    return admits(session);
}

/// Whether the API token `token_id` may answer for this request, for the one reader that looks at
/// a token row without building a session (the stream credential check). Pins nothing.
[[nodiscard]] inline bool admits_token(std::string_view token_id) noexcept {
    const Pin& pin = current();
    return !pin.open || !pin.first || pin.first->api_token_id == token_id;
}

/// Who this request was first authenticated as, for audit rows written after that credential has
/// stopped resolving. Null outside a scope or before any resolution. Never an authorization input.
[[nodiscard]] inline const auth::Session* first_actor() noexcept {
    const Pin& pin = current();
    return pin.open && pin.first ? &*pin.first : nullptr;
}

/// Records the role a gate is about to decide on. Never an authorization input.
inline void note_gate_role(auth::Role role) noexcept {
    Pin& pin = current();
    if (pin.open)
        pin.gate_role = role;
}

/// What `note_gate_role` last recorded in this request's scope.
[[nodiscard]] inline std::optional<auth::Role> gate_role() noexcept {
    const Pin& pin = current();
    return pin.open ? pin.gate_role : std::nullopt;
}

/// The other account a refused credential of this request named, or empty. A route that records a
/// principal change needs it: the refusal answers 401 before the route's own comparison can run.
/// Never an authorization input.
[[nodiscard]] inline const std::string& refused_principal() noexcept {
    return current().refused_other;
}

/// One request-credential scope, for code that runs outside the pre-routing and post-routing pair.
struct RequestScope {
    RequestScope() noexcept { begin_request(); }
    ~RequestScope() { end_request(); }
    RequestScope(const RequestScope&) = delete;
    RequestScope& operator=(const RequestScope&) = delete;
};

} // namespace yuzu::server::request_pin
