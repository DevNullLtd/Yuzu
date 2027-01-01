#pragma once

/// @file request_activity.hpp
///
/// Whether a request is the operator's own activity, for the session inactivity window
/// (`--session-inactivity-secs`). A page left open keeps making requests of its own (timer polls,
/// event-stream reconnects); those must not keep the session alive.
///
/// The ONE decision, applied by `AuthRoutes::resolve_session` (the cookie chokepoint): extend it,
/// never add a second one. It changes whether the read slides the idle window
/// (`auth::SessionTouch`), and whether a session that could not be read at all is refused with a
/// retryable 503 instead of 401 (`AuthRoutes::session_unreadable`). It never changes whether the
/// request authenticates or what it may do, so the client-supplied header can do no more than
/// stop a session being extended and soften a refusal the caller gets anyway.

#include <yuzu/server/auth_types.hpp> // auth::SessionTouch

#include <httplib.h>

#include <string_view>

namespace yuzu::server {

/// Set by the dashboard's shared script (`kActivityScript`, app_shell.cpp) on every request that no
/// recent operator input caused. `tests/test_session_activity_marker.py` pins the two spellings.
inline constexpr char kAutomaticRequestHeader[] = "X-Yuzu-Automatic";

/// The event streams. A browser `EventSource` cannot send a header and reconnects on its own, and
/// opening one is never the operator's only action, so the path decides. The same test pins that
/// every stream the dashboard opens is listed here.
[[nodiscard]] inline bool is_event_stream_path(std::string_view path) noexcept {
    return path == "/events" || path == "/api/v1/events" || path.starts_with("/sse/executions/");
}

[[nodiscard]] inline auth::SessionTouch session_touch_for_request(const httplib::Request& req) {
    return is_event_stream_path(req.path) || req.has_header(kAutomaticRequestHeader)
               ? auth::SessionTouch::kNone
               : auth::SessionTouch::kSlide;
}

} // namespace yuzu::server
