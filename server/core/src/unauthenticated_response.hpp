#pragma once

/// @file unauthenticated_response.hpp
///
/// Renders the answer web_utils.hpp `unauthenticated_answer` chose for a request that carries no
/// session: the ONE place the `UnauthenticatedAnswer` enumerators are turned into a response.
/// server.cpp's pre-routing handler calls `unauthenticated_answer` once, then this function once,
/// and returns Handled.
///
/// The `switch` has an enumerator for every value and NO `default`, so a new enumerator is a
/// compile error in server core (built with `-Werror=switch`, MSVC `/we4062`) instead of
/// falling into the sign-in redirect. The server unit-test target is built without those flags
/// and gets only the default `-Wswitch` warning, so there the cases in
/// `tests/unit/server/test_unauthenticated_response.cpp` and the tripwire's lexical check on this
/// file (neither depends on the flags) are what hold the mapping. The switch lives in this
/// header rather than in the pre-routing lambda because `tests/test_same_site_wiring_lexical.py`
/// bans a `switch` between `resolve_session` and the same-site gate; that ban is unchanged.
///
/// Extend, never fork: a second copy of this mapping is how a machine path would get an HTML
/// redirect. `tests/test_same_site_wiring_lexical.py` pins the single call site in server.cpp
/// and the shape of this function.

#include "home_ui.hpp"
#include "rest_a4_envelope_http.hpp"
#include "web_utils.hpp"

#include <httplib.h>

namespace yuzu::server {

/// The request's session could not be read, so nothing says it ended: a retryable 503, with no
/// `HX-Redirect` and no challenge, which leaves the page where it is. One copy, for the
/// pre-routing answer and `AuthRoutes::require_auth`.
inline void respond_session_unreadable(httplib::Response& res) {
    res.status = 503;
    res.set_content(detail::a4_denial(res, 503, "session could not be read, try again",
                                      detail::A4ErrorOpts{.retry_after_ms = 5000}),
                    "application/json");
}

inline void respond_unauthenticated(UnauthenticatedAnswer answer, const httplib::Request& req,
                                    httplib::Response& res) {
    switch (answer) {
    case UnauthenticatedAnswer::Json401:
        // A machine caller: the A4 envelope (with the `X-Correlation-Id` header the helper mints)
        // and the bearer challenge RFC 9110 requires on a 401.
        res.status = 401;
        res.set_header("WWW-Authenticate", "Bearer");
        res.set_content(detail::a4_denial(res, 401, "unauthorized"), "application/json");
        return;
    case UnauthenticatedAnswer::HtmxRedirect401:
        // An htmx panel request: a 302 would be followed silently and the whole sign-in page
        // swapped (script tags included) into the panel. 401 plus HX-Redirect makes htmx leave
        // the page instead.
        res.status = 401;
        res.set_header("HX-Redirect", "/home");
        res.set_content("", "text/plain");
        return;
    case UnauthenticatedAnswer::SignInRedirect:
        // The landing page, carrying the requested screen as a validated key so it can say
        // "Sign in to open <area>."
        res.set_redirect(home_ui::sign_in_location(req.path));
        return;
    case UnauthenticatedAnswer::SessionUnreadable503:
        respond_session_unreadable(res);
        return;
    case UnauthenticatedAnswer::SignOutUnreadable503:
        // No `HX-Redirect` and no `Set-Cookie`: the sign-in page would read as signed out.
        res.status = 503;
        res.set_content(detail::a4_denial(res, 503,
                                          "sign-out was not completed: the session could not be "
                                          "read, try again",
                                          detail::A4ErrorOpts{.retry_after_ms = 5000}),
                        "application/json");
        return;
    }
    // Not reachable for a value `unauthenticated_answer` returns. A value outside the enumerators
    // is refused with a 401, never left at the 200 an untouched response carries.
    res.status = 401;
}

} // namespace yuzu::server
