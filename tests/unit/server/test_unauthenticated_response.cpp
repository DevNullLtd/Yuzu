/**
 * test_unauthenticated_response.cpp — what an unauthenticated request is sent, per answer.
 *
 * `respond_unauthenticated` (unauthenticated_response.hpp) renders the answer that web_utils.hpp
 * `unauthenticated_answer` chose. These cases pin the response of every enumerator: a machine
 * path must get a 401 JSON body and never an HTML redirect.
 */

#include "home_ui.hpp"
#include "unauthenticated_response.hpp"

#include <catch2/catch_test_macros.hpp>

#include <httplib.h>

#include <string>

using namespace yuzu::server;

namespace {

httplib::Response render(UnauthenticatedAnswer answer, const std::string& path) {
    httplib::Request req;
    req.path = path;
    httplib::Response res;
    respond_unauthenticated(answer, req, res);
    return res;
}

} // namespace

TEST_CASE("respond_unauthenticated: Json401 is a 401 with the JSON error body",
          "[unauthenticated_response]") {
    const auto res = render(UnauthenticatedAnswer::Json401, "/api/v1/devices");
    CHECK(res.status == 401);
    // The A4 envelope: the body carries the same correlation id the header does.
    const auto cid = res.get_header_value("X-Correlation-Id");
    REQUIRE(cid.starts_with("req-"));
    CHECK(res.body == R"({"error":{"code":401,"message":"unauthorized","correlation_id":")" + cid +
                          R"(","retry_after_ms":null},"meta":{"api_version":"v1"}})");
    CHECK(res.get_header_value("WWW-Authenticate") == "Bearer");
    CHECK(res.get_header_value("Content-Type") == "application/json");
    CHECK_FALSE(res.has_header("Location"));
    CHECK_FALSE(res.has_header("HX-Redirect"));
}

TEST_CASE("respond_unauthenticated: HtmxRedirect401 is a 401 with HX-Redirect and no body",
          "[unauthenticated_response]") {
    const auto res = render(UnauthenticatedAnswer::HtmxRedirect401, "/fleet");
    CHECK(res.status == 401);
    CHECK(res.get_header_value("HX-Redirect") == "/home");
    CHECK(res.body.empty());
    CHECK(res.get_header_value("Content-Type") == "text/plain");
    CHECK_FALSE(res.has_header("WWW-Authenticate"));
    CHECK_FALSE(res.has_header("X-Correlation-Id"));
    CHECK_FALSE(res.has_header("Location"));
}

TEST_CASE("respond_unauthenticated: SignInRedirect redirects to the sign-in page for the path",
          "[unauthenticated_response]") {
    // Literal locations, so a fault inside home_ui::sign_in_location is seen here too.
    const auto res = render(UnauthenticatedAnswer::SignInRedirect, "/devices");
    CHECK(res.status == 302);
    CHECK(res.get_header_value("Location") == "/home?next=devices");
    CHECK_FALSE(res.has_header("HX-Redirect"));
    const auto other = render(UnauthenticatedAnswer::SignInRedirect, "/not-a-screen");
    CHECK(other.status == 302);
    CHECK(other.get_header_value("Location") == "/home");
}

TEST_CASE("respond_unauthenticated: an unreadable session on sign-out says it did not happen",
          "[unauthenticated_response]") {
    for (const bool hx : {false, true}) {
        CHECK(unauthenticated_answer("/fleet", hx, true) ==
              UnauthenticatedAnswer::SessionUnreadable503);
        const auto res = render(unauthenticated_answer("/logout", hx, true), "/logout");
        CHECK(res.status == 503);
        CHECK(res.body.find("sign-out was not completed") != std::string::npos);
        CHECK(res.body.find("\"retry_after_ms\":5000") != std::string::npos);
        CHECK_FALSE(res.has_header("HX-Redirect"));
        CHECK_FALSE(res.has_header("Location"));
    }
}

TEST_CASE("respond_unauthenticated: the decision and the rendering agree end to end",
          "[unauthenticated_response]") {
    // A machine path is answered with 401 JSON whether or not it carries HX-Request.
    for (const bool hx : {false, true}) {
        const auto res = render(unauthenticated_answer("/metrics", hx, false), "/metrics");
        CHECK(res.status == 401);
        CHECK(res.get_header_value("Content-Type") == "application/json");
    }
    const auto page = render(unauthenticated_answer("/fleet", false, false), "/fleet");
    CHECK(page.status == 302);
}

TEST_CASE("respond_unauthenticated: a value outside the enumerators is refused with a 401",
          "[unauthenticated_response]") {
    // Not reachable from `unauthenticated_answer`; the renderer still never answers 200.
    const auto res = render(static_cast<UnauthenticatedAnswer>(0x7f), "/api/v1/devices");
    CHECK(res.status == 401);
}
