/**
 * test_outbound_panel_routes.cpp — the Integrations page's "Outbound connections" fragment and
 * its page script (outbound_panel_routes.*), driven through TestRouteSink with injected closures.
 * No Postgres, no socket, no sleep.
 *
 * Also pins the page script itself (kYuzuIntegrationsOutboundJs): what the security review relies
 * on is string-level fact about that file, so it is asserted here as text and mutation-probed as
 * text. These are text pins, not a browser run; the button flow in a real browser is not covered
 * by this file.
 */

#include "outbound_panel_routes.hpp"

#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <memory>
#include <regex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server {
extern const std::string kYuzuIntegrationsOutboundJs;
}

using namespace yuzu::server;
using namespace yuzu::server::outbound;
using Catch::Matchers::ContainsSubstring;

namespace {

constexpr std::int64_t kNow = 1'800'000'000'000;

struct Harness {
    test::TestRouteSink sink;
    bool admin{true};
    bool conn_perm{true};
    bool all_perm{true};            // OutboundRequestAll:Read
    std::vector<std::string> calls; // every gate and read, in the order it happened
    std::size_t held_limit{0};
    HealthResult health{HealthReport{}};
    HeldResult held{std::vector<RequestRecord>{}};

    static PanelDeps deps_for(Harness& h) {
        PanelDeps d;
        d.admin_fn = [&h](const httplib::Request&, httplib::Response& res) {
            h.calls.push_back("admin");
            if (!h.admin)
                res.status = 403;
            return h.admin;
        };
        d.perm_fn = [&h](const httplib::Request&, httplib::Response& res, const std::string& sec,
                         const std::string& op) {
            h.calls.push_back(sec + ":" + op);
            // Any other securable is refused, so a gate that asks for one cannot pass here.
            const bool ok = sec == "OutboundConnection"   ? h.conn_perm
                            : sec == "OutboundRequestAll" ? h.all_perm
                                                          : false;
            if (!ok)
                res.status = 403;
            return ok;
        };
        d.health_fn = [&h]() {
            h.calls.push_back("health");
            return h.health;
        };
        d.held_fn = [&h](std::size_t limit) {
            h.calls.push_back("held");
            h.held_limit = limit;
            return h.held;
        };
        d.now_fn = [] {
            return kNow;
        };
        return d;
    }

    Harness() { register_outbound_panel_routes(sink, deps_for(*this)); }

    std::unique_ptr<httplib::Response> get(const std::string& path) { return sink.Get(path); }
};

bool has(const std::string& s, std::string_view n) {
    return s.find(n) != std::string::npos;
}

std::size_t count_of(const std::string& hay, std::string_view needle) {
    std::size_t n = 0;
    for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + needle.size()))
        ++n;
    return n;
}

const char* const kFragment = "/fragments/settings/outbound";

} // namespace

// ── registration ─────────────────────────────────────────────────────────────

TEST_CASE("outbound panel routes: registers the fragment and the script and nothing else",
          "[outbound][panel][routes]") {
    Harness h;
    CHECK(h.sink.route_count() == 2);
}

TEST_CASE("outbound panel routes: registration refuses a missing closure",
          "[outbound][panel][routes][security]") {
    Harness base; // only to build a complete PanelDeps
    for (int missing = 0; missing < 5; ++missing) {
        PanelDeps d = Harness::deps_for(base);
        switch (missing) {
        case 0:
            d.admin_fn = nullptr;
            break;
        case 1:
            d.perm_fn = nullptr;
            break;
        case 2:
            d.health_fn = nullptr;
            break;
        case 3:
            d.held_fn = nullptr;
            break;
        default:
            d.now_fn = nullptr;
            break;
        }
        test::TestRouteSink sink;
        CHECK_THROWS_AS(register_outbound_panel_routes(sink, std::move(d)), std::invalid_argument);
        CHECK(sink.route_count() == 0);
    }
}

// ── the gate ─────────────────────────────────────────────────────────────────

TEST_CASE("outbound panel routes: the gate runs admin, then both securables, then the reads",
          "[outbound][panel][routes][security]") {
    Harness h;
    auto res = h.get(kFragment);
    REQUIRE(res);
    CHECK(res->status == 200);
    const std::vector<std::string> expected{"admin", "OutboundConnection:Read",
                                            "OutboundRequestAll:Read", "health", "held"};
    CHECK(h.calls == expected);
}

TEST_CASE("outbound panel routes: a denied admin gate reads nothing and asks no securable",
          "[outbound][panel][routes][security]") {
    Harness h;
    h.admin = false;
    auto res = h.get(kFragment);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.empty());
    const std::vector<std::string> only_admin{"admin"};
    CHECK(h.calls == only_admin);
}

TEST_CASE("outbound panel routes: a denied connection read reads nothing and skips the next gate",
          "[outbound][panel][routes][security]") {
    Harness h;
    h.conn_perm = false;
    auto res = h.get(kFragment);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.empty());
    const std::vector<std::string> through_connection{"admin", "OutboundConnection:Read"};
    CHECK(h.calls == through_connection);
}

TEST_CASE("outbound panel routes: a denied all-submitters read reads nothing",
          "[outbound][panel][routes][security]") {
    Harness h;
    h.all_perm = false;
    auto res = h.get(kFragment);
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.empty());
    const std::vector<std::string> through_both{"admin", "OutboundConnection:Read",
                                                "OutboundRequestAll:Read"};
    CHECK(h.calls == through_both);
}

// ── the answer ───────────────────────────────────────────────────────────────

TEST_CASE("outbound panel routes: the answer is HTML, 200 and no-store",
          "[outbound][panel][routes]") {
    Harness h;
    auto res = h.get(kFragment);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Cache-Control") == "no-store");
    CHECK_THAT(res->get_header_value("Content-Type"), ContainsSubstring("text/html"));
    CHECK_THAT(res->body, ContainsSubstring("No outbound connections."));
    CHECK_THAT(res->body, ContainsSubstring("Nothing is waiting for an operator."));
}

TEST_CASE("outbound panel routes: both reads failing is still a 200 with two failure boxes",
          "[outbound][panel][routes]") {
    Harness h;
    h.health = std::unexpected(ConnectionError::DbError);
    h.held = std::unexpected(RequestError::DbError);
    auto res = h.get(kFragment);
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Cache-Control") == "no-store");
    CHECK_THAT(res->body, ContainsSubstring("Connections could not be read."));
    CHECK_THAT(res->body, ContainsSubstring("Held requests could not be read."));
    CHECK(count_of(res->body, "This is not an empty list.") == 2);
    CHECK(!has(res->body, "No outbound connections."));
}

TEST_CASE("outbound panel routes: the held read asks one row past the shown cap",
          "[outbound][panel][routes]") {
    Harness h;
    h.get(kFragment);
    CHECK(h.held_limit == kHeldShown + 1);
}

TEST_CASE("outbound panel routes: the waiting time is measured against the injected clock",
          "[outbound][panel][routes]") {
    Harness h;
    HealthReport r;
    ConnectionHealth c;
    c.id = 4;
    c.slug = "alpha";
    c.origin = "https://api.example.invalid:443";
    r.connections = {c};
    h.health = r;
    RequestRecord req;
    req.id = "r1";
    req.connection_id = 4;
    req.pack = "pack_a";
    req.definition_id = "create_record";
    req.state = RequestState::NeedsResolution;
    req.attempt_no = 1;
    req.updated_at_ms = kNow - 90 * 60 * 1000;
    h.held = std::vector<RequestRecord>{req};
    auto res = h.get(kFragment);
    REQUIRE(res);
    CHECK_THAT(res->body, ContainsSubstring("waiting 1 h 30 min"));
    CHECK_THAT(res->body,
               ContainsSubstring("data-ob-action=\"resolve\" data-id=\"r1\" data-attempt=\"1\""));
}

// ── the script route ─────────────────────────────────────────────────────────

TEST_CASE("outbound panel routes: the page script is served no-store and ungated",
          "[outbound][panel][routes]") {
    Harness h;
    auto res = h.get("/static/yuzu-integrations-outbound.js");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->get_header_value("Cache-Control").find("no-store") != std::string::npos);
    CHECK_THAT(res->get_header_value("Content-Type"), ContainsSubstring("javascript"));
    CHECK(res->body == kYuzuIntegrationsOutboundJs);
    // A static file: it carries no data, so it asks nothing of the gate.
    CHECK(h.calls.empty());
}

// ── page script pins (text pins) ─────────────────────────────────────────────

TEST_CASE("outbound panel script: no markup sink, no eval, no storage, no blocking confirm",
          "[outbound][panel][js]") {
    const auto& js = kYuzuIntegrationsOutboundJs;
    REQUIRE(js.size() > 2000);
    for (const char* absent :
         {"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
          "hx-on", "setAttribute('on", "localStorage", "sessionStorage", "window.confirm",
          "window.alert", "window.prompt", "XMLHttpRequest", "location.assign", "location.href"})
        CHECK(!has(js, absent));
    // Server text reaches the DOM through textContent only.
    CHECK(has(js, "box.textContent = text"));
    // The script's own HTML-free promise also holds for its comments (nothing smuggled in).
    static const std::regex hex_colour(R"re(#[0-9a-fA-F]{3,8}\b)re");
    CHECK_FALSE(std::regex_search(js, hex_colour));
}

TEST_CASE("outbound panel script: every call goes through YuzuDialog.request to the three routes",
          "[outbound][panel][js]") {
    const auto& js = kYuzuIntegrationsOutboundJs;
    // No direct network call of its own: the dialog helper owns the step-up prompt and the replay.
    CHECK(!has(js, "fetch("));
    CHECK(!has(js, "sendBeacon"));
    CHECK(!has(js, "htmx.ajax"));
    // Two call sites: pause or resume (one), resolve (one).
    CHECK(count_of(js, "D.request(") == 2);
    CHECK(has(js, "'/api/v1/outbound/connections/'"));
    CHECK(has(js, "'/api/v1/outbound/requests/'"));
    CHECK(has(js, "'/pause'"));
    CHECK(has(js, "'/resume'"));
    CHECK(has(js, "'/resolve'"));
    // Those are the only API paths the file names.
    std::size_t api = 0;
    for (auto p = js.find("/api/"); p != std::string::npos; p = js.find("/api/", p + 1))
        ++api;
    CHECK(api == 2);
    CHECK(count_of(js, "'POST'") == 2);
    CHECK(!has(js, "'PUT'"));
    CHECK(!has(js, "'DELETE'"));
    CHECK(!has(js, "'PATCH'"));
    // Path pieces are checked against the route's charset and percent-encoded.
    CHECK(has(js, "var CONN_ID = /^[0-9]{1,18}$/;"));
    CHECK(has(js, "var REQ_ID = /^[0-9A-Za-z-]{1,64}$/;"));
    CHECK(has(js, "encodeURIComponent"));
    CHECK(count_of(js, "seg(id)") == 2);
}

TEST_CASE("outbound panel script: pause and resume send no body and resolve sends JSON",
          "[outbound][panel][js]") {
    const auto& js = kYuzuIntegrationsOutboundJs;
    CHECK(has(js, "D.request('POST', path)"));
    CHECK(count_of(js, "{ json: ") == 1);
    CHECK(has(js, "D.request('POST', path, { json: resolveBody(v, attempt) })"));
    CHECK(!has(js, "Content-Type"));
}

TEST_CASE("outbound panel script: the resolve body names the screen's attempt and the duplicate "
          "risk only for send again",
          "[outbound][panel][js]") {
    const auto& js = kYuzuIntegrationsOutboundJs;
    CHECK(has(js, "expected_attempt_no: attempt"));
    CHECK(has(js, "btn.getAttribute('data-attempt')"));
    // The duplicate-risk field is set in exactly one place, under the send_again test.
    CHECK(count_of(js, "confirm_duplicate_risk") == 1);
    CHECK(has(js, "if (v.action === 'send_again') { body.confirm_duplicate_risk = true; }"));
    // Send again is refused in the dialog until the operator accepts the risk.
    CHECK(has(js, "v.action === 'send_again' && v.duplicate !== 'yes'"));
    // The vendor reference goes with delivered only.
    CHECK(has(js, "if (v.action === 'delivered' && ref) { body.external_ref = ref; }"));
    // The three actions the server knows, no other.
    CHECK(has(js, "value: 'delivered'"));
    CHECK(has(js, "value: 'send_again'"));
    CHECK(has(js, "value: 'abandon'"));
}

TEST_CASE("outbound panel script: one refresh per final answer and no re-send of an open outcome",
          "[outbound][panel][js]") {
    const auto& js = kYuzuIntegrationsOutboundJs;
    // The event name appears once: the one function that fires it.
    CHECK(count_of(js, "refreshOutbound") == 1);
    // An open outcome refreshes and reports; nothing calls the request again from a reply handler.
    CHECK(has(js, "function outcomeOpen(status) { return status === 0 || status === 404 || status "
                  "=== 409 || status >= 500; }"));
    CHECK(has(js, "if (outcomeOpen(r.status)) { refresh(); }"));
    CHECK(!has(js, "setTimeout"));
    CHECK(!has(js, "setInterval"));
    // A request already in flight is not started a second time.
    CHECK(has(js, "var inFlight = false;"));
    CHECK(has(js, "An action is already in progress."));
    // A failed audit write is shown, not hidden.
    CHECK(has(js, "The change was made, but its audit record could not be saved."));
}

TEST_CASE("outbound panel script: a missing dialog helper writes a message and never leaves a dead "
          "button",
          "[outbound][panel][js]") {
    const auto& js = kYuzuIntegrationsOutboundJs;
    CHECK(has(js, "var D = window.YuzuDialog;"));
    CHECK(has(js, "if (!D) { say(NO_DIALOG, false); return null; }"));
    CHECK(has(js, "Reload the page."));
    // Every action starts by asking for the helper.
    CHECK(count_of(js, "var D = dialogs();") == 2);
    // The listener is delegated on the document and keyed on the renderer's hook.
    CHECK(has(js, "document.addEventListener('click'"));
    CHECK(has(js, "closest('[data-ob-action]')"));
    CHECK(has(js, "closest('[data-ob-refresh]')"));
}
