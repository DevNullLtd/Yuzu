/**
 * test_outbound_panel_render.cpp — the pure renderer of the Integrations page's "Outbound
 * connections" panel (outbound_panel_render.*). Fixtures only: no store, no socket, no clock.
 *
 * Pins what an operator relies on: every state a connection can be in reads as text, a failed
 * read is a failure box and never an empty list, every stored name is escaped in a text node and
 * in an attribute, the held list is capped with a "more exist" note, and nothing a vendor or a
 * submitter supplied is printed.
 */

#include "outbound_panel_render.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <regex>
#include <set>
#include <string>
#include <vector>

using namespace yuzu::server::outbound;
using Catch::Matchers::ContainsSubstring;

namespace {

bool has(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

std::size_t count_of(const std::string& hay, const std::string& needle) {
    std::size_t n = 0;
    for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + needle.size()))
        ++n;
    return n;
}

constexpr std::int64_t kNow = 1'800'000'000'000; // milliseconds since the epoch

ConnectionHealth conn(std::int64_t id, std::string slug) {
    ConnectionHealth c;
    c.id = id;
    c.slug = std::move(slug);
    c.origin = "https://api.example.invalid:443";
    c.auth_scheme = "bearer_static";
    c.circuit.known = true;
    c.health = Health::Ok;
    return c;
}

HealthResult report_of(std::vector<ConnectionHealth> rows) {
    HealthReport r;
    r.connections = std::move(rows);
    r.circuit_known = true;
    return r;
}

RequestRecord held_request(std::string id, std::int64_t connection_id, std::int32_t attempt = 2) {
    RequestRecord r;
    r.id = std::move(id);
    r.connection_id = connection_id;
    r.pack = "pack_a";
    r.definition_id = "create_record";
    r.state = RequestState::NeedsResolution;
    r.attempt_no = attempt;
    r.updated_at_ms = kNow - (3 * 3600 + 20 * 60) * 1000;
    r.outcome_reason = "ambiguous_send";
    return r;
}

HeldResult held_of(std::vector<RequestRecord> rows) {
    return rows;
}

const HeldResult kNoHeld = std::vector<RequestRecord>{};

} // namespace

TEST_CASE("panel render: a closed circuit with no failures reads ok", "[outbound][panel][render]") {
    const auto html = render_outbound_body(report_of({conn(7, "alpha")}), kNoHeld, kNow);
    CHECK_THAT(html, ContainsSubstring("<b>alpha</b>"));
    CHECK_THAT(html, ContainsSubstring("https://api.example.invalid:443"));
    CHECK_THAT(html, ContainsSubstring("<span class=\"pill ok\">Circuit closed</span>"));
    CHECK(!has(html, "failures"));
    CHECK_THAT(html,
               ContainsSubstring("data-ob-action=\"pause\" data-id=\"7\" data-slug=\"alpha\""));
    CHECK(!has(html, "data-ob-action=\"resume\""));
}

TEST_CASE("panel render: closed with failures, half-open and open each name their state",
          "[outbound][panel][render]") {
    auto failing = conn(1, "failing");
    failing.circuit.failures = 3;
    auto half = conn(2, "half");
    half.circuit.state = yuzu::server::outbound::CircuitState::HalfOpen;
    auto open = conn(3, "open");
    open.circuit.state = yuzu::server::outbound::CircuitState::Open;
    open.circuit.retry_in = std::chrono::seconds{42};
    const auto html = render_outbound_body(report_of({failing, half, open}), kNoHeld, kNow);
    CHECK_THAT(html, ContainsSubstring("3 failures"));
    CHECK(!has(html, "recent"));
    CHECK_THAT(html, ContainsSubstring("<span class=\"pill warn\">Circuit half-open</span>"));
    CHECK_THAT(html, ContainsSubstring("<span class=\"pill bad\">Circuit open</span>"));
    CHECK_THAT(html, ContainsSubstring("retry in 42 s"));
}

TEST_CASE("panel render: a replica that does not hold the breaker says so and never reads closed",
          "[outbound][panel][render]") {
    auto c = conn(1, "alpha");
    c.circuit.known = false;
    c.health = Health::Unknown;
    HealthReport r;
    r.connections = {c};
    r.circuit_known = false;
    const auto html = render_outbound_body(r, kNoHeld, kNow);
    CHECK_THAT(html,
               ContainsSubstring("<span class=\"pill idle\">Not available on this replica</span>"));
    CHECK(!has(html, "Circuit closed"));
    CHECK(!has(html, "Circuit open"));
}

TEST_CASE("panel render: a paused connection offers Resume and keeps its circuit state",
          "[outbound][panel][render]") {
    auto c = conn(9, "beta");
    c.paused = true;
    const auto html = render_outbound_body(report_of({c}), kNoHeld, kNow);
    CHECK_THAT(html, ContainsSubstring("<span class=\"pill idle\">Paused</span>"));
    CHECK_THAT(html, ContainsSubstring("<span class=\"pill ok\">Circuit closed</span>"));
    CHECK_THAT(html,
               ContainsSubstring("data-ob-action=\"resume\" data-id=\"9\" data-slug=\"beta\""));
    CHECK(!has(html, "data-ob-action=\"pause\""));
}

TEST_CASE("panel render: the four queue counts and the held badge", "[outbound][panel][render]") {
    auto c = conn(1, "alpha");
    c.queue.pending = 11;
    c.queue.sending = 22;
    c.queue.retry_wait = 33;
    c.queue.needs_resolution = 4;
    c.quota_group = "shared_group";
    auto quiet = conn(2, "quiet");
    const auto html = render_outbound_body(report_of({c, quiet}), kNoHeld, kNow);
    CHECK_THAT(html, ContainsSubstring(
                         "<td class=\"r\">11</td><td class=\"r\">22</td><td class=\"r\">33</td>"));
    CHECK_THAT(html, ContainsSubstring("<span class=\"pill warn\">4 held</span>"));
    CHECK_THAT(html, ContainsSubstring("shared_group"));
    // One badge only: the quiet connection shows a plain zero and no quota group.
    CHECK(count_of(html, "held</span>") == 1);
    CHECK_THAT(html, ContainsSubstring("<span class=\"mut\">none</span>"));
}

TEST_CASE(
    "panel render: held and checking are shown apart, and checking is part of needs_resolution",
    "[outbound][panel][render][outbound_probe]") {
    // Four in needs_resolution, three of them with an open check: one is held for an operator.
    auto mixed = conn(1, "mixed");
    mixed.queue.needs_resolution = 4;
    mixed.queue.checking = 3;
    // Two in needs_resolution, both checking: nothing is held.
    auto checking_only = conn(2, "checking_only");
    checking_only.queue.needs_resolution = 2;
    checking_only.queue.checking = 2;
    // Two held, none checking: both count as held.
    auto held_only = conn(3, "held_only");
    held_only.queue.needs_resolution = 2;
    const auto html =
        render_outbound_body(report_of({mixed, checking_only, held_only}), kNoHeld, kNow);
    CHECK_THAT(html, ContainsSubstring("<span class=\"pill warn\">1 held</span> "
                                       "<span class=\"pill idle\">3 checking</span>"));
    CHECK_THAT(html, ContainsSubstring("<span class=\"pill idle\">2 checking</span>"));
    CHECK_THAT(html, ContainsSubstring("<span class=\"pill warn\">2 held</span>"));
    CHECK(count_of(html, " held</span>") == 2);
    CHECK(count_of(html, " checking</span>") == 2);
    // The all-checking connection shows no "0 held" and no held badge.
    CHECK(!has(html, "0 held"));
    CHECK(!has(html, "4 held"));
}

TEST_CASE("panel render: a held row whose check is open says checking",
          "[outbound][panel][render][outbound_probe]") {
    auto open = held_request("11111111-1111-1111-1111-111111111111", 7);
    open.probe_deadline_ms = kNow + 3'600'000;
    auto waiting = held_request("22222222-2222-2222-2222-222222222222", 7);
    const auto html =
        render_outbound_body(report_of({conn(7, "alpha")}), held_of({open, waiting}), kNow);
    // One row says checking, the other does not.
    CHECK(count_of(html, "<span class=\"pill idle\">checking</span>") == 1);
    const auto first = html.find("11111111-1111-1111-1111-111111111111");
    const auto second = html.find("22222222-2222-2222-2222-222222222222");
    const auto pill = html.find("<span class=\"pill idle\">checking</span>");
    REQUIRE(first != std::string::npos);
    REQUIRE(second != std::string::npos);
    CHECK(pill > first);
    CHECK(pill < second);
}

TEST_CASE("panel render: the reason of a check's outcome has a sentence that never says the "
          "record does not exist",
          "[outbound][panel][render][outbound_probe]") {
    auto none = held_request("11111111-1111-1111-1111-111111111111", 7);
    none.outcome_reason = std::string{"probe_found_none"};
    auto many = held_request("22222222-2222-2222-2222-222222222222", 7);
    many.outcome_reason = std::string{"probe_found_many"};
    many.duplicate_found = true;
    const auto html =
        render_outbound_body(report_of({conn(7, "alpha")}), held_of({none, many}), kNow);
    CHECK_THAT(html, ContainsSubstring("<span class=\"mono\">probe_found_none</span> "
                                       "<span class=\"mut\">the check did not find a record this "
                                       "account can see</span>"));
    CHECK_THAT(html, ContainsSubstring("the check found more than one row"));
    // The sentence is said once for a request whose reason already says it.
    CHECK(count_of(html, "the check found more than one row") == 1);
    CHECK(!has(html, "does not exist"));
    CHECK(!has(html, "no such record"));
    CHECK(!has(html, "checking</span>")); // neither check is open
}

TEST_CASE("panel render: a request that found more than one row says so after its reason changed",
          "[outbound][panel][render][outbound_probe]") {
    auto many = held_request("11111111-1111-1111-1111-111111111111", 7);
    many.outcome_reason = std::string{"ambiguous_send"}; // an owed audit row kept the reason
    many.duplicate_found = true;
    const auto html = render_outbound_body(report_of({conn(7, "alpha")}), held_of({many}), kNow);
    CHECK_THAT(html, ContainsSubstring("the check found more than one row"));
    CHECK_THAT(html, ContainsSubstring("ambiguous_send"));
}

TEST_CASE("panel render: no connections and nothing held are stated, not blank",
          "[outbound][panel][render]") {
    const auto html = render_outbound_body(report_of({}), kNoHeld, kNow);
    CHECK_THAT(html, ContainsSubstring("No outbound connections."));
    CHECK_THAT(html, ContainsSubstring("Nothing is waiting for an operator."));
    CHECK_THAT(html, ContainsSubstring("A snapshot when loaded."));
    CHECK(!has(html, "<table>"));
}

TEST_CASE("panel render: a failed read is a failure box and the other table still renders",
          "[outbound][panel][render]") {
    const HealthResult health_bad = std::unexpected(ConnectionError::DbError);
    const auto a = render_outbound_body(health_bad, held_of({held_request("req-1", 5)}), kNow);
    CHECK_THAT(a, ContainsSubstring("Connections could not be read."));
    CHECK_THAT(a, ContainsSubstring("This is not an empty list."));
    CHECK(!has(a, "No outbound connections."));
    // The held table still renders, and names the connection by id because the list is unknown.
    CHECK_THAT(a, ContainsSubstring("connection 5"));
    CHECK_THAT(a, ContainsSubstring("data-ob-action=\"resolve\" data-id=\"req-1\""));
    CHECK(!has(a, "connection removed"));

    const HealthResult health_down = std::unexpected(ConnectionError::StoreUnavailable);
    CHECK_THAT(render_outbound_body(health_down, kNoHeld, kNow),
               ContainsSubstring("Connections are not available."));

    const HeldResult held_bad = std::unexpected(RequestError::DbError);
    const auto b = render_outbound_body(report_of({conn(1, "alpha")}), held_bad, kNow);
    CHECK_THAT(b, ContainsSubstring("Held requests could not be read."));
    CHECK(!has(b, "Nothing is waiting for an operator."));
    CHECK_THAT(b, ContainsSubstring("<b>alpha</b>"));

    const HeldResult held_down = std::unexpected(RequestError::Unavailable);
    CHECK_THAT(render_outbound_body(report_of({}), held_down, kNow),
               ContainsSubstring("Held requests are not available."));
}

TEST_CASE("panel render: a held request shows its pack, definition, attempt, reason and wait",
          "[outbound][panel][render]") {
    const auto html = render_outbound_body(report_of({conn(5, "alpha")}),
                                           held_of({held_request("0a1b-2c3d", 5, 3)}), kNow);
    CHECK_THAT(html, ContainsSubstring("<td>alpha</td>"));
    CHECK_THAT(html, ContainsSubstring("pack_a / create_record <code>0a1b-2c3d</code>"));
    CHECK_THAT(html, ContainsSubstring("<td class=\"r\">3</td>"));
    CHECK_THAT(html, ContainsSubstring("<span class=\"mono\">ambiguous_send</span>"));
    CHECK_THAT(html, ContainsSubstring("waiting 3 h 20 min"));
    CHECK_THAT(html, ContainsSubstring(
                         "data-ob-action=\"resolve\" data-id=\"0a1b-2c3d\" data-attempt=\"3\""));
}

TEST_CASE("panel render: waiting times read in minutes, hours and days",
          "[outbound][panel][render]") {
    auto at = [](std::int64_t age_ms) {
        auto r = held_request("r1", 5);
        r.updated_at_ms = kNow - age_ms;
        return render_outbound_body(report_of({conn(5, "alpha")}), held_of({r}), kNow);
    };
    CHECK_THAT(at(10'000), ContainsSubstring("waiting less than 1 min"));
    CHECK_THAT(at(5 * 60'000), ContainsSubstring("waiting 5 min"));
    CHECK_THAT(at(26LL * 3600'000 + 15 * 60'000), ContainsSubstring("waiting 1 d 2 h"));
    // A request stamped after the page's clock (skew) reads as the shortest wait, never negative.
    CHECK_THAT(at(-5000), ContainsSubstring("waiting less than 1 min"));
}

TEST_CASE("panel render: a request whose connection is gone says so", "[outbound][panel][render]") {
    const auto html = render_outbound_body(report_of({conn(1, "alpha")}),
                                           held_of({held_request("r1", 99)}), kNow);
    CHECK_THAT(html, ContainsSubstring("connection removed"));
    CHECK(!has(html, "connection 99"));
}

TEST_CASE("panel render: a request with no recorded reason says so", "[outbound][panel][render]") {
    auto r = held_request("r1", 1);
    r.outcome_reason.reset();
    const auto html = render_outbound_body(report_of({conn(1, "alpha")}), held_of({r}), kNow);
    CHECK_THAT(html, ContainsSubstring("not recorded"));
}

TEST_CASE("panel render: a credential reason prints in its neutral form, any other as stored",
          "[outbound][panel][render][security]") {
    // The REST and MCP request views show the three credential reasons as one neutral reason, so a
    // read never says what is wrong with a sealed credential; the panel prints the same word.
    for (const char* stored :
         {"credential_unavailable", "credential_mismatch", "credential_missing"}) {
        auto r = held_request("r1", 1);
        r.outcome_reason = stored;
        const auto html = render_outbound_body(report_of({conn(1, "alpha")}), held_of({r}), kNow);
        CHECK_THAT(html, ContainsSubstring("<span class=\"mono\">credential_problem</span>"));
        CHECK(!has(html, stored));
    }
    auto other = held_request("r2", 1);
    other.outcome_reason = "sender_exception";
    const auto html = render_outbound_body(report_of({conn(1, "alpha")}), held_of({other}), kNow);
    CHECK_THAT(html, ContainsSubstring("<span class=\"mono\">sender_exception</span>"));
}

TEST_CASE("panel render: the credential reasons of a check print in their neutral form",
          "[outbound][panel][render][security][outbound_probe]") {
    // A check that is refused for a credential fault stores `probe_` and the refusal's name. The
    // panel prints the one neutral reason of a check, as the REST and MCP views do.
    for (const char* stored : {"probe_credential_unavailable", "probe_credential_mismatch",
                               "probe_credential_missing"}) {
        auto r = held_request("r1", 1);
        r.outcome_reason = stored;
        const auto html = render_outbound_body(report_of({conn(1, "alpha")}), held_of({r}), kNow);
        CHECK_THAT(html, ContainsSubstring("<span class=\"mono\">probe_credential_problem</span>"));
        CHECK(!has(html, stored));
    }
}

TEST_CASE("panel render: the held list shows 100 rows and a note that more exist",
          "[outbound][panel][render]") {
    std::vector<RequestRecord> rows;
    for (std::size_t i = 0; i < kHeldShown + 1; ++i)
        rows.push_back(held_request("req-" + std::to_string(i), 1));
    const auto html = render_outbound_body(report_of({conn(1, "alpha")}), held_of(rows), kNow);
    CHECK(count_of(html, "data-ob-action=\"resolve\"") == kHeldShown);
    CHECK_THAT(html, ContainsSubstring("req-99<"));
    CHECK(!has(html, "req-100"));
    CHECK_THAT(html, ContainsSubstring(
                         "Showing the first 100. More exist; list them with the REST read."));

    // Exactly the cap: every row, and no note.
    rows.pop_back();
    const auto exact = render_outbound_body(report_of({conn(1, "alpha")}), held_of(rows), kNow);
    CHECK(count_of(exact, "data-ob-action=\"resolve\"") == kHeldShown);
    CHECK(!has(exact, "More exist"));
}

TEST_CASE("panel render: the auth scheme name has its own column and is escaped like every value",
          "[outbound][panel][render]") {
    const auto html = render_outbound_body(report_of({conn(1, "alpha")}), kNoHeld, kNow);
    CHECK_THAT(html, ContainsSubstring("<th>Auth scheme</th>"));
    CHECK_THAT(html, ContainsSubstring("<td class=\"mono\">bearer_static</td>"));

    // A value outside the closed set never reaches the page raw.
    auto hostile = conn(2, "beta");
    hostile.auth_scheme = "<i>x</i>";
    const auto escaped = render_outbound_body(report_of({hostile}), kNoHeld, kNow);
    CHECK(!has(escaped, "<i>x</i>"));
    CHECK_THAT(escaped, ContainsSubstring("&lt;i&gt;x&lt;/i&gt;"));
}

TEST_CASE("panel render: a hostile slug is escaped in a text node and in an attribute",
          "[outbound][panel][render][security]") {
    const std::string hostile = "<img src=x>\"'&";
    auto c = conn(1, hostile);
    c.quota_group = "<b>q</b>";
    c.origin = "https://a<b>:443";
    const auto html = render_outbound_body(report_of({c}), kNoHeld, kNow);
    CHECK(!has(html, "<img"));
    CHECK(!has(html, "<b>q</b>"));
    CHECK(!has(html, "a<b>:443"));
    CHECK_THAT(html, ContainsSubstring("&lt;img src=x&gt;&quot;&#39;&amp;"));
    CHECK_THAT(html, ContainsSubstring("data-slug=\"&lt;img src=x&gt;&quot;&#39;&amp;\""));
    CHECK_THAT(html, ContainsSubstring("&lt;b&gt;q&lt;/b&gt;"));
}

TEST_CASE("panel render: a hostile definition id, pack, request id and reason are escaped",
          "[outbound][panel][render][security]") {
    auto r = held_request("x\"><script>1</script>", 1);
    r.pack = "<p>";
    r.definition_id = "a\" onmouseover=\"x";
    r.outcome_reason = "<u>";
    const auto html = render_outbound_body(report_of({conn(1, "alpha")}), held_of({r}), kNow);
    CHECK(!has(html, "<script>"));
    CHECK(!has(html, "<p>"));
    CHECK(!has(html, "<u>"));
    CHECK(!has(html, "a\" onmouseover"));
    CHECK_THAT(html, ContainsSubstring("data-id=\"x&quot;&gt;&lt;script&gt;1&lt;/script&gt;\""));
    CHECK_THAT(html, ContainsSubstring("a&quot; onmouseover=&quot;x"));
}

TEST_CASE("panel render: a bidirectional control in a stored name prints as visible text, not raw",
          "[outbound][panel][render][security]") {
    // U+202E (right-to-left override) as UTF-8.
    const std::string rlo = "ab\xE2\x80\xAEyz";
    auto c = conn(1, rlo);
    auto r = held_request("r1", 1);
    r.definition_id = rlo;
    const auto html = render_outbound_body(report_of({c}), held_of({r}), kNow);
    CHECK_THAT(html, ContainsSubstring("ab&lt;U+202E&gt;yz"));
    // The attribute keeps the raw bytes (the script reads it for a dialog title and a result
    // message); it is the only place the control character survives, so no text node prints it raw.
    CHECK_THAT(html, ContainsSubstring("data-slug=\"" + rlo + "\""));
    CHECK(count_of(html, "\xE2\x80\xAE") == 1);
}

TEST_CASE("panel render: nothing a vendor or submitter supplied is printed",
          "[outbound][panel][render][security]") {
    auto r = held_request("r1", 1);
    r.external_ref = "VENDOR-REF-12345";
    r.submitter = "submitter-secret-name";
    r.caller_key = "caller-key-xyz";
    r.token_id = "token-abc";
    r.payload_digest_hex = "feedface";
    r.variables = "{\"k\":\"variable-value\"}";
    const auto html = render_outbound_body(report_of({conn(1, "alpha")}), held_of({r}), kNow);
    for (const char* absent : {"VENDOR-REF-12345", "submitter-secret-name", "caller-key-xyz",
                               "token-abc", "feedface", "variable-value"})
        CHECK(!has(html, absent));
}

TEST_CASE("panel render: CSP-safe markup, token-themed, three actions only",
          "[outbound][panel][render]") {
    auto paused = conn(2, "paused_one");
    paused.paused = true;
    paused.queue.needs_resolution = 2;
    const auto html =
        render_outbound_body(report_of({conn(1, "alpha"), paused}),
                             held_of({held_request("r1", 1), held_request("r2", 2)}), kNow);
    CHECK(!has(html, "hx-on"));
    CHECK(!has(html, "style="));
    CHECK(!has(html, "<script"));
    CHECK(!has(html, "javascript:"));
    static const std::regex inline_handler(R"re(\son[a-z]+\s*=)re");
    CHECK_FALSE(std::regex_search(html, inline_handler));
    static const std::regex hex_colour(R"re(#[0-9a-fA-F]{3,8}\b)re");
    CHECK_FALSE(std::regex_search(html, hex_colour));

    std::set<std::string> actions;
    static const std::regex action_re(R"re(data-ob-action="([^"]*)")re");
    for (std::sregex_iterator it(html.begin(), html.end(), action_re), end; it != end; ++it)
        actions.insert((*it)[1].str());
    const std::set<std::string> expected{"pause", "resume", "resolve"};
    CHECK(actions == expected);
}

TEST_CASE("panel render: the renderer writes no URL of an action", "[outbound][panel][render]") {
    const auto html =
        render_outbound_body(report_of({conn(1, "alpha")}), held_of({held_request("r1", 1)}), kNow);
    CHECK(!has(html, "/api/"));
    CHECK(!has(html, "hx-post"));
    CHECK(!has(html, "hx-get"));
    CHECK(!has(html, "<form"));
}
