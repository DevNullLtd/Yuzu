/// @file test_dashboard_ui.cpp
/// Page pins for the Dashboard (`/`) after the 2026-10-14 design delta: the row
/// order, the fragment placeholders that moved here from Home, the scope bar's
/// reference line, every control the console had before the move, and a source
/// scan proving no `/fragments/home/*` registration survived the rename.

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <regex>
#include <string>
#include <vector>

extern const char* const kDashboardIndexHtml;
namespace yuzu::server {
extern const std::string kYuzuCss; // server/core/static/yuzu.css (build-time embed)
} // namespace yuzu::server

namespace {

std::size_t count_of(const std::string& hay, const std::string& needle) {
    std::size_t n = 0;
    for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + needle.size()))
        ++n;
    return n;
}

std::string page() { return std::string(kDashboardIndexHtml); }

std::string read_source(const char* name) {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / name);
    REQUIRE(in.is_open());
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

} // namespace

TEST_CASE("dashboard page: rows appear in the delta's order", "[dashboard][ui]") {
    const std::string html = page();
    const std::vector<std::string> marks = {
        "class=\"page-header\"",
        "class=\"panel scope-bar\"",
        "class=\"kinds\"",
        "class=\"rw cons\"",
        "id=\"instr-form\"",
        "class=\"results panel\"",
        "class=\"history-panel panel\"",
        "id=\"dash-readout\"",
        "id=\"dash-attention\"",
        "id=\"dash-health\"",
        "id=\"dash-events\"",
        "id=\"dash-estate\"",
        "id=\"dash-policies\"",
        "class=\"dash-foot\"",
    };
    std::size_t last = 0;
    for (const auto& m : marks) {
        const auto at = html.find(m);
        INFO(m);
        REQUIRE(at != std::string::npos);
        CHECK(at >= last);
        CHECK(count_of(html, m) == 1);
        last = at;
    }
    CHECK(count_of(html, "<h1") == 1);
    CHECK(count_of(html, "<!--yuzu:shell-->") == 1);
}

TEST_CASE("dashboard page: the user-visible name is Console; not Dashboard", "[dashboard][ui]") {
    const std::string html = page();
    // Title, heading, footer and the command-palette entry for `/`.
    CHECK(count_of(html, "<title>Yuzu — Console</title>") == 1);
    CHECK(count_of(html, "<h1>Console</h1>") == 1);
    CHECK(count_of(html, "<span>Yuzu Server &mdash; Console</span>") == 1);
    CHECK(count_of(html, "{ name: 'Console', desc: 'Main console view', url: '/'") == 1);
    // The old user-visible forms are gone.
    CHECK(count_of(html, "<h1>Dashboard</h1>") == 0);
    CHECK(count_of(html, "Yuzu — Dashboard") == 0);
    CHECK(count_of(html, "name: 'Dashboard'") == 0);
}

TEST_CASE("dashboard page: the moved panels load from /fragments/dashboard/*", "[dashboard][ui]") {
    const std::string html = page();
    for (const char* frag : {"summary", "health", "activity", "policies"}) {
        const std::string get = std::string("hx-get=\"/fragments/dashboard/") + frag + "\"";
        INFO(frag);
        CHECK(count_of(html, get) == 1);
    }
    // Each placeholder is replaced whole; the two OOB targets carry no trigger of their own.
    CHECK(count_of(html, "hx-trigger=\"load\" hx-swap=\"outerHTML\"") == 4);
    CHECK(count_of(html, "hx-get=\"/fragments/home/") == 0);
    // The console's own loaders are unchanged: scope list, autocomplete, help, help trigger
    // (the scope list is also named once in a script comment, hence >= 1 by attribute form).
    CHECK(count_of(html, "\n           hx-get=\"/fragments/scope-list\"") == 1);
    CHECK(count_of(html, "hx-get=\"/api/help/autocomplete\" hx-trigger=") == 1);
    CHECK(count_of(html, "hx-get=\"/api/help\"") == 1);
    CHECK(count_of(html, "hx-get=\"/api/help/html\"") == 1);
}

TEST_CASE("dashboard page: the scope bar's reference line is the resolver's catalogue",
          "[dashboard][ui]") {
    const std::string html = page();
    const auto kinds = html.find("<div class=\"kinds\">");
    REQUIRE(kinds != std::string::npos);
    const std::string line = html.substr(kinds, html.find("</div>", kinds) - kinds);
    CHECK(line.find("__all__") != std::string::npos);
    CHECK(line.find("group:&lt;name&gt;") != std::string::npos);
    for (const char* kind : {"ostype", "hostname", "arch", "agent_version", "tag:&lt;key&gt;",
                             "props.&lt;key&gt;", "from_result_set:&lt;id&gt;"}) {
        INFO(kind);
        CHECK(line.find(std::string("<span>") + kind + "<b") != std::string::npos);
    }
    CHECK(line.find("All Agents targets every enrolled agent") != std::string::npos);
    // The line is a reference, not a control: no link, no handler, no request.
    CHECK(line.find("<a ") == std::string::npos);
    CHECK(line.find("hx-") == std::string::npos);
    CHECK(line.find(" on") == std::string::npos);
}

// Every control the console had before the row grid, by id, and every hx-/on*/
// sse- attribute occurrence, so a row move cannot silently drop or duplicate one.
TEST_CASE("dashboard page: the console's controls and their attributes survive the move",
          "[dashboard][ui]") {
    const std::string html = page();
    for (const char* id :
         {"instr-form",    "instr-input",     "ac-list",           "scope-input",
          "btn-send",      "status-badge",    "row-count",         "stat-network",
          "stat-agent",    "stat-total",      "result-context",    "result-summary",
          "live-gap",      "density-toggle",  "density-label",     "chart-deck-host",
          "filter-bar",    "results-loading", "results-table",     "results-thead",
          "results-tbody", "empty-row",       "result-pagination", "group-form-slot",
          "agent-count",   "scope-list",      "history-list",      "history-empty",
          "about-modal",   "about-details",   "cmd-palette",       "cmd-input",
          "cmd-results",   "help-loader",     "help-trigger",      "toast-container"}) {
        INFO(id);
        CHECK(count_of(html, std::string("id=\"") + id + "\"") == 1);
    }
    CHECK(count_of(html, "hx-post=\"/api/dashboard/execute\"") == 1);
    // The htmx SSE extension retries forever unless the element names the close event the
    // server's final `stream-closed` frame (#7815) carries. `sse-connect` must come LAST: the
    // heartbeat watchdog removes and re-adds it, htmx hashes the attributes in order, and a
    // changed order opens a second EventSource without closing the first.
    CHECK(count_of(html, "hx-ext=\"sse\" sse-close=\"stream-closed\" sse-connect=\"/events\">") ==
          1);
    CHECK(count_of(html, "sse-connect=\"") == 1);
    for (const char* ev : {"output", "command-status", "timing", "heartbeat", "agent-online",
                           "agent-offline", "events-dropped"})
        CHECK(count_of(html, std::string("<div sse-swap=\"") + ev + "\" hx-swap=\"none\"") == 1);
    CHECK(count_of(html, "hx-trigger=\"load, every 5s, agentChanged from:body\"") == 1);
    CHECK(count_of(html, "onclick=\"clearResults()\"") == 1);
    CHECK(count_of(html, "onclick=\"toggleDensity()\"") == 1);
    CHECK(count_of(html, "onclick=\"clearHistory()\"") == 1);
    CHECK(count_of(html, "onclick=\"closeAbout(") == 2);
    CHECK(count_of(html, "name=\"instruction\"") == 1);
    CHECK(count_of(html, "name=\"scope\"") == 1);
    CHECK(count_of(html, "hx-on") == 0);
    // No gradient, glow or blur anywhere on the page (design ban list).
    CHECK(html.find("gradient") == std::string::npos);
    CHECK(html.find("filter: blur") == std::string::npos);
    CHECK(html.find("glow") == std::string::npos);
}

TEST_CASE("dashboard page: no sidebar scope-kinds panel, the page scrolls as a whole",
          "[dashboard][ui]") {
    const std::string html = page();
    CHECK(html.find("Scope kinds</summary>") == std::string::npos);
    CHECK(html.find("class=\"rail\"") == std::string::npos);
    CHECK(html.find("dash-grid") == std::string::npos);
    CHECK(html.find("height: 100vh") == std::string::npos);
}

// Mutation probe for the route rename: a `/fragments/home/*` registration left in one of
// the files that own these fragments (or in server.cpp, which wires them) would answer the
// old path with the old verb. Reads five files, not the whole source tree.
TEST_CASE("dashboard fragments: no /fragments/home/* route is registered anywhere",
          "[dashboard][ui][home]") {
    const std::regex reg(R"(\.(Get|Post|Put|Delete)\(\s*"/fragments/home/)");
    for (const char* name : {"home_routes.cpp", "home_panels_routes.cpp", "health_routes.cpp",
                             "page_routes.cpp", "server.cpp"}) {
        const std::string src = read_source(name);
        INFO(name);
        CHECK_FALSE(std::regex_search(src, reg));
        CHECK(src.find("\"home.fragment.access_denied\"") == std::string::npos);
    }
    // And the four Dashboard registrations exist, by their exact paths.
    const std::string routes = read_source("home_routes.cpp") + read_source("home_panels_routes.cpp") +
                               read_source("health_routes.cpp");
    for (const char* frag : {"summary", "policies", "activity", "health"}) {
        INFO(frag);
        CHECK(routes.find(std::string("sink.Get(\"/fragments/dashboard/") + frag + "\"") !=
              std::string::npos);
    }
}

TEST_CASE("dashboard page: every template part is pinned under the MSVC literal cap",
          "[dashboard][ui]") {
    // The static_asserts in dashboard_ui.cpp are the gate; this reads them back so a
    // part added without one shows up here.
    const std::string src = read_source("dashboard_ui.cpp");
    const std::regex part(R"(constexpr char (kDash\w+)\[\] = R"HTM\()");
    std::vector<std::string> names;
    for (std::sregex_iterator it(src.begin(), src.end(), part), end; it != end; ++it)
        names.push_back((*it)[1].str());
    CHECK(names.size() >= 14);
    for (const auto& n : names) {
        INFO(n);
        CHECK(src.find("static_assert(sizeof(" + n + ") < kPartCap") != std::string::npos);
    }
    CHECK(src.find("constexpr std::size_t kPartCap = 15000;") != std::string::npos);
}

// Kills: the equal-thirds row (.rw.t3, specificity 3 classes) keeping its auto-fit columns
// under 1140px because the stacking rule only named `.rw` (seen in a 1100px browser run:
// two columns of 300px instead of one).
TEST_CASE("dashboard rows: every row, including the three-equal one, stacks under 1140px",
          "[dashboard][ui]") {
    const std::string css = yuzu::server::kYuzuCss;
    const auto at = css.find("@media (max-width: 1140px)");
    REQUIRE(at != std::string::npos);
    const auto rule = css.substr(at, css.find('}', css.find('}', at) + 1) - at);
    CHECK(rule.find(".dash .rw.t3") != std::string::npos);
    CHECK(rule.find("grid-template-columns: minmax(0, 1fr)") != std::string::npos);
}

// #6075: the summary and pager follow responses as they arrive. The behaviour is proven in a real
// browser; these pins keep the wiring from being deleted or moved somewhere the page no longer
// loads.
TEST_CASE("dashboard page: SSE output and status drive a throttled summary refresh",
          "[dashboard][ui]") {
    const std::string html = page();

    CHECK(count_of(html, "function refreshResultsSummary()") == 1);
    CHECK(count_of(html, "function scheduleResultsRefresh()") == 1);
    // Both sinks feed the same scheduler.
    CHECK(html.find("['[sse-swap=\"output\"]', '[sse-swap=\"command-status\"]']") !=
          std::string::npos);
    CHECK(html.find("addEventListener('htmx:sseMessage', scheduleResultsRefresh)") !=
          std::string::npos);
    // The refresh re-reads the view the server stamped on the pager, via the filter-bar form
    // (its hx-include contract), and swaps nothing itself: only the OOB chrome updates.
    CHECK(html.find("htmx.ajax('GET', '/fragments/results?' + p, {source: f, swap: 'none'})") !=
          std::string::npos);
    CHECK(html.find("refresh: '1'") != std::string::npos);
    // Throttled, not debounced: a timer that is not reset by later events, so continuous output
    // still refreshes once per window. No clearTimeout on the results timer.
    CHECK(html.find("if (rrTimer || !rrArmedUntil) return;") != std::string::npos);
    CHECK(html.find("clearTimeout(rrTimer)") == std::string::npos);

    // CSP: the dashboard forbids eval, and htmx compiles hx-on:* with new Function().
    CHECK(html.find("hx-on") == std::string::npos);
}

// The refresh is armed only by this tab's own Send, for a bounded window: /events carries every
// operator's frames, so an unarmed or expired tab must not read (a refresh is a full read).
TEST_CASE("dashboard page: the results refresh is armed by this tab's own dispatch, for a window",
          "[dashboard][ui]") {
    const std::string html = page();

    // Armed only by the console form's own Send that was dispatched (the marker header a refusal
    // and help do not carry), never by an autocomplete input inside the form.
    CHECK(count_of(html, "rrArmedUntil = Date.now() + RR_WINDOW_MS") == 1);
    CHECK(html.find("instrForm.addEventListener('htmx:afterRequest'") != std::string::npos);
    CHECK(html.find("e.target === instrForm && x && x.getResponseHeader('X-Yuzu-Dispatched')") !=
          std::string::npos);
    // Unarmed -> no timer; the first refresh due after expiry is the one trailing refresh.
    CHECK(html.find("if (rrTimer || !rrArmedUntil) return;") != std::string::npos);
    CHECK(html.find("if (Date.now() >= rrArmedUntil) rrArmedUntil = 0;") != std::string::npos);
    CHECK(html.find("var RR_WINDOW_MS = 300000;") != std::string::npos);
}

// The busy counter that gates the refresh must always come back down: a decrement hung on a DOM
// event is lost when the request's source element is detached, which would stall every refresh
// until reload. It is paired with the XHR's own loadend instead.
TEST_CASE("dashboard page: the results busy counter is released by the request's own loadend",
          "[dashboard][ui]") {
    const std::string html = page();

    CHECK(html.find("var rrTimer = null, rrBusy = 0, rrDirty = false, rrArmedUntil = 0;") !=
          std::string::npos);
    // One beforeSend listener increments and hooks the XHR (beforeSend is the last event before
    // send(): a listener that cancels the request at beforeRequest can never strand the counter);
    // there is no afterRequest body listener (the source-element event that a detached source
    // never delivers to body).
    CHECK(count_of(html, "document.body.addEventListener('htmx:beforeSend'") == 1);
    CHECK(html.find("document.body.addEventListener('htmx:beforeRequest'") == std::string::npos);
    CHECK(html.find("!x || e.defaultPrevented") == std::string::npos);
    CHECK(html.find("x.addEventListener('loadend'") != std::string::npos);
    CHECK(html.find("document.body.addEventListener('htmx:afterRequest'") == std::string::npos);
    CHECK(html.find("rrBusy++;") != std::string::npos);
    CHECK(html.find("rrBusy--;") != std::string::npos);
    // The scope it counts: the results fragment and the Create Group form GET.
    CHECK(html.find("/^\\/fragments\\/(results|create-group-form)\\b/") != std::string::npos);
    // A refresh that falls due while busy is remembered and re-armed once idle.
    CHECK(html.find("if (rrBusy > 0) { rrDirty = true; return; }") != std::string::npos);
    CHECK(html.find("if (rrBusy === 0 && rrDirty) { rrDirty = false; scheduleResultsRefresh(); }") !=
          std::string::npos);
}
