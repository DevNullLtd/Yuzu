/**
 * @file test_access_reviews_render.cpp
 * @brief Exact-output coverage of access_reviews_render.{hpp,cpp}: the campaign list, one
 *        campaign with its summary card, and the live grant population. Pure functions.
 *
 * Pinned, in order of consequence:
 *   - controls (Open, Close, Attest, Flag, justification) exist only for an attester on an OPEN
 *     campaign; Attest and Flag carry their decision in the DOM so they cannot be swapped;
 *   - undecided grants are listed first, so the render cap never hides one;
 *   - an unreadable store, an unknown campaign and an empty list are three different outputs;
 *   - a hostile campaign id (`./x?`, `../y`) is percent-encoded in every URL and never reaches
 *     one raw; every stored string is escaped;
 *   - nothing here can revoke: no RBAC or engine-principal route is named in any output.
 */

#include "access_review_store.hpp" // kHistoryJustificationPreviewChars
#include "access_reviews_render.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include <functional>
#include <string>
#include <utility>
#include <vector>

using Catch::Matchers::ContainsSubstring;
using namespace yuzu::server;
using namespace yuzu::server::access_reviews;

namespace {

AccessReviewCampaignRow camp(std::string id, std::string title, std::string status = "open") {
    AccessReviewCampaignRow c;
    c.campaign_id = std::move(id);
    c.title = std::move(title);
    c.status = std::move(status);
    c.created_by = "dave.rae";
    c.created_at_ms = 1791884472000;
    c.rbac_enforcement = "enabled";
    if (c.status == "closed") {
        c.closed_by = "svc-audit";
        c.closed_at_ms = 1791888072000;
    }
    return c;
}

AccessReviewAttestationRow att(std::string type, std::string id, std::string role, std::string decision,
                               std::string reviewer = "", std::string just = "") {
    AccessReviewAttestationRow a;
    a.principal_type = std::move(type);
    a.principal_id = std::move(id);
    a.role_name = std::move(role);
    a.decision = std::move(decision);
    a.reviewer = std::move(reviewer);
    a.decided_at_ms = a.reviewer.empty() ? 0 : 1791884472000;
    a.justification = std::move(just);
    return a;
}

CampaignView view(AccessReviewCampaignRow c, std::vector<AccessReviewAttestationRow> rows) {
    CampaignView v;
    v.campaign = std::move(c);
    v.attestations = std::move(rows);
    return v;
}

std::vector<AccessReviewAttestationRow> five() {
    return {att("user", "dave.rae", "Administrator", "attested", "svc-audit"),
            att("user", "m.graham", "Viewer", "attested", "svc-audit", "Confirmed with line manager"),
            att("user", "j.okafor", "PlatformEngineer", "flagged_revoke", "svc-audit", "Moved teams"),
            att("user", "a2.operator", "Operator", "pending"),
            att("group", "it-ops", "Operator", "pending")};
}

int count_of(const std::string& hay, const std::string& needle) {
    int n = 0;
    for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + needle.size()))
        ++n;
    return n;
}

std::string campaign_html(const CampaignView& v, bool can) {
    return render_campaign(v, can);
}

} // namespace

TEST_CASE("reviews render: campaign list shows state; opener and a Close only for an attester",
          "[access-reviews][render]") {
    const std::vector<AccessReviewCampaignRow> rows = {camp("a41c0e92d7b3f518", "Q4 admin access"),
                                                       camp("7be2c95a10d4e863", "Q3 admin access", "closed")};
    auto out = render_campaigns(rows, true);
    CHECK_THAT(out, ContainsSubstring("<button type=\"button\" class=\"btn primary sm\" "
                                      "data-act=\"ar-open\">Open review</button>"));
    CHECK_THAT(out, ContainsSubstring("<span class=\"pill info\">Open</span>"));
    CHECK_THAT(out, ContainsSubstring("<span class=\"pill idle\">Closed</span><span class=\"sub\">"));
    CHECK_THAT(out, ContainsSubstring("by svc-audit"));
    CHECK_THAT(out, ContainsSubstring("hx-get=\"/fragments/access/reviews/campaign?id=a41c0e92d7b3f518\""));
    CHECK_THAT(out, ContainsSubstring("hx-push-url=\"/access/audit?campaign=a41c0e92d7b3f518\""));
    CHECK(count_of(out, "data-act=\"ar-close\"") == 1);  // the open row only
    CHECK_THAT(out, ContainsSubstring("data-act=\"ar-close\" data-campaign-id=\"a41c0e92d7b3f518\""));

    out = render_campaigns(rows, false);
    CHECK_THAT(out, !ContainsSubstring("data-act=\"ar-open\""));
    CHECK_THAT(out, !ContainsSubstring("data-act=\"ar-close\""));
}

TEST_CASE("reviews render: empty; unavailable and populated lists are three different outputs",
          "[access-reviews][render]") {
    const auto empty = render_campaigns(std::vector<AccessReviewCampaignRow>{}, false);
    CHECK_THAT(empty, ContainsSubstring("No review campaigns yet"));
    CHECK_THAT(empty, !ContainsSubstring("role=\"alert\""));
    CHECK_THAT(empty, !ContainsSubstring("<table"));

    const auto un = render_campaigns(access::Unavailable{}, true);
    CHECK_THAT(un, ContainsSubstring("role=\"alert\""));
    CHECK_THAT(un, ContainsSubstring(std::string(kCampaignsUnavailable)));
    CHECK_THAT(un, ContainsSubstring("data-act=\"reload\" data-target=\"ar-campaigns\""));
    CHECK_THAT(un, !ContainsSubstring("<table"));
    CHECK_THAT(un, !ContainsSubstring("No review campaigns yet"));
}

TEST_CASE("reviews render: controls need an attester AND an open campaign; and carry their decision",
          "[access-reviews][render]") {
    for (const bool can : {false, true})
        for (const char* status : {"open", "closed"}) {
            INFO("can_attest=" << can << " status=" << status);
            const auto out = campaign_html(view(camp("c1", "T", status), five()), can);
            const bool expect = can && std::string(status) == "open";
            CHECK(count_of(out, "data-act=\"ar-attest\"") == (expect ? 2 : 0));
            CHECK(count_of(out, "data-act=\"ar-flag\"") == (expect ? 2 : 0));
            CHECK(count_of(out, "data-ar-justification") == (expect ? 2 : 0));
            CHECK(count_of(out, "data-act=\"ar-close\"") == (expect ? 1 : 0));  // side card button
        }
    const auto out = campaign_html(view(camp("c1", "T"), five()), true);
    // Attest and Flag cannot be swapped without a test going red.
    CHECK_THAT(out, ContainsSubstring("data-act=\"ar-attest\" data-decision=\"attested\""));
    CHECK_THAT(out, ContainsSubstring("data-act=\"ar-flag\" data-decision=\"flagged_revoke\""));
    CHECK_THAT(out, ContainsSubstring("Flag for revocation. Records evidence; does not revoke the grant."));
    // Decided rows get no controls and show their justification as text.
    CHECK_THAT(out, ContainsSubstring("Confirmed with line manager"));
}

TEST_CASE("reviews render: the campaign root always carries its id so the list can mark the selection",
          "[access-reviews][render]") {
    for (const bool can : {false, true})
        for (const char* status : {"open", "closed"}) {
            const auto out = campaign_html(view(camp("c9d8e7", "T", status), five()), can);
            CHECK_THAT(out, ContainsSubstring("<div class=\"ar-root\" data-campaign-id=\"c9d8e7\" "
                                              "data-status=\"" + std::string(status) + "\">"));
        }
}

TEST_CASE("reviews render: derived counts", "[access-reviews][render]") {
    const auto d = derive_campaign_counts(view(camp("c", "T"), five()));
    CHECK(d.total == 5);
    CHECK(d.decided == 3);
    CHECK(d.flagged == 1);
    CHECK(d.reviewers == 1);
    const auto out = campaign_html(view(camp("c", "T"), five()), true);
    CHECK_THAT(out, ContainsSubstring("3 of 5 decided"));
    CHECK_THAT(out, ContainsSubstring("<span>Grants decided</span><b>3 of 5</b>"));
    CHECK_THAT(out, ContainsSubstring("<span>Flagged for revocation</span><b>1</b>"));
    CHECK_THAT(out, ContainsSubstring("<span>Reviewers who have acted</span><b>1</b>"));
}

TEST_CASE("reviews render: undecided grants come first and the cap never hides one",
          "[access-reviews][render]") {
    const auto tbody_rows = [](const std::string& out) { return count_of(out, "<tr data-principal-type="); };
    auto make = [](int total, int pending) {
        std::vector<AccessReviewAttestationRow> r;
        // Decided rows sort first in store order; the pending ones sit at the END.
        for (int i = 0; i < total - pending; ++i)
            r.push_back(att("user", "dec" + std::to_string(i), "Viewer", "attested", "rev"));
        for (int i = 0; i < pending; ++i)
            r.push_back(att("user", "pen" + std::to_string(i), "Viewer", "pending"));
        return r;
    };
    // Boundary: exactly the cap draws everything with no banner.
    auto out = campaign_html(view(camp("c", "T"), make(1000, 3)), true);
    CHECK(tbody_rows(out) == 1000);
    CHECK_THAT(out, !ContainsSubstring("Showing the first"));
    // One over: banner with the true count.
    out = campaign_html(view(camp("c", "T"), make(1001, 3)), true);
    CHECK(tbody_rows(out) == 1000);
    CHECK_THAT(out, ContainsSubstring("Showing the first 1000 of 1001 frozen grants, undecided first. "
                                      "The complete set is the JSON from GET /api/v1/access-reviews/{id}."));
    // 1,200 grants of which 1,100 are pending: every drawn row is pending.
    out = campaign_html(view(camp("c", "T"), make(1200, 1100)), true);
    CHECK(tbody_rows(out) == 1000);
    CHECK(count_of(out, "<span class=\"pill idle\">pending</span>") == 1000);
    CHECK_THAT(out, !ContainsSubstring("class=\"pill ok\">attested"));
    CHECK_THAT(out, ContainsSubstring("100 of 1200 decided"));
    // The first pending row is drawn before the first decided one.
    out = campaign_html(view(camp("c", "T"), make(10, 2)), true);
    CHECK(out.find("pen0") < out.find("dec0"));
}

TEST_CASE("reviews render: the summary card is an out-of-band swap with honest controls",
          "[access-reviews][render]") {
    auto out = campaign_html(view(camp("c1", "Q4 admin access"), five()), true);
    CHECK(count_of(out, "id=\"ar-campaign-side\" hx-swap-oob=\"true\"") == 1);
    CHECK_THAT(out, ContainsSubstring("<span>Enforcement when opened</span><b>enabled</b>"));
    // The two placeholders are honest: no due-date field exists, and the decisions are available
    // as JSON from the campaign route, which the title names (it must never claim otherwise).
    CHECK_THAT(out, ContainsSubstring("<span>Due date</span><b><span class=\"hint\">Not available "
                                      "yet</span></b>"));
    CHECK_THAT(out, ContainsSubstring("<button type=\"button\" class=\"btn\" disabled title=\"Not "
                                      "available yet. The decisions are in the JSON from GET "
                                      "/api/v1/access-reviews/{id}.\">Export decisions</button>"));
    CHECK_THAT(out, !ContainsSubstring("no route exports"));
    // A campaign frozen before the stamp existed says so; it never prints an empty cell.
    auto c = camp("c1", "T");
    c.rbac_enforcement = "";
    out = campaign_html(view(c, five()), false);
    CHECK_THAT(out, ContainsSubstring("<span>Enforcement when opened</span><b>not recorded</b>"));
    // Closed: a Closed line replaces the Close button, and an open campaign prints no Closed line.
    out = campaign_html(view(camp("c1", "T", "closed"), five()), true);
    CHECK_THAT(out, ContainsSubstring("<span>Closed</span><b>"));
    CHECK_THAT(out, ContainsSubstring("by svc-audit"));
    CHECK_THAT(out, !ContainsSubstring("data-act=\"ar-close\""));
    out = campaign_html(view(camp("c1", "T"), five()), true);
    CHECK_THAT(out, !ContainsSubstring("<span>Closed</span>"));
}

TEST_CASE("reviews render: not found; unavailable and unselected are distinct and never leak",
          "[access-reviews][render]") {
    const auto nf = render_campaign(access::NotFound{}, true);
    CHECK_THAT(nf, ContainsSubstring("No campaign with that id"));
    CHECK_THAT(nf, !ContainsSubstring("role=\"alert\""));
    CHECK(count_of(nf, "id=\"ar-campaign-side\" hx-swap-oob=\"true\"") == 1);

    const auto un = render_campaign(access::Unavailable{}, true, "7be2c95a10d4e863");
    CHECK_THAT(un, ContainsSubstring("role=\"alert\""));
    CHECK_THAT(un, ContainsSubstring(std::string(kCampaignUnavailable)));
    CHECK_THAT(un, ContainsSubstring("hx-get=\"/fragments/access/reviews/campaign?id=7be2c95a10d4e863\""));
    CHECK_THAT(un, !ContainsSubstring("No campaign with that id"));
    CHECK_THAT(un, !ContainsSubstring("<table"));
    // No id, no Retry button (never an empty-id request).
    CHECK_THAT(render_campaign(access::Unavailable{}, true), !ContainsSubstring("hx-get"));

    const auto sel = render_campaign_unselected();
    CHECK_THAT(sel, ContainsSubstring(std::string(kSelectCampaign)));
    CHECK(count_of(sel, "id=\"ar-campaign-side\" hx-swap-oob=\"true\"") == 1);
}

TEST_CASE("reviews render: an unknown decision token is escaped and never drawn as attested",
          "[access-reviews][render]") {
    const auto out = campaign_html(
        view(camp("c", "T"), {att("user", "u", "Viewer", "approved<x>", "r")}), true);
    CHECK_THAT(out, ContainsSubstring("<span class=\"pill idle\">approved&lt;x&gt;</span>"));
    CHECK_THAT(out, !ContainsSubstring("pill ok"));
    // Not pending, so it offers no controls either.
    CHECK_THAT(out, !ContainsSubstring("data-act=\"ar-attest\""));
}

TEST_CASE("reviews render: hostile stored strings are escaped everywhere they appear",
          "[access-reviews][render]") {
    const std::string evil = "<script>alert(1)</script>\"'&";
    auto c = camp(evil, evil);
    c.created_by = evil;
    c.rbac_enforcement = evil;
    const auto out = campaign_html(view(c, {att(evil, evil, evil, "pending")}), true);
    CHECK_THAT(out, !ContainsSubstring("<script"));
    CHECK_THAT(out, ContainsSubstring("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;"));
    const auto list = render_campaigns(std::vector<AccessReviewCampaignRow>{c}, true);
    CHECK_THAT(list, !ContainsSubstring("<script"));
    // 10 KB of text in every free-text field stays bounded and inert.
    const std::string big(10 * 1024, 'A');
    const auto out2 = campaign_html(view(camp("c", big), {att("user", big, big, "attested", big, big)}),
                                    true);
    CHECK(out2.size() < 100 * 1024);
}

TEST_CASE("reviews render: reviewer; justification; closer and every live-grant field is escaped "
          "on its own",
          "[access-reviews][render]") {
    // One hostile field at a time, so dropping esc() on any single field turns exactly its case
    // red. The campaign and pending-tuple fields are covered above; these are the rest: the
    // reviewer and justification of a decided row, the closer, and every live-grant field.
    const std::string evil = "<script>alert(1)</script>\"'&";
    const std::string escaped = "&lt;script&gt;alert(1)&lt;/script&gt;&quot;&#39;&amp;";
    const auto inert = [&](const std::string& out, const char* field) {
        INFO(field);
        CHECK_THAT(out, !ContainsSubstring("<script"));
        CHECK_THAT(out, ContainsSubstring(escaped));
    };

    using Att = AccessReviewAttestationRow;
    const std::vector<std::pair<const char*, std::function<void(Att&)>>> att_fields = {
        {"principal_type", [&](Att& a) { a.principal_type = evil; }},
        {"principal_id", [&](Att& a) { a.principal_id = evil; }},
        {"role_name", [&](Att& a) { a.role_name = evil; }},
        {"reviewer", [&](Att& a) { a.reviewer = evil; }},
        {"justification", [&](Att& a) { a.justification = evil; }}};
    for (const auto& [name, set] : att_fields) {
        auto a = att("user", "u", "Viewer", "attested", "rev", "reason");
        set(a);
        inert(campaign_html(view(camp("c", "T"), {a}), true), name);
    }

    auto closed = camp("c", "T", "closed");
    closed.closed_by = evil;
    inert(campaign_html(view(closed, five()), true), "closed_by (summary card)");
    inert(render_campaigns(std::vector<AccessReviewCampaignRow>{closed}, true), "closed_by (list)");

    const auto base_row = [] {
        AccessReviewRow r;
        r.principal_type = "user";
        r.principal_id = "p";
        r.display_name = "Pat";
        r.owner_or_email = "pat@example.test";
        r.roles = {"Viewer"};
        r.last_activity_ms = 1791884472000;
        r.last_activity_kind = "login";
        r.classification = "internal";
        r.lifecycle_state = "active";
        r.source = "local";
        return r;
    };
    using Row = AccessReviewRow;
    const std::vector<std::pair<const char*, std::function<void(Row&)>>> row_fields = {
        {"principal_type", [&](Row& r) { r.principal_type = evil; }},
        {"principal_id", [&](Row& r) { r.principal_id = evil; r.display_name.clear(); }},
        {"display_name", [&](Row& r) { r.display_name = evil; }},
        {"owner_or_email", [&](Row& r) { r.owner_or_email = evil; }},
        {"role", [&](Row& r) { r.roles = {evil}; }},
        {"last_activity_kind", [&](Row& r) { r.last_activity_kind = evil; }},
        {"classification", [&](Row& r) { r.classification = evil; }},
        {"lifecycle_state", [&](Row& r) { r.lifecycle_state = evil; }},
        {"source", [&](Row& r) { r.source = evil; }}};
    for (const auto& [name, set] : row_fields) {
        GrantsView g;
        g.rbac_enforcement = "enabled";
        auto r = base_row();
        set(r);
        g.rows = {r};
        inert(render_grants(g), name);
    }
    GrantsView stamp;
    stamp.rbac_enforcement = evil;
    inert(render_grants(stamp), "rbac_enforcement (grants)");
}

TEST_CASE("reviews render: a hostile campaign id is percent-encoded in every URL; never raw",
          "[access-reviews][render]") {
    for (const auto& [id, enc] : std::vector<std::pair<std::string, std::string>>{
             {"./x?", ".%2Fx%3F"}, {"../y", "..%2Fy"}, {"a#b", "a%23b"}, {"a b/c", "a%20b%2Fc"},
             {"a\"><img src=x onerror=1>", "a%22%3E%3Cimg%20src%3Dx%20onerror%3D1%3E"}}) {
        INFO(id);
        const auto out = render_campaigns(std::vector<AccessReviewCampaignRow>{camp(id, "T")}, true);
        CHECK_THAT(out, ContainsSubstring("reviews/campaign?id=" + enc + "\""));
        CHECK_THAT(out, ContainsSubstring("/access/audit?campaign=" + enc + "\""));
        CHECK_THAT(out, !ContainsSubstring("id=" + id));
        CHECK_THAT(out, !ContainsSubstring("<img"));
        const auto un = render_campaign(access::Unavailable{}, true, id);
        CHECK_THAT(un, ContainsSubstring("reviews/campaign?id=" + enc + "\""));
    }
}

TEST_CASE("reviews render: only ids a URL can carry unchanged are valid", "[access-reviews][render]") {
    for (const char* ok : {"a41c0e92d7b3f518", "A_b-9", "x"})
        CHECK(valid_campaign_id(ok));
    CHECK(valid_campaign_id(std::string(64, 'a')));
    CHECK_FALSE(valid_campaign_id(std::string(65, 'a')));
    for (const char* bad : {"", ".", "..", "./x?", "../y", "a/b", "a b", "a#b", "a%20", "a.b", "a\n",
                            "ä"})
        CHECK_FALSE(valid_campaign_id(bad));
    CHECK_FALSE(valid_campaign_id(std::string("a\0b", 3)));
}

TEST_CASE("reviews render: nothing here can revoke and nothing mutates through htmx",
          "[access-reviews][render]") {
    GrantsView g;
    g.rbac_enforcement = "enabled";
    const std::vector<std::string> outs = {
        campaign_html(view(camp("c", "T"), five()), true),
        render_campaigns(std::vector<AccessReviewCampaignRow>{camp("c", "T")}, true),
        render_grants(g), render_campaign_unselected()};
    for (const auto& o : outs)
        for (const char* bad : {"/api/v1/rbac", "engine-principals", "hx-post", "hx-put", "hx-delete",
                                "hx-patch", "<form", "hx-on", "javascript:", " onclick=", "innerHTML"}) {
            INFO(bad);
            CHECK_THAT(o, !ContainsSubstring(bad));
        }
}

TEST_CASE("reviews render: current grants keep orphans; flag them and state the enforcement stamp",
          "[access-reviews][render]") {
    GrantsView g;
    g.rbac_enforcement = "degraded";
    AccessReviewRow u;
    u.principal_type = "user";
    u.principal_id = "dave.rae";
    u.display_name = "dave.rae";
    u.roles = {"Administrator"};
    u.effective_permission_count = 193;
    u.last_activity_kind = "n/a";
    u.classification = "internal";
    u.lifecycle_state = "active";
    u.source = "local";
    AccessReviewRow orphan;
    orphan.principal_type = "user";
    orphan.principal_id = "ex.contractor";
    orphan.display_name = "ex.contractor";
    orphan.roles = {"Viewer"};
    orphan.lifecycle_state = "unknown";
    orphan.source = "orphan";
    AccessReviewRow dis = u;
    dis.principal_id = dis.display_name = "gone";
    dis.lifecycle_state = "disabled";
    g.rows = {u, orphan, dis};
    const auto out = render_grants(g);
    CHECK_THAT(out, ContainsSubstring("href=\"/api/v1/access-reviews/export?format=csv\""));
    CHECK_THAT(out, ContainsSubstring("<span class=\"pill warn\" title=\"Grant with no matching "
                                      "account\">orphan</span>"));
    CHECK_THAT(out, ContainsSubstring("<span class=\"pill warn\">disabled</span>"));
    CHECK_THAT(out, ContainsSubstring("<td class=\"r\">193</td>"));
    CHECK_THAT(out, ContainsSubstring("RBAC enforcement when read: degraded."));
    CHECK_THAT(out, ContainsSubstring("ex.contractor"));
    CHECK_THAT(out, ContainsSubstring("n/a"));
}

TEST_CASE("reviews render: current grants cap; empty and unavailable", "[access-reviews][render]") {
    GrantsView g;
    g.rbac_enforcement = "enabled";
    AccessReviewRow r;
    r.principal_type = "user";
    r.principal_id = "p";
    g.rows.assign(1000, r);
    auto out = render_grants(g);
    CHECK(count_of(out, "<tr><td class=\"long\">") == 1000);
    CHECK_THAT(out, !ContainsSubstring("Showing the first"));
    g.rows.assign(1001, r);
    out = render_grants(g);
    CHECK(count_of(out, "<tr><td class=\"long\">") == 1000);
    CHECK_THAT(out, ContainsSubstring("Showing the first 1000 of 1001 grant rows."));

    g.rows.clear();
    out = render_grants(g);
    CHECK_THAT(out, ContainsSubstring("No grants"));
    CHECK_THAT(out, !ContainsSubstring("role=\"alert\""));

    out = render_grants(access::Unavailable{});
    CHECK_THAT(out, ContainsSubstring("role=\"alert\""));
    CHECK_THAT(out, ContainsSubstring(std::string(kGrantsUnavailable)));
    CHECK_THAT(out, !ContainsSubstring("<table"));
    CHECK_THAT(out, !ContainsSubstring("export?format=csv"));
    CHECK_THAT(out, !ContainsSubstring("No grants"));
}

// ---- decision history (#4752) ---------------------------------------------------------------

namespace {

AttestationHistoryRow hist(std::int32_t seq, std::string decision, std::string previous,
                           std::string reviewer, std::string just = "") {
    AttestationHistoryRow h;
    h.seq = seq;
    h.decision = std::move(decision);
    h.previous_decision = std::move(previous);
    h.reviewer = std::move(reviewer);
    h.justification = std::move(just);
    h.decided_at_ms = 1791884472000;
    return h;
}

// One grant decided twice: carol attested it, dave flagged it. The current row is dave's.
AccessReviewAttestationRow twice_decided() {
    auto a = att("user", "bob", "Operator", "flagged_revoke", "dave", "left the team");
    a.decision_seq = 2;
    a.history = {hist(1, "attested", "pending", "carol", "looks fine"),
                 hist(2, "flagged_revoke", "attested", "dave", "left the team")};
    return a;
}

} // namespace

TEST_CASE(
    "reviews render: a grant decided twice shows the latest decision, a superseded marker and "
    "the history",
    "[access-reviews][render][4752]") {
    const auto out = campaign_html(view(camp("c1", "T"), {twice_decided()}), true);
    CHECK_THAT(out, ContainsSubstring("<span class=\"pill warn\">flagged_revoke</span>"));
    CHECK_THAT(out, ContainsSubstring("superseded 1 earlier decision<"));
    CHECK_THAT(out, !ContainsSubstring("superseded 1 earlier decisions"));
    CHECK_THAT(out, ContainsSubstring("<details class=\"ar-history\"><summary class=\"sub\">"));
    CHECK_THAT(out, ContainsSubstring("#1 attested (previous: pending) by carol"));
    CHECK_THAT(out, ContainsSubstring("looks fine"));
    CHECK_THAT(out, ContainsSubstring("#2 flagged_revoke (previous: attested) by dave"));
    CHECK_THAT(out, ContainsSubstring("(supersedes #1)"));
    CHECK_THAT(out, !ContainsSubstring("re-recorded"));
    CHECK_THAT(out, !ContainsSubstring("not recorded"));
}

TEST_CASE("reviews render: three decisions say 'decisions'; no marker at decision_seq 0 or 1",
          "[access-reviews][render][4752]") {
    auto thrice = twice_decided();
    thrice.decision_seq = 3;
    thrice.history.push_back(hist(3, "attested", "flagged_revoke", "erin"));
    thrice.decision = "attested";
    thrice.reviewer = "erin";
    CHECK_THAT(campaign_html(view(camp("c1", "T"), {thrice}), true),
               ContainsSubstring("superseded 2 earlier decisions<"));

    auto once = att("user", "bob", "Operator", "attested", "carol");
    once.decision_seq = 1;
    once.history = {hist(1, "attested", "pending", "carol")};
    const auto never = att("user", "al", "Viewer", "pending");
    const auto out = campaign_html(view(camp("c1", "T"), {once, never}), true);
    CHECK_THAT(out, !ContainsSubstring("superseded"));
    CHECK_THAT(out, !ContainsSubstring("re-recorded"));
    CHECK_THAT(out, !ContainsSubstring("<details"));
}

TEST_CASE("reviews render: an identical consecutive decision is re-recorded, not superseded",
          "[access-reviews][render][4752]") {
    auto a = att("user", "bob", "Operator", "attested", "carol", "ok");
    a.decision_seq = 2;
    a.history = {hist(1, "attested", "pending", "carol", "ok"),
                 hist(2, "attested", "attested", "carol", "ok")};
    const auto out = campaign_html(view(camp("c1", "T"), {a}), true);
    CHECK_THAT(out, ContainsSubstring("re-recorded 1 time<"));
    CHECK_THAT(out, ContainsSubstring("(re-recorded)"));
    CHECK_THAT(out, !ContainsSubstring("superseded"));

    // The same decision by a DIFFERENT reviewer is a real supersede, not a re-record.
    a.history[1].reviewer = "dave";
    a.reviewer = "dave";
    const auto other = campaign_html(view(camp("c1", "T"), {a}), true);
    CHECK_THAT(other, ContainsSubstring("superseded 1 earlier decision<"));
    CHECK_THAT(other, !ContainsSubstring("re-recorded"));
}

TEST_CASE("reviews render: only a truncated history entry carries the (truncated) marker, escaped",
          "[access-reviews][render][4752]") {
    auto a = twice_decided();
    // Entry 1 is a superseded entry whose stored text was cut; entry 2 (the latest) is whole.
    a.history[0].justification = "<b>start of a long note";
    a.history[0].justification_truncated = true;
    const auto out = campaign_html(view(camp("c1", "T"), {a}), true);
    CHECK_THAT(out, ContainsSubstring("&lt;b&gt;start of a long note (truncated)"));
    CHECK_THAT(out, !ContainsSubstring("<b>start"));
    // Exactly one marker: the entry that was not cut (and the current row) show none.
    std::size_t markers = 0;
    for (std::size_t at = out.find("(truncated)"); at != std::string::npos;
         at = out.find("(truncated)", at + 1))
        ++markers;
    CHECK(markers == 1);

    // No entry cut: no marker anywhere.
    CHECK_THAT(campaign_html(view(camp("c1", "T"), {twice_decided()}), true),
               !ContainsSubstring("(truncated)"));
}

TEST_CASE("reviews render: a cut entry is never a re-record of its successor, only whole texts are "
          "compared",
          "[access-reviews][render][4752]") {
    // A preview-length text: what a cut entry actually carries.
    const std::string prefix(
        static_cast<std::size_t>(yuzu::server::kHistoryJustificationPreviewChars), 'p');
    const auto repeat = [&](bool prev_cut, bool cur_cut) {
        auto a = att("user", "bob", "Operator", "attested", "carol", prefix);
        a.decision_seq = 2;
        a.history = {hist(1, "attested", "pending", "carol", prefix),
                     hist(2, "attested", "attested", "carol", prefix)};
        a.history[0].justification_truncated = prev_cut;
        a.history[1].justification_truncated = cur_cut;
        return campaign_html(view(camp("c1", "T"), {a}), true);
    };
    // Neither side cut and the texts equal: a re-record (the pre-existing behaviour).
    const auto whole = repeat(false, false);
    CHECK_THAT(whole, ContainsSubstring("re-recorded 1 time<"));
    CHECK_THAT(whole, ContainsSubstring("(re-recorded)"));
    // A cut text is a prefix, so equal text proves nothing: the pair reads as a superseding
    // decision whichever side was cut, and when both were.
    for (const auto [prev_cut, cur_cut] :
         {std::pair{true, false}, std::pair{false, true}, std::pair{true, true}}) {
        INFO("prev_cut=" << prev_cut << " cur_cut=" << cur_cut);
        const auto out = repeat(prev_cut, cur_cut);
        CHECK_THAT(out, ContainsSubstring("superseded 1 earlier decision<"));
        CHECK_THAT(out, ContainsSubstring("(supersedes #1)"));
        CHECK_THAT(out, !ContainsSubstring("re-recorded"));
    }
}

TEST_CASE("reviews render: a decision backfilled from before the history reads not recorded, never "
          "pending",
          "[access-reviews][render][4752]") {
    auto a = att("user", "bob", "Operator", "flagged_revoke", "dave");
    a.decision_seq = 2;
    a.history = {hist(1, "attested", "", "carol"), hist(2, "flagged_revoke", "attested", "dave")};
    const auto out = campaign_html(view(camp("c1", "T"), {a}), true);
    CHECK_THAT(out, ContainsSubstring("#1 attested (previous: not recorded) by carol"));
    CHECK_THAT(out, !ContainsSubstring("(previous: pending)"));
}

TEST_CASE("reviews render: a view read without history still shows the marker, and no details",
          "[access-reviews][render][4752]") {
    auto a = twice_decided();
    a.history.clear();
    const auto out = campaign_html(view(camp("c1", "T"), {a}), true);
    CHECK_THAT(out, ContainsSubstring("<span class=\"sub\">superseded 1 earlier decision</span>"));
    CHECK_THAT(out, !ContainsSubstring("<details"));
}

TEST_CASE("reviews render: hostile strings in the history are escaped",
          "[access-reviews][render][4752]") {
    auto a = twice_decided();
    a.history[0].reviewer = "<script>alert(1)</script>";
    a.history[0].justification = "\"><img src=x onerror=alert(2)>";
    a.history[1].previous_decision = "<b>x</b>";
    const auto out = campaign_html(view(camp("c1", "T"), {a}), true);
    CHECK_THAT(out, !ContainsSubstring("<script>"));
    CHECK_THAT(out, !ContainsSubstring("<img"));
    CHECK_THAT(out, !ContainsSubstring("<b>x</b>"));
    CHECK_THAT(out, ContainsSubstring("&lt;script&gt;alert(1)&lt;/script&gt;"));
    CHECK_THAT(out, ContainsSubstring("&lt;img src=x onerror=alert(2)&gt;"));
    CHECK_THAT(out, ContainsSubstring("(previous: &lt;b&gt;x&lt;/b&gt;)"));
}

TEST_CASE("reviews render: distinct reviewers count the current rows plus the history",
          "[access-reviews][render][4752]") {
    // carol's decision was replaced by dave's, so she is only in the history; erin decided another
    // grant.
    auto other = att("user", "al", "Viewer", "attested", "erin");
    other.decision_seq = 1;
    other.history = {hist(1, "attested", "pending", "erin")};
    const auto with_history = view(camp("c1", "T"), {twice_decided(), other});
    CHECK(derive_campaign_counts(with_history).reviewers == 3);
    CHECK_THAT(campaign_html(with_history, true),
               ContainsSubstring("<span>Reviewers who have acted</span><b>3</b>"));

    // The same campaign read without history counts the current reviewers only.
    auto bare = with_history;
    for (auto& a : bare.attestations)
        a.history.clear();
    CHECK(derive_campaign_counts(bare).reviewers == 2);
}

TEST_CASE("reviews render: no Attest or Flag on a user grant that names the viewer",
          "[access-reviews][render][4752]") {
    const std::vector<AccessReviewAttestationRow> rows = {
        att("user", "carol", "Operator", "pending"), att("user", "bob", "Operator", "pending"),
        att("group", "carol", "Operator", "pending")};
    const auto v = view(camp("c1", "T"), rows);
    const auto out = render_campaign(v, true, {}, "carol");
    // bob's user row and the group named "carol" keep their controls; carol's own user row does
    // not.
    CHECK(count_of(out, "data-act=\"ar-attest\"") == 2);
    CHECK(count_of(out, "data-act=\"ar-flag\"") == 2);
    CHECK(count_of(out, "data-ar-justification") == 2);
    CHECK(count_of(out, "Another reviewer must decide") == 1);
    // Pending rows keep store order, so the first body row is carol's own user grant.
    const auto first_row = out.find("<tr data-principal-type=\"user\" data-principal-id=\"carol\"");
    REQUIRE(first_row != std::string::npos);
    const auto own_row = out.substr(first_row, out.find("</tr>", first_row) - first_row);
    CHECK_THAT(own_row, ContainsSubstring("Another reviewer must decide"));
    CHECK_THAT(own_row, !ContainsSubstring("data-act=\"ar-attest\""));
    CHECK_THAT(own_row, !ContainsSubstring("data-ar-justification"));

    // No viewer given: every pending row keeps its controls.
    CHECK(count_of(render_campaign(v, true), "data-act=\"ar-attest\"") == 3);
    // A viewer without Attest sees no hint at all.
    CHECK_THAT(render_campaign(v, false, {}, "carol"), !ContainsSubstring("Another reviewer"));
}

// ── Scope (#6969): a Scope column in the campaign table, and the scope on the row the script reads ──

TEST_CASE("reviews render: the campaign table has a Scope column; fleet reads Fleet-wide and a "
          "group reads its name with the id as the title, or says the name is unavailable",
          "[access-reviews][render][6969]") {
    auto fleet = att("user", "bob", "Operator", "pending");
    auto named = att("user", "bob", "Operator", "pending");
    named.scope_group_id = "g-1";
    named.grant_snapshot = R"({"scope_group_name":"Ops <team>"})";
    auto unnamed = att("user", "bob", "Operator", "pending");
    unnamed.scope_group_id = "g-2";
    unnamed.grant_snapshot = R"({"display_name":"bob"})"; // frozen before the name key existed
    auto blank = att("user", "bob", "Operator", "pending");
    blank.scope_group_id = "g-3";
    blank.grant_snapshot = R"({"scope_group_name":""})";
    const auto out = campaign_html(view(camp("c1", "T"), {fleet, named, unnamed, blank}), true);

    CHECK_THAT(out, ContainsSubstring("<th>Role</th><th>Scope</th><th>Decision</th>"));
    CHECK(count_of(out, "<td>Fleet-wide</td>") == 1);
    // A named group: the name (escaped) in the cell, the id as the tooltip.
    CHECK_THAT(out, ContainsSubstring("<td title=\"g-1\">Group: Ops &lt;team&gt;</td>"));
    CHECK_THAT(out, !ContainsSubstring("<team>"));
    // An unavailable name is said so, with the id; never an empty cell and never "not found".
    CHECK_THAT(out, ContainsSubstring("<td>Group: name unavailable (g-2)</td>"));
    CHECK_THAT(out, ContainsSubstring("<td>Group: name unavailable (g-3)</td>"));
    CHECK_THAT(out, !ContainsSubstring("not found"));
    CHECK_THAT(out, !ContainsSubstring("<td></td>"));
}

TEST_CASE("reviews render: the row carries data-scope and data-scope-group-id, escaped, for fleet "
          "and group rows alike",
          "[access-reviews][render][6969]") {
    auto fleet = att("user", "bob", "Operator", "pending");
    auto group = att("user", "bob", "Operator", "pending");
    group.scope_group_id = "g\"<1>";
    const auto out = campaign_html(view(camp("c1", "T"), {fleet, group}), true);
    CHECK_THAT(out, ContainsSubstring("data-role-name=\"Operator\" data-scope=\"fleet\" "
                                      "data-scope-group-id=\"\"><td"));
    CHECK_THAT(out, ContainsSubstring("data-scope=\"management_group\" "
                                      "data-scope-group-id=\"g&quot;&lt;1&gt;\""));
    CHECK_THAT(out, !ContainsSubstring("g\"<1>"));
}

// #6969 B17: the current-grants table carries a Scope column. Fleet-wide reads "Fleet-wide"; a
// group with a name reads "Group: <name>" with the id as the tooltip; a blank name reads "name
// unavailable (<id>)", never an empty cell and never "not found".
TEST_CASE("reviews render: the current grants table shows each row's scope (#6969 B17)",
          "[access-reviews][render][6969]") {
    GrantsView g;
    g.rbac_enforcement = "enabled";
    AccessReviewRow fleet;
    fleet.principal_type = "user";
    fleet.principal_id = "alice";
    AccessReviewRow named = fleet;
    named.scope_group_id = "grp-1";
    named.scope_group_name = "North <Wing>";
    AccessReviewRow blank = fleet;
    blank.scope_group_id = "grp-2";
    g.rows = {fleet, named, blank};
    const auto out = render_grants(g);
    CHECK_THAT(out, ContainsSubstring("<th>Scope</th>"));
    CHECK_THAT(out, ContainsSubstring(">Fleet-wide</td>"));
    CHECK_THAT(out, ContainsSubstring("title=\"grp-1\">Group: North &lt;Wing&gt;</td>"));
    CHECK_THAT(out, ContainsSubstring("Group: name unavailable (grp-2)"));
    CHECK_THAT(out, !ContainsSubstring("not found"));
}
