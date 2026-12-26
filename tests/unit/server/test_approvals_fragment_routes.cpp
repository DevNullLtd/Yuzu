/**
 * test_approvals_fragment_routes.cpp — route-handler coverage for the
 * single-route Approvals HTMX fragment (#2542 PR-12), driven in-process
 * through TestRouteSink (no httplib acceptor, #438).
 *
 * Split like every other #2542 module: a MockHarness (no Postgres needed)
 * for registration shape, gate ordering (auth_fn THEN perm_fn
 * Approval:Read), and the null-`approval_manager` degrade; a `[pg]` section
 * (real `ApprovalManager`, via the shared `ApprovalManagerPg` helper) for
 * the actual rendering path — the self-review button suppression (#1821)
 * and html_escape coverage.
 *
 * The Operate O1 page view (`view=page`) and the shared prelude (filter
 * validation, checked read, 403 rewrite) are covered below the tab cases; the
 * pure list renderer has its own file (test_approvals_page_render.cpp).
 */

#include "approvals_fragment_routes.hpp"
#include "test_route_sink.hpp"

#include "account_person_store.hpp"
#include "approval_manager.hpp"
#include "audit_store.hpp"
#include "approvals_page_render.hpp" // kScopeAttrBytes
#include "instruction_store.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "web_utils.hpp" // html_escape
#include "test_approval_manager_pg_helper.hpp"
#include <yuzu/server/auth.hpp>
#include <yuzu/server/scim_store.hpp>

#include <catch2/catch_test_macros.hpp>
#include <httplib.h>
#include <libpq-fe.h>

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

using namespace yuzu::server;

namespace {

std::size_t count_of(const std::string& haystack, const std::string& needle) {
    std::size_t n = 0;
    for (auto at = haystack.find(needle); at != std::string::npos;
         at = haystack.find(needle, at + needle.size()))
        ++n;
    return n;
}

/// Declaration order: `sink` LAST (CLAUDE.md / test_route_sink.hpp
/// convention).
struct Harness {
    ApprovalManager* approval_manager{nullptr};
    InstructionStore* instruction_store{nullptr};

    bool auth_allow{true};
    std::string auth_username{"alice"};
    std::string auth_source{"local"};
    std::string principal_kind{"human"};

    bool perm_allow{true};
    int perm_deny_status{403};
    std::string perm_deny_body{R"({"error":{"code":403,"message":"denied"}})"};
    std::vector<std::pair<std::string, std::string>> perm_calls;

    bool probe_wired{true};
    bool probe_allow{true};
    std::vector<std::pair<std::string, std::string>> probe_calls;

    // The read tier's request-level answer (#4654). Default: wired and ALLOWED, so every test that
    // predates the tier sees full rows exactly as before. `nullopt` = the probe could not decide.
    bool tier_wired{true};
    std::optional<TierAuthority> tier_answer{TierAuthority::kApproveAllowed};
    int tier_calls{0};

    yuzu::server::test::TestRouteSink sink;

    void wire() {
        approvals_fragment::Deps deps;
        deps.approval_manager = approval_manager;
        deps.instruction_store = instruction_store;
        deps.auth_fn = [this](const httplib::Request&,
                              httplib::Response& res) -> std::optional<auth::Session> {
            if (!auth_allow) {
                res.status = 401;
                res.set_content(R"({"error":{"code":401,"message":"unauthenticated"}})",
                                "application/json");
                return std::nullopt;
            }
            auth::Session s;
            s.username = auth_username;
            s.auth_source = auth_source;
            s.principal_kind = principal_kind;
            return s;
        };
        deps.perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& type, const std::string& op) {
            perm_calls.push_back({type, op});
            if (!perm_allow) {
                res.status = perm_deny_status;
                res.set_content(perm_deny_body, "application/json");
                return false;
            }
            return true;
        };
        if (probe_wired)
            deps.probe_perm_fn = [this](const httplib::Request&, const std::string& type,
                                        const std::string& op) {
                probe_calls.push_back({type, op});
                return probe_allow;
            };
        if (tier_wired)
            deps.tier_fn = [this](const httplib::Request&) {
                ++tier_calls;
                return tier_answer;
            };
        approvals_fragment::register_approvals_fragment_routes(sink, deps);
    }
};

} // namespace

// ── Registration shape ──────────────────────────────────────────────────

TEST_CASE("approvals_fragment_routes: registers exactly 1 route",
          "[server][routes][approvals_fragment_routes]") {
    Harness h;
    h.wire();
    CHECK(h.sink.route_count() == 1);
}

// ── Gate ordering: auth_fn THEN perm_fn Approval:Read ───────────────────

TEST_CASE("approvals_fragment_routes: an unauthenticated caller 401s before perm_fn runs",
          "[server][routes][approvals_fragment_routes]") {
    Harness h;
    h.auth_allow = false;
    h.wire();
    auto res = h.sink.Get("/fragments/approvals");
    REQUIRE(res);
    CHECK(res->status == 401);
    CHECK(h.perm_calls.empty());
}

TEST_CASE("approvals_fragment_routes: gates on Approval:Read (not AuditLog:*)",
          "[server][routes][approvals_fragment_routes]") {
    Harness h;
    h.wire();
    auto res = h.sink.Get("/fragments/approvals");
    REQUIRE(res);
    REQUIRE(h.perm_calls.size() == 1);
    CHECK(h.perm_calls[0] == std::pair<std::string, std::string>{"Approval", "Read"});
}

TEST_CASE("approvals_fragment_routes: a perm_fn 403 renders a 200 data-denied note "
          "that carries nothing from the gate",
          "[server][routes][approvals_fragment_routes]") {
    Harness h;
    h.perm_allow = false;
    h.perm_deny_body = R"({"error":{"code":403,"message":"needs role SECRET-ROLE"}})";
    h.wire();
    for (const char* path : {"/fragments/approvals", "/fragments/approvals?view=page"}) {
        auto res = h.sink.Get(path);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("data-denied=\"true\"") != std::string::npos);
        CHECK(res->body.find("You do not have permission to view approvals.") !=
              std::string::npos);
        CHECK(res->body.find("SECRET-ROLE") == std::string::npos);
        CHECK(res->body.find("\"error\"") == std::string::npos);
    }
}

TEST_CASE("approvals_fragment_routes: a perm_fn refusal that is not a 403 passes through "
          "untouched",
          "[server][routes][approvals_fragment_routes]") {
    for (int status : {401, 503}) {
        Harness h;
        h.perm_allow = false;
        h.perm_deny_status = status;
        h.perm_deny_body = R"({"error":{"code":0,"message":"gate-owned body"}})";
        h.wire();
        auto res = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(res);
        CHECK(res->status == status);
        CHECK(res->body.find("gate-owned body") != std::string::npos);
        CHECK(res->body.find("data-denied") == std::string::npos);
    }
}

// ── Store-unavailable (no Postgres needed) ──────────────────────────────

TEST_CASE("approvals_fragment_routes: a null approval_manager degrades to \"Not available\"",
          "[server][routes][approvals_fragment_routes]") {
    Harness h;
    h.wire();
    auto res = h.sink.Get("/fragments/approvals");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("Not available") != std::string::npos);
}

TEST_CASE("approvals_fragment_routes: an unknown status filter is the exact note "
          "before the store is consulted",
          "[server][routes][approvals_fragment_routes]") {
    Harness h; // null approval_manager: validation must come first
    h.wire();
    for (const char* path :
         {"/fragments/approvals?status=bogus", "/fragments/approvals?view=page&status=bogus",
          "/fragments/approvals?status=PENDING", "/fragments/approvals?status=pending%20"}) {
        INFO(path);
        auto res = h.sink.Get(path);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("data-invalid=\"status\"") != std::string::npos);
        CHECK(res->body.find("Unknown filter.") != std::string::npos);
        CHECK(res->body.find("Not available") == std::string::npos);
        CHECK(res->body.find("No approval requests") == std::string::npos);
    }
}

TEST_CASE("approvals_fragment_routes: the four real statuses and an empty status are "
          "accepted as filters",
          "[server][routes][approvals_fragment_routes]") {
    Harness h; // null approval_manager: an accepted filter reaches "Not available"
    h.wire();
    for (const char* path :
         {"/fragments/approvals?status=pending", "/fragments/approvals?status=approved",
          "/fragments/approvals?status=rejected", "/fragments/approvals?status=expired",
          "/fragments/approvals?status=", "/fragments/approvals?view=page&status="}) {
        INFO(path);
        auto res = h.sink.Get(path);
        REQUIRE(res);
        CHECK(res->body.find("Not available") != std::string::npos);
        CHECK(res->body.find("data-invalid") == std::string::npos);
    }
}

// ── [pg] cases: real ApprovalManager ─────────────────────────────────────

TEST_CASE("approvals_fragment_routes: an empty store renders the empty-state message",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    Harness h;
    h.approval_manager = mgr.get();
    h.wire();

    auto res = h.sink.Get("/fragments/approvals");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("No approval requests") != std::string::npos);
}

TEST_CASE("approvals_fragment_routes: a pending approval from ANOTHER submitter renders "
          "Approve/Reject buttons; html-escapes rendered fields",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    auto submitted = mgr->submit("def-frag-1", "submitter1", "ostype = 'windows'", "",
                                 ApprovalOrigin::kInstruction);
    REQUIRE(submitted.has_value());

    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "reviewer1"; // a DIFFERENT principal than the submitter
    h.wire();

    auto res = h.sink.Get("/fragments/approvals");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("btn-primary") != std::string::npos); // Approve button
    CHECK(res->body.find("btn-danger") != std::string::npos);  // Reject button
    CHECK(res->body.find("/api/approvals/" + *submitted + "/approve") != std::string::npos);
    // The restyled buttons keep their htmx wiring: a POST to the approve/reject route.
    CHECK(res->body.find("hx-post=\"/api/approvals/" + *submitted + "/approve\"") !=
          std::string::npos);
    CHECK(res->body.find("hx-post=\"/api/approvals/" + *submitted + "/reject\"") !=
          std::string::npos);
    CHECK(res->body.find("submitter1") != std::string::npos);
}

TEST_CASE("approvals_fragment_routes: the tab's buttons swap nothing and one hidden listener "
          "re-fetches the tab on refreshApprovals",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    REQUIRE(mgr->submit("def-swap", "submitter1", "group:x", "", ApprovalOrigin::kInstruction)
                .has_value());

    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "reviewer1";
    h.wire();

    auto res = h.sink.Get("/fragments/approvals");
    REQUIRE(res);
    const auto& b = res->body;
    // The POST answers JSON: it must never be swapped into #tab-approvals.
    CHECK(count_of(b, "hx-swap=\"none\"") == 2);
    CHECK(count_of(b, "hx-post=\"/api/approvals/") == 2);
    CHECK(count_of(b, "hx-trigger=\"refreshApprovals from:body\"") == 1);
    // The only hx-target left is the listener's own.
    CHECK(count_of(b, "hx-target=\"#tab-approvals\"") == 1);
}

TEST_CASE("approvals_fragment_routes: the page view probes Approval:Approve once per render "
          "and only when someone else's pending row exists",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    for (int i = 0; i < 3; ++i)
        REQUIRE(mgr->submit("def-pr-" + std::to_string(i), "submitter1", "group:x", "",
                            ApprovalOrigin::kInstruction)
                    .has_value());

    SECTION("granted: one probe for three pending rows, stamped 1") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.wire();
        auto res = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(res);
        CHECK(res->body.find("data-can-decide=\"1\"") != std::string::npos);
        REQUIRE(h.probe_calls.size() == 1);
        CHECK(h.probe_calls[0] == std::pair<std::string, std::string>{"Approval", "Approve"});
        // The probe is never the gate: Read is still checked by perm_fn.
        REQUIRE(!h.perm_calls.empty());
        CHECK(h.perm_calls[0].second == "Read");
    }
    SECTION("refused: stamped 0 and the page still renders") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.probe_allow = false;
        h.wire();
        auto res = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("data-can-decide=\"0\"") != std::string::npos);
        CHECK(h.probe_calls.size() == 1);
    }
    SECTION("unwired: cannot decide, so 0") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.probe_wired = false;
        h.wire();
        auto res = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(res);
        CHECK(res->body.find("data-can-decide=\"0\"") != std::string::npos);
    }
    SECTION("every pending row is the caller's own: no probe") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "submitter1";
        h.wire();
        auto res = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(res);
        CHECK(h.probe_calls.empty());
        CHECK(res->body.find("data-can-decide=\"0\"") != std::string::npos);
    }
    SECTION("no pending row (filter) : no probe") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.wire();
        auto res = h.sink.Get("/fragments/approvals?view=page&status=approved");
        REQUIRE(res);
        CHECK(h.probe_calls.empty());
    }
}

TEST_CASE("approvals_fragment_routes: a pending approval SUBMITTED BY the viewer suppresses "
          "the review buttons (#1821 self-review guard)",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    auto submitted = mgr->submit("def-frag-2", "same-person", "ostype = 'linux'", "",
                                 ApprovalOrigin::kInstruction);
    REQUIRE(submitted.has_value());

    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "same-person"; // viewer == submitter
    h.wire();

    auto res = h.sink.Get("/fragments/approvals");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("You submitted this") != std::string::npos);
    CHECK(res->body.find("/approve\"") == std::string::npos); // no Approve button rendered
}

TEST_CASE("approvals_fragment_routes: Approve/Reject render only for a session the decide "
          "routes would accept on class (#6061)",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    REQUIRE(mgr->submit("def-class", "submitter1", "group:x", "", ApprovalOrigin::kInstruction)
                .has_value());

    SECTION("interactive human (local): tab buttons and page can-decide are present") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.wire();
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("/approve\"") != std::string::npos);
        CHECK(tab->body.find("/reject\"") != std::string::npos);
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-can-decide=\"1\"") != std::string::npos);
    }
    SECTION("bearer session (api_token): no buttons, page can-decide 0, probe never run") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.auth_source = "api_token";
        h.wire();
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->status == 200);
        CHECK(tab->body.find("/approve\"") == std::string::npos);
        CHECK(tab->body.find("/reject\"") == std::string::npos);
        CHECK(tab->body.find("btn-primary") == std::string::npos);
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-can-decide=\"0\"") != std::string::npos);
        CHECK(h.probe_calls.empty());
    }
    SECTION("mcp_token session: no buttons") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.auth_source = "mcp_token";
        h.wire();
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("/approve\"") == std::string::npos);
    }
    SECTION("engine principal: no buttons") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.principal_kind = "engine";
        h.wire();
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("/approve\"") == std::string::npos);
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-can-decide=\"0\"") != std::string::npos);
    }
}

// #6079: the fragment has no AuthDB and no MFA dependency (approvals_fragment::Deps carries
// neither), so it cannot know whether the viewer has an enrolled factor. It renders the
// controls for any class-ok session holding Approval:Approve; the decide route is the
// authority and answers a missing factor with approver_assurance_required:<reason>. This pins
// that no MFA-enrolment condition was added to the render decision.
TEST_CASE("approvals_fragment_routes: Approve/Reject still render for a class-ok "
          "Approval:Approve session whatever its MFA enrolment (#6079)",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    REQUIRE(mgr->submit("def-mfa-blind", "submitter1", "group:x", "", ApprovalOrigin::kInstruction)
                .has_value());

    // The harness wires no AuthDB, so every session below is an un-enrolled one as far as
    // the route's gate is concerned; the render decision must not depend on that.
    for (const char* source : {"local", "oidc"}) {
        SECTION(std::string("class-ok ") + source + " session: buttons and can-decide present") {
            Harness h;
            h.approval_manager = mgr.get();
            h.auth_username = "reviewer1";
            h.auth_source = source;
            h.wire();
            auto tab = h.sink.Get("/fragments/approvals");
            REQUIRE(tab);
            CHECK(tab->body.find("/approve\"") != std::string::npos);
            CHECK(tab->body.find("/reject\"") != std::string::npos);
            auto page = h.sink.Get("/fragments/approvals?view=page");
            REQUIRE(page);
            CHECK(page->body.find("data-can-decide=\"1\"") != std::string::npos);
        }
    }
}

TEST_CASE("approvals_fragment_routes: the tab offers Approve/Reject only to a caller who also "
          "holds Approval:Approve, matching the page view (#6061)",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    for (int i = 0; i < 3; ++i)
        REQUIRE(mgr->submit("def-tab-" + std::to_string(i), "submitter1", "group:x", "",
                            ApprovalOrigin::kInstruction)
                    .has_value());

    SECTION("granted: buttons, and ONE probe for three pending rows") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.wire();
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(count_of(tab->body, "hx-post=\"/api/approvals/") == 6);
        REQUIRE(h.probe_calls.size() == 1);
        CHECK(h.probe_calls[0] == std::pair<std::string, std::string>{"Approval", "Approve"});
    }
    SECTION("probe denies: a Read-only approver-class session sees the list but no buttons") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.probe_allow = false;
        h.wire();
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->status == 200);
        CHECK(tab->body.find("submitter1") != std::string::npos); // still lists the requests
        CHECK(tab->body.find("hx-post=\"/api/approvals/") == std::string::npos);
        CHECK(tab->body.find("btn-primary") == std::string::npos);
        CHECK(h.probe_calls.size() == 1);
    }
    SECTION("probe unwired: fail closed, no buttons") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.probe_wired = false;
        h.wire();
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("hx-post=\"/api/approvals/") == std::string::npos);
    }
    SECTION("only the caller's own pending rows: no probe run") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "submitter1";
        h.wire();
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("hx-post=\"/api/approvals/") == std::string::npos);
        CHECK(h.probe_calls.empty());
    }
}

// ── [pg] cases: the shared prelude and the Approvals page view ───────────

namespace {

// Shares the "instructionstore" template key with test_instruction_store.cpp (same store,
// same migration) — the registry builds the named template once per process.
yuzu::test::PgTestTemplate approvals_frag_instr_tpl{
    "instructionstore", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        InstructionStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("instructionstore approvals template: failed to migrate");
    }};

/// Three rows in three statuses, ids returned (pending by another user, approved, rejected).
struct Planted {
    std::string pending, approved, rejected;
};

Planted plant_three(ApprovalManager& mgr) {
    auto p = mgr.submit("def-page-pending", "submitter1", "group:p", "",
                        ApprovalOrigin::kInstruction);
    auto a = mgr.submit("def-page-approved", "submitter2", "group:a", "",
                        ApprovalOrigin::kInstruction);
    auto r = mgr.submit("def-page-rejected", "submitter3", "group:r", "",
                        ApprovalOrigin::kInstruction);
    REQUIRE(p.has_value());
    REQUIRE(a.has_value());
    REQUIRE(r.has_value());
    REQUIRE(mgr.approve(*a, "reviewer1", "looks fine").has_value());
    REQUIRE(mgr.reject(*r, "reviewer1", "too broad").has_value());
    return {*p, *a, *r};
}

std::string row_marker(const std::string& id) {
    return "data-id=\"" + id + "\"";
}

} // namespace

TEST_CASE("approvals_fragment_routes: a denied caller never reads the store",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    const auto planted = plant_three(*mgr);

    Harness h;
    h.approval_manager = mgr.get();
    h.perm_allow = false;
    h.wire();

    auto res = h.sink.Get("/fragments/approvals?view=page&status=");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("data-denied=\"true\"") != std::string::npos);
    CHECK(res->body.find(planted.pending) == std::string::npos);
    CHECK(res->body.find("submitter1") == std::string::npos);
    CHECK(h.perm_calls.size() == 1);
}

TEST_CASE("approvals_fragment_routes: the page view defaults to pending and an empty "
          "status means every status",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    const auto planted = plant_three(*mgr);

    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "reviewer9";
    h.wire();

    // Absent status on the page view: pending only.
    auto dflt = h.sink.Get("/fragments/approvals?view=page");
    REQUIRE(dflt);
    CHECK(dflt->body.find("class=\"ops-list\"") != std::string::npos);
    CHECK(dflt->body.find(row_marker(planted.pending)) != std::string::npos);
    CHECK(dflt->body.find(row_marker(planted.approved)) == std::string::npos);
    CHECK(dflt->body.find(row_marker(planted.rejected)) == std::string::npos);
    CHECK(dflt->body.find("data-count=\"1\"") != std::string::npos);

    // Present-but-empty status: all three.
    auto all = h.sink.Get("/fragments/approvals?view=page&status=");
    REQUIRE(all);
    CHECK(all->body.find(row_marker(planted.pending)) != std::string::npos);
    CHECK(all->body.find(row_marker(planted.approved)) != std::string::npos);
    CHECK(all->body.find(row_marker(planted.rejected)) != std::string::npos);
    CHECK(all->body.find("data-count=\"3\"") != std::string::npos);

    // An explicit status returns exactly that status, and names the reviewer + comment.
    auto approved = h.sink.Get("/fragments/approvals?view=page&status=approved");
    REQUIRE(approved);
    CHECK(approved->body.find(row_marker(planted.approved)) != std::string::npos);
    CHECK(approved->body.find(row_marker(planted.pending)) == std::string::npos);
    CHECK(approved->body.find(row_marker(planted.rejected)) == std::string::npos);
    CHECK(approved->body.find("data-rev-by=\"reviewer1\"") != std::string::npos);
    CHECK(approved->body.find("data-comment=\"looks fine\"") != std::string::npos);

    // The tab view is unchanged by the filter work: no status param = every status.
    auto tab = h.sink.Get("/fragments/approvals");
    REQUIRE(tab);
    CHECK(tab->body.find("class=\"ops-list\"") == std::string::npos);
    CHECK(tab->body.find("submitter1") != std::string::npos);
    CHECK(tab->body.find("submitter2") != std::string::npos);
    CHECK(tab->body.find("submitter3") != std::string::npos);
}

TEST_CASE("approvals_fragment_routes: an unknown filter answers the same bytes with or "
          "without a store",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    plant_three(*mgr);

    Harness with_store;
    with_store.approval_manager = mgr.get();
    with_store.wire();
    Harness without_store;
    without_store.wire();

    auto a = with_store.sink.Get("/fragments/approvals?view=page&status=bogus");
    auto b = without_store.sink.Get("/fragments/approvals?view=page&status=bogus");
    REQUIRE(a);
    REQUIRE(b);
    CHECK(a->status == 200);
    CHECK(a->body == b->body);
    CHECK(a->body.find("data-invalid=\"status\"") != std::string::npos);
}

TEST_CASE("approvals_fragment_routes: the page view marks the viewer's own request and the "
          "MCP prefix",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    auto own = mgr->submit("def-own", "viewer1", "group:x", "", ApprovalOrigin::kInstruction);
    auto mcp = mgr->submit("mcp.quarantine_device", "svc-agent", "{\"agent_id\":\"a1\"}", "",
                           ApprovalOrigin::kMcp);
    REQUIRE(own.has_value());
    REQUIRE(mcp.has_value());

    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "viewer1";
    h.wire();

    auto res = h.sink.Get("/fragments/approvals?view=page");
    REQUIRE(res);
    const auto& body = res->body;
    const auto own_at = body.find(row_marker(*own));
    const auto mcp_at = body.find(row_marker(*mcp));
    REQUIRE(own_at != std::string::npos);
    REQUIRE(mcp_at != std::string::npos);
    // Each row's own <tr ...> carries its flags: slice each row out.
    auto row_of = [&](std::size_t at) {
        const auto end = body.find("</tr>", at);
        return body.substr(at, end - at);
    };
    const auto own_row = row_of(own_at);
    const auto mcp_row = row_of(mcp_at);
    CHECK(own_row.find("data-mine=\"1\"") != std::string::npos);
    CHECK(own_row.find("data-mcp=\"0\"") != std::string::npos);
    CHECK(own_row.find("<span class=\"tag\">You</span>") != std::string::npos);
    CHECK(mcp_row.find("data-mine=\"0\"") != std::string::npos);
    CHECK(mcp_row.find("data-mcp=\"1\"") != std::string::npos);
    CHECK(mcp_row.find("<span class=\"tag\">MCP</span>") != std::string::npos);
    CHECK(mcp_row.find("data-name=\"quarantine_device\"") != std::string::npos);
    CHECK(mcp_row.find("<span class=\"tag\">You</span>") == std::string::npos);
}

TEST_CASE("approvals_fragment_routes: the page view names a request after its instruction "
          "and falls back to the id",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    YUZU_REQUIRE_PG_DB_TPL(db, approvals_frag_instr_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    InstructionStore instr{pool};
    REQUIRE(instr.is_open());
    instr.set_require_signed_definitions(false);

    InstructionDefinition def;
    def.name = "Set Service Start Mode";
    def.version = "1.0";
    def.plugin = "system_info";
    def.action = "query";
    def.type = "question";
    def.description = "page-name fixture";
    def.enabled = true;
    def.platforms = "windows,linux,darwin";
    def.approval_mode = "auto";
    auto def_id = instr.create_definition(def);
    REQUIRE(def_id.has_value());

    auto named = mgr->submit(*def_id, "submitter1", "group:n", "", ApprovalOrigin::kInstruction);
    auto unnamed = mgr->submit("def-no-such", "submitter1", "group:u", "",
                               ApprovalOrigin::kInstruction);
    REQUIRE(named.has_value());
    REQUIRE(unnamed.has_value());

    Harness wired;
    wired.approval_manager = mgr.get();
    wired.instruction_store = &instr;
    wired.wire();
    auto res = wired.sink.Get("/fragments/approvals?view=page");
    REQUIRE(res);
    CHECK(res->body.find("data-name=\"Set Service Start Mode\"") != std::string::npos);
    CHECK(res->body.find("data-name=\"def-no-such\"") != std::string::npos);

    // No instruction store wired: every name is the id.
    Harness bare;
    bare.approval_manager = mgr.get();
    bare.wire();
    auto ids = bare.sink.Get("/fragments/approvals?view=page");
    REQUIRE(ids);
    CHECK(ids->body.find("Set Service Start Mode") == std::string::npos);
    CHECK(ids->body.find("data-name=\"" + *def_id + "\"") != std::string::npos);
}

TEST_CASE("approvals_fragment_routes: the page view flags a truncated list only past the cap",
          "[pg][server][routes][approvals_fragment_routes]") {
    SECTION("exactly 100 pending rows are not truncated") {
        yuzu::test::ApprovalManagerPg mgr;
        yuzu::test::seed_pending(mgr.pool(), "cap-", 100, /*age_seconds=*/60);
        Harness h;
        h.approval_manager = mgr.get();
        h.wire();
        auto res = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(res);
        CHECK(count_of(res->body, "<tr class=\"row\"") == 100);
        CHECK(res->body.find("data-truncated=\"0\"") != std::string::npos);
        CHECK(res->body.find("data-pending=\"100\"") != std::string::npos);
        CHECK(res->body.find("Older requests are not listed") == std::string::npos);
    }
    SECTION("101 pending rows show 100, a lower-bound pending count and the foot note") {
        yuzu::test::ApprovalManagerPg mgr;
        yuzu::test::seed_pending(mgr.pool(), "cap-", 101, /*age_seconds=*/60);
        Harness h;
        h.approval_manager = mgr.get();
        h.wire();
        auto res = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(res);
        CHECK(count_of(res->body, "<tr class=\"row\"") == 100);
        CHECK(res->body.find("data-truncated=\"1\"") != std::string::npos);
        CHECK(res->body.find("data-pending=\"100+\"") != std::string::npos);
        CHECK(res->body.find("Showing the 100 most recent. Older requests are not listed.") !=
              std::string::npos);
    }
}

TEST_CASE("approvals_fragment_routes: a degraded read is a note and never an empty queue",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    {
        // Drop the table out from under an OPEN store so the next read genuinely fails.
        auto lease = mgr.pool().acquire();
        REQUIRE(lease);
        yuzu::server::pg::PgResult dropped = yuzu::server::pg::exec_params(
            lease.get(), "DROP TABLE approval_manager.approvals", std::vector<std::string>{});
        REQUIRE(dropped.status() == PGRES_COMMAND_OK);
    }
    Harness h;
    h.approval_manager = mgr.get();
    h.wire();
    for (const char* path : {"/fragments/approvals", "/fragments/approvals?view=page",
                             "/fragments/approvals?view=page&status="}) {
        INFO(path);
        auto res = h.sink.Get(path);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("data-degraded=\"store\"") != std::string::npos);
        CHECK(res->body.find("This is not an empty queue.") != std::string::npos);
        CHECK(res->body.find("No approval requests") == std::string::npos);
        CHECK(res->body.find("Nothing is waiting") == std::string::npos);
    }
}

TEST_CASE("approvals_fragment_routes: the page view carries the comment once; clips the scope "
          "and escapes every field",
          "[pg][server][routes][approvals_fragment_routes]") {
    yuzu::test::ApprovalManagerPg mgr;
    const std::string big_scope(yuzu::server::operate_pages::kScopeAttrBytes + 5000, 'S');
    const std::string evil = "<img src=x onerror=1>";
    auto big = mgr->submit("def-big", "submitter1", big_scope, "", ApprovalOrigin::kInstruction);
    auto xss = mgr->submit(evil, evil, evil, "", ApprovalOrigin::kInstruction);
    REQUIRE(big.has_value());
    REQUIRE(xss.has_value());
    const std::string big_comment(kMaxReviewCommentBytes, 'C'); // the cap
    REQUIRE(mgr->reject(*xss, "reviewer1", big_comment).has_value());

    Harness h;
    h.approval_manager = mgr.get();
    h.wire();
    auto res = h.sink.Get("/fragments/approvals?view=page&status=");
    REQUIRE(res);
    // The comment appears in full once (the data attribute); the scope is clipped to
    // kScopeAttrBytes there and shorter in the cell.
    CHECK(count_of(res->body, big_scope) == 0);
    CHECK(count_of(res->body, std::string(yuzu::server::operate_pages::kScopeAttrBytes, 'S')) == 1);
    CHECK(count_of(res->body, big_comment) == 1);
    CHECK(res->body.find(std::string(120, 'S') + "\xE2\x80\xA6") != std::string::npos);
    // Escaped on every sink; the raw tag never appears.
    CHECK(res->body.find("&lt;img src=x onerror=1&gt;") != std::string::npos);
    CHECK(res->body.find("<img") == std::string::npos);
}

// D3: a scope clipped to kScopeAttrBytes cannot be read in full on the tab or the page, so Approve
// is withheld there with a notice carrying the true size and the way to read it; Reject stays. A
// scope at the bound (a 16 KiB bound ticket included) is shown whole with Approve offered. Turns
// red if the tab's Approve guard drops scope_is_clipped, or if the clip returns to 4096.
TEST_CASE("approvals_fragment_routes: a clipped scope withholds Approve and says why; a scope at "
          "the bound does not",
          "[pg][server][routes][approvals_fragment_routes]") {
    using yuzu::server::operate_pages::kScopeAttrBytes;
    yuzu::test::ApprovalManagerPg mgr;
    // A full-size bound ticket (16 KiB) must never be clipped, whatever the clip is tuned to.
    const std::string at_bound(
        std::max<std::size_t>(kScopeAttrBytes, yuzu::server::kMaxRequestJsonBytes), 'A');
    const std::string over(kScopeAttrBytes + 1, 'O');
    const std::string huge(4u * 1024 * 1024, 'H');
    REQUIRE(mgr->submit("def-at", "submitter1", at_bound, "", ApprovalOrigin::kInstruction)
                .has_value());

    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "reviewer1";
    h.wire();

    SECTION("at the bound: whole scope, Approve offered, no notice") {
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(count_of(tab->body, at_bound) == 1);
        CHECK(tab->body.find("/approve\"") != std::string::npos);
        CHECK(tab->body.find("Scope clipped") == std::string::npos);
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-scope-clipped") == std::string::npos);
    }
    SECTION("a 16 KiB bound-size scope: whole, Approve offered") {
        const std::string bound(yuzu::server::kMaxRequestJsonBytes, 'B');
        REQUIRE(mgr->submit("def-bound", "submitter4", bound, "", ApprovalOrigin::kInstruction)
                    .has_value());
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(count_of(tab->body, bound) >= 1);
        CHECK(tab->body.find("Scope clipped") == std::string::npos);
    }
    SECTION("one byte over: notice with the true size, no Approve, Reject kept (tab and page)") {
        REQUIRE(mgr->submit("def-over", "submitter2", over, "", ApprovalOrigin::kInstruction)
                    .has_value());
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("Scope clipped: it is " + std::to_string(over.size()) + " bytes") !=
              std::string::npos);
        // The at-bound row still has its Approve; the over row has exactly one fewer Approve.
        CHECK(count_of(tab->body, "/approve\"") == 1);
        CHECK(count_of(tab->body, "/reject\"") == 2);
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find(" data-scope-clipped=\"" + std::to_string(over.size()) + "\"") !=
              std::string::npos);
    }
    SECTION("a clip that falls inside a multi-byte character backs off to the boundary (tab)") {
        // The legacy tab clips with truncate_utf8, as the page does: a two-byte character
        // straddling the bound is dropped whole, never half kept (invalid UTF-8 in the markup).
        const std::string straddle =
            std::string(kScopeAttrBytes - 1, 'a') + "\xC3\xA9" + std::string(50, 'b');
        REQUIRE(mgr->submit("def-utf", "submitter5", straddle, "", ApprovalOrigin::kInstruction)
                    .has_value());
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find(std::string(kScopeAttrBytes - 1, 'a') + "\xE2\x80\xA6") !=
              std::string::npos);
        CHECK(tab->body.find("\xC3<") == std::string::npos); // no lone lead byte before markup
        CHECK(tab->body.find("Scope clipped") != std::string::npos);
    }
    SECTION("a 4 MiB scope: the page and the tab stay bounded") {
        REQUIRE(mgr->submit("def-huge", "submitter3", huge, "", ApprovalOrigin::kInstruction)
                    .has_value());
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.size() < 128 * 1024);
        CHECK(page->body.find(" data-scope-clipped=\"4194304\"") != std::string::npos);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.size() < 128 * 1024);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Wiring tripwire.
// ═══════════════════════════════════════════════════════════════════════════

TEST_CASE("approvals_fragment_routes: wiring -- server.cpp still calls "
          "register_approvals_fragment_routes",
          "[server][routes][approvals_fragment_routes]") {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / "server.cpp");
    REQUIRE(in.is_open());
    std::string src{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    CHECK(src.find("register_approvals_fragment_routes(") != std::string::npos);
    // Both render-only probes are bound (an unbound one silently hides the controls).
    CHECK(src.find(".probe_perm_fn =") != std::string::npos);
    CHECK(src.find("wf_deps.probe_perm_fn = ") != std::string::npos);
    // The read tier (#4654) is the ONE shared closure, never a second probe lambda: the fragment's
    // Deps names `approval_tier_fn`, and the tier probe (Approval:Approve) is called from one place
    // in server.cpp. The only other caller is the owner-admission closure (Approval:Read, R8),
    // which the fragments do not use (they stay on their own gate).
    const auto reg = src.find("register_approvals_fragment_routes(");
    REQUIRE(reg != std::string::npos);
    const auto block_end = src.find("instruction_store = instruction_store_.get()", reg);
    REQUIRE(block_end != std::string::npos);
    CHECK(src.substr(reg, block_end - reg).find(".tier_fn = approval_tier_fn") !=
          std::string::npos);
    std::size_t probes = 0;
    for (auto at = src.find("probe_permission_for_read_tier("); at != std::string::npos;
         at = src.find("probe_permission_for_read_tier(", at + 1))
        ++probes;
    CHECK(probes == 2); // the tier closure and the owner-admission closure, nothing else
    std::size_t approve_probes = 0;
    for (auto at = src.find("probe_permission_for_read_tier(req, \"Approval\", \"Approve\")");
         at != std::string::npos;
         at = src.find("probe_permission_for_read_tier(req, \"Approval\", \"Approve\")", at + 1))
        ++approve_probes;
    CHECK(approve_probes == 1);
    CHECK(src.substr(reg, block_end - reg).find("approval_read_probe_fn") == std::string::npos);
}

// ── Bound tickets (#6062) ────────────────────────────────────────────────

TEST_CASE("approvals_fragment_routes: a bound ticket renders its frozen request, escaped, in both "
          "views; the raw JSON is never emitted",
          "[pg][server][routes][approvals_fragment_routes][bound]") {
    yuzu::test::ApprovalManagerPg mgr;
    BoundRequest br{R"({"definition":{"name":"Block <b>RDP</b>","hash":"abc123"},)"
                    R"("params":{"port":3389},"targets":["host-1"]})",
                    {}};
    auto id = mgr->submit_bound("guardian.deploy.r1", "submitter1", "",
                                ApprovalOrigin::kGuardianDeploy, br);
    REQUIRE(id.has_value());

    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "reviewer1";
    h.wire();

    for (const char* url : {"/fragments/approvals?view=page", "/fragments/approvals"}) {
        auto res = h.sink.Get(url);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("Definition: Block &lt;b&gt;RDP&lt;/b&gt;\nHash: abc123") !=
              std::string::npos);
        CHECK(res->body.find("port: 3389") != std::string::npos);
        CHECK(res->body.find("<b>RDP") == std::string::npos);
        CHECK(res->body.find("{\"definition\"") == std::string::npos);
        CHECK(res->body.find("{&quot;definition") == std::string::npos);
    }
}

TEST_CASE("approvals_fragment_routes: a viewer in excluded_roots is not offered Approve, but is offered Reject",
          "[pg][server][routes][approvals_fragment_routes][bound]") {
    yuzu::test::ApprovalManagerPg mgr;
    BoundRequest br{R"({"definition":{"name":"n","hash":"h"},"targets":["t"],"params":{}})",
                    {"designer1"}};
    REQUIRE(mgr->submit_bound("guardian.deploy.r1", "submitter1", "",
                              ApprovalOrigin::kGuardianDeploy, br)
                .has_value());

    SECTION("the excluded viewer: page row flagged and still decidable (Reject), tab hint + Reject only") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "designer1";
        h.wire();
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-excluded=\"1\"") != std::string::npos);
        // The store lets an excluded root reject, so the page must offer the decision
        // container (the controller hides only Approve for this row).
        CHECK(page->body.find("data-can-decide=\"1\"") != std::string::npos);
        CHECK(h.probe_calls.size() == 1);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("You are excluded from approving this request") != std::string::npos);
        CHECK(tab->body.find("You can still reject it") != std::string::npos);
        CHECK(tab->body.find("btn-primary") == std::string::npos);            // no Approve
        CHECK(tab->body.find("/approve\"") == std::string::npos);
        CHECK(tab->body.find("/reject\"") != std::string::npos);              // Reject offered
    }
    SECTION("an excluded viewer without the Approve permission gets neither the hint nor a button") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "designer1";
        h.probe_allow = false;
        h.wire();
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-can-decide=\"0\"") != std::string::npos);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("btn-danger") == std::string::npos);
        CHECK(tab->body.find("You can still reject it") == std::string::npos);
    }
    SECTION("any other reviewer is offered it as usual") {
        Harness h;
        h.approval_manager = mgr.get();
        h.auth_username = "reviewer1";
        h.wire();
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-excluded=\"0\"") != std::string::npos);
        CHECK(page->body.find("data-can-decide=\"1\"") != std::string::npos);
    }
}

namespace {

// Force a stored request onto a bound ticket by direct SQL (a corrupt or hostile row).
void poison_request(yuzu::test::ApprovalManagerPg& mgr, const std::string& id,
                    const std::string& request_json) {
    auto lease = mgr.pool().acquire();
    REQUIRE(lease);
    REQUIRE(pg::exec_params(lease.get(),
                            "UPDATE approval_manager.approvals SET request_json = $1 WHERE id = $2",
                            std::vector<std::string>{request_json, id})
                .status() == PGRES_COMMAND_OK);
}

std::string deep_array_request(std::size_t depth) {
    return std::string(R"({"k":)") + std::string(depth, '[') + std::string(depth, ']') + "}";
}

} // namespace

TEST_CASE("approvals_fragment_routes: an unreadable stored request never crashes the page and "
          "never offers Approve; Reject stays",
          "[pg][server][routes][approvals_fragment_routes][bound]") {
    yuzu::test::ApprovalManagerPg mgr;
    BoundRequest br{R"({"definition":{"name":"n","hash":"h"},"targets":["t"],"params":{}})", {}};
    auto id = mgr->submit_bound("guardian.deploy.r1", "submitter1", "",
                                ApprovalOrigin::kGuardianDeploy, br);
    REQUIRE(id.has_value());

    const std::string notice = "The stored request could not be read. Do not approve this request.";
    const std::vector<std::pair<const char*, std::string>> poisons = {
        {"not json", "not json"},
        {"not an object", "[1,2]"},
        // The stored cap is 16 KiB; this is an 8192-deep array, the shape that would recurse
        // deepest in a serializer. It checks the page answers 200 with the notice and no
        // Approve; it does NOT observe the stack property itself (an 8 MB test stack survives
        // it either way), so it is not evidence for the lexical pre-scan.
        {"8192-deep array", std::string(8192, '[') + std::string(8192, ']')},
        {"depth 17 object chain", deep_array_request(17)},
        {"oversized", std::string(R"({"k":")") + std::string(kMaxRequestJsonBytes, 'a') + "\"}"},
    };
    for (const auto& [name, json] : poisons) {
        DYNAMIC_SECTION(name) {
            poison_request(mgr, *id, json);
            Harness h;
            h.approval_manager = mgr.get();
            h.auth_username = "reviewer1";
            h.wire();

            auto page = h.sink.Get("/fragments/approvals?view=page");
            REQUIRE(page);
            CHECK(page->status == 200);
            CHECK(page->body.find("data-unreadable=\"1\"") != std::string::npos);
            CHECK(page->body.find(notice) != std::string::npos);
            // The row is still listed (it is the way to find and reject it).
            CHECK(page->body.find(std::string("data-id=\"") + *id + "\"") != std::string::npos);

            auto tab = h.sink.Get("/fragments/approvals");
            REQUIRE(tab);
            CHECK(tab->status == 200);
            CHECK(tab->body.find(notice) != std::string::npos);
            CHECK(tab->body.find("btn-primary") == std::string::npos);  // no Approve
            CHECK(tab->body.find("/reject\"") != std::string::npos);    // Reject stays
        }
    }
}

TEST_CASE("approvals_fragment_routes: a readable bound request carries no unreadable marker and "
          "keeps both buttons",
          "[pg][server][routes][approvals_fragment_routes][bound]") {
    yuzu::test::ApprovalManagerPg mgr;
    BoundRequest br{R"({"definition":{"name":"n","hash":"h"},"targets":["t"],"params":{}})", {}};
    REQUIRE(mgr->submit_bound("guardian.deploy.r1", "submitter1", "",
                              ApprovalOrigin::kGuardianDeploy, br)
                .has_value());
    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "reviewer1";
    h.wire();
    auto page = h.sink.Get("/fragments/approvals?view=page");
    REQUIRE(page);
    CHECK(page->body.find("data-unreadable") == std::string::npos);
    auto tab = h.sink.Get("/fragments/approvals");
    REQUIRE(tab);
    CHECK(tab->body.find("btn-primary") != std::string::npos);
    CHECK(tab->body.find("/reject\"") != std::string::npos);
}

TEST_CASE("approvals_fragment_routes: the unreadable-request warning is throttled per ticket, "
          "never repeated per render, and carries only the 8-char id prefix",
          "[pg][server][routes][approvals_fragment_routes][bound]") {
    yuzu::test::ApprovalManagerPg mgr;
    auto id =
        mgr->submit_bound("guardian.deploy.r1", "submitter1", "", ApprovalOrigin::kGuardianDeploy,
                          BoundRequest{R"({"definition":{"name":"n","hash":"h"}})", {}});
    REQUIRE(id.has_value());
    poison_request(mgr, *id, "not json");

    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "reviewer1";
    h.wire();

    std::string logs;
    {
        yuzu::test::LogCapture cap(spdlog::level::warn);
        // Page and tab, several renders, every status filter: ONE warning in total.
        for (int i = 0; i < 3; ++i) {
            REQUIRE(h.sink.Get("/fragments/approvals?view=page&status="));
            REQUIRE(h.sink.Get("/fragments/approvals"));
        }
        cap.stop();
        logs = cap.text();
    }
    const std::string needle = "ticket " + id->substr(0, 8) + "...";
    CHECK(count_of(logs, needle) == 1);
    CHECK(logs.find(*id) == std::string::npos); // the full id is a bearer capability
    CHECK(logs.find("not json") == std::string::npos); // no request contents
}

TEST_CASE("approvals_fragment_routes: Approve is withheld exactly when the store would refuse the stored "
          "state: unreadable roots (no 'excluded' hint) and a digest that no longer matches",
          "[pg][server][routes][approvals_fragment_routes][bound]") {
    yuzu::test::ApprovalManagerPg mgr;
    auto id =
        mgr->submit_bound("guardian.deploy.r1", "submitter1", "", ApprovalOrigin::kGuardianDeploy,
                          BoundRequest{R"({"definition":{"name":"n","hash":"h"}})", {"designer1"}});
    REQUIRE(id.has_value());

    const auto set_column = [&](const char* column, const std::string& value) {
        auto lease = mgr.pool().acquire();
        REQUIRE(lease);
        REQUIRE(pg::exec_params(lease.get(),
                                (std::string("UPDATE approval_manager.approvals SET ") + column +
                                 " = $1 WHERE id = $2")
                                    .c_str(),
                                std::vector<std::string>{value, *id})
                    .status() == PGRES_COMMAND_OK);
    };
    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "reviewer1";
    h.wire();

    SECTION("unreadable excluded roots: not 'excluded', but not approvable either") {
        set_column("excluded_roots", "not json");
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-excluded=\"0\"") != std::string::npos);
        CHECK(page->body.find("data-unreadable=\"1\"") != std::string::npos);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("You are excluded") == std::string::npos); // wrong cause text
        CHECK(tab->body.find("btn-primary") == std::string::npos);      // no Approve
        CHECK(tab->body.find("/reject\"") != std::string::npos);        // Reject stays
        // ...and the store agrees.
        auto r = mgr->approve(*id, "reviewer1", "");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == kExcludedRootsUnreadableMessage);
    }
    SECTION("a readable request whose digest no longer matches") {
        set_column("request_digest", std::string(64, '0'));
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-unreadable=\"1\"") != std::string::npos);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("btn-primary") == std::string::npos);
        CHECK(tab->body.find("/reject\"") != std::string::npos);
        auto r = mgr->approve(*id, "reviewer1", "");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == kBoundRequestUnreadableMessage);
    }
    SECTION("a request cleared while its digest stays") {
        set_column("request_json", "");
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("btn-primary") == std::string::npos);
        auto r = mgr->approve(*id, "reviewer1", "");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == kBoundRequestUnreadableMessage);
    }
}

// ── Read tier (#4654) ────────────────────────────────────────────────────

namespace {

constexpr const char* kTierRequest =
    R"({"definition":{"name":"SecretDefName","hash":"hashvalue1"},)"
    R"("params":{"flag":"SecretParamValue"},"targets":["SecretHost-1","SecretHost-2"]})";

/// One bound pending ticket from `submitter1` carrying a populated request, scope and (after the
/// decision-free state) a comment, so that every withheld field has text to search for.
struct TierFixture {
    yuzu::test::ApprovalManagerPg mgr;
    std::string id;
    TierFixture() {
        BoundRequest br{kTierRequest, {"excludedroot1"}};
        auto r = mgr->submit_bound("guardian.deploy.r1", "submitter1", "SecretScopeExpr",
                                   ApprovalOrigin::kGuardianDeploy, br);
        REQUIRE(r.has_value());
        id = *r;
    }
};

void check_no_withheld_text(const std::string& body) {
    for (const char* needle : {"SecretDefName", "SecretParamValue", "SecretHost-1", "SecretHost-2",
                               "SecretScopeExpr", "SecretComment", "excludedroot1", "hashvalue1",
                               "data-request", "data-scope", "data-comment"})
        CHECK(body.find(needle) == std::string::npos);
}

} // namespace

TEST_CASE("read tier: /fragments/approvals?view=page withholds a "
          "populated request from a principal outside the tier",
          "[pg][server][routes][approvals_fragment_routes][read_tier]") {
    TierFixture f;
    Harness h;
    h.approval_manager = f.mgr.get();
    h.auth_username = "outsider1";
    h.tier_answer = TierAuthority::kApproveDenied;
    h.wire();
    auto res = h.sink.Get("/fragments/approvals?view=page");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find(f.id) != std::string::npos); // the row is listed
    CHECK(res->body.find("data-redacted=\"1\"") != std::string::npos);
    CHECK(res->body.find("(redacted - confined view)") != std::string::npos);
    check_no_withheld_text(res->body);
    // Kept: the digest (it names no content), submitter, status, mine, mcp.
    CHECK(res->body.find(" data-by=\"submitter1\"") != std::string::npos);
    CHECK(res->body.find(" data-status=\"pending\"") != std::string::npos);
    CHECK(res->body.find(" data-mine=\"0\"") != std::string::npos);
    CHECK(res->body.find(" data-mcp=\"0\"") != std::string::npos);
    CHECK(res->body.find(" data-digest=\"") != std::string::npos);
    CHECK(res->body.find("<span class=\"tag\">Bound</span>") != std::string::npos);
    // The JSON reduced row's target_count (two frozen targets), without naming them.
    CHECK(res->body.find(" data-targets=\"2\"") != std::string::npos);
    CHECK(res->body.find("<span class=\"tag\">2 targets</span>") != std::string::npos);
}

TEST_CASE("read tier: /fragments/approvals withholds a populated "
          "request from a principal outside the tier",
          "[pg][server][routes][approvals_fragment_routes][read_tier]") {
    TierFixture f;
    Harness h;
    h.approval_manager = f.mgr.get();
    h.auth_username = "outsider1";
    h.tier_answer = TierAuthority::kApproveDenied;
    h.wire();
    auto res = h.sink.Get("/fragments/approvals");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find(f.id.substr(0, 12)) != std::string::npos);
    CHECK(res->body.find("data-redacted=\"1\"") != std::string::npos);
    CHECK(res->body.find("(redacted - confined view)") != std::string::npos);
    check_no_withheld_text(res->body);
    CHECK(res->body.find("<details>") == std::string::npos);
    // What the JSON reduced row keeps of a bound ticket: definition id, digest, target count.
    CHECK(res->body.find("Bound request. Definition <code>guardian.deploy.r1</code>. 2 targets. "
                         "Digest <code>") != std::string::npos);
    const auto stored = f.mgr->get(f.id);
    REQUIRE(stored.has_value());
    REQUIRE_FALSE(stored->request_digest.empty());
    CHECK(res->body.find("Digest <code>" + stored->request_digest + "</code>") !=
          std::string::npos);
    // A reduced row offers no decision control even if the render hint says the viewer may decide.
    CHECK(res->body.find("hx-post=\"/api/approvals/") == std::string::npos);
}

TEST_CASE("read tier: an approver and the submitter see full rows, "
          "identical to the pre-tier output",
          "[pg][server][routes][approvals_fragment_routes][read_tier]") {
    TierFixture f;
    for (const char* url : {"/fragments/approvals?view=page", "/fragments/approvals"}) {
        SECTION(std::string("approver, ") + url) {
            Harness h;
            h.approval_manager = f.mgr.get();
            h.auth_username = "reviewer1";
            h.tier_answer = TierAuthority::kApproveAllowed;
            h.wire();
            auto res = h.sink.Get(url);
            REQUIRE(res);
            CHECK(res->body.find("SecretScopeExpr") != std::string::npos);
            CHECK(res->body.find("SecretHost-1") != std::string::npos);
            CHECK(res->body.find("data-redacted") == std::string::npos);
            CHECK(res->body.find("(redacted - confined view)") == std::string::npos);
        }
        SECTION(std::string("submitter without Approve, ") + url) {
            Harness h;
            h.approval_manager = f.mgr.get();
            h.auth_username = "submitter1";
            h.tier_answer = TierAuthority::kApproveDenied;
            h.wire();
            auto res = h.sink.Get(url);
            REQUIRE(res);
            CHECK(res->body.find("SecretScopeExpr") != std::string::npos);
            CHECK(res->body.find("SecretHost-1") != std::string::npos);
            CHECK(res->body.find("data-redacted") == std::string::npos);
        }
    }
}

TEST_CASE("read tier: a history-only list is tiered per row, "
          "outside the pending path",
          "[pg][server][routes][approvals_fragment_routes][read_tier]") {
    yuzu::test::ApprovalManagerPg mgr;
    auto theirs = mgr->submit("def-h1", "submitter1", "SecretScopeTheirs", "",
                              ApprovalOrigin::kInstruction);
    auto mine = mgr->submit("def-h2", "outsider1", "SecretScopeMine", "",
                            ApprovalOrigin::kInstruction);
    REQUIRE(theirs.has_value());
    REQUIRE(mine.has_value());
    REQUIRE(mgr->approve(*theirs, "reviewer9", "SecretComment").has_value());
    REQUIRE(mgr->reject(*mine, "reviewer9", "SecretComment2").has_value());

    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "outsider1";
    h.tier_answer = TierAuthority::kApproveDenied;
    h.wire();
    auto res = h.sink.Get("/fragments/approvals?view=page&status=");
    REQUIRE(res);
    // The other person's decided row is reduced; the viewer's own row is full.
    CHECK(res->body.find("SecretScopeTheirs") == std::string::npos);
    CHECK(res->body.find("SecretComment\"") == std::string::npos);
    CHECK(res->body.find("SecretScopeMine") != std::string::npos);
    CHECK(res->body.find("SecretComment2") != std::string::npos);
    CHECK(count_of(res->body, "data-redacted=\"1\"") == 1);
    // No pending row, so the can-decide probe never ran; the tier was still resolved once.
    CHECK(h.probe_calls.empty());
    CHECK(h.tier_calls == 1);
}

TEST_CASE("read tier: an unwired or unavailable tier probe renders the "
          "degraded note and no rows, in both views",
          "[pg][server][routes][approvals_fragment_routes][read_tier]") {
    TierFixture f;
    for (const char* url : {"/fragments/approvals?view=page", "/fragments/approvals"}) {
        SECTION(std::string("unwired, ") + url) {
            Harness h;
            h.approval_manager = f.mgr.get();
            h.tier_wired = false;
            h.wire();
            auto res = h.sink.Get(url);
            REQUIRE(res);
            CHECK(res->status == 200);
            // Its own note: the store read succeeded, the reviewer-permission check did not.
            CHECK(res->body ==
                  "<div class=\"empty-state\" data-degraded=\"tier\">" +
                      html_escape(std::string(operate_pages::kApprovalsTierUnavailableNote)) +
                      "</div>");
            CHECK(res->body.find("data-degraded=\"store\"") == std::string::npos);
            CHECK(res->body.find("Approval store unavailable") == std::string::npos);
        }
        SECTION(std::string("unavailable, ") + url) {
            Harness h;
            h.approval_manager = f.mgr.get();
            h.tier_answer = std::nullopt;
            h.wire();
            auto res = h.sink.Get(url);
            REQUIRE(res);
            CHECK(res->status == 200);
            CHECK(res->body.find("data-degraded=\"tier\"") != std::string::npos);
            CHECK(res->body.find("data-degraded=\"store\"") == std::string::npos);
            CHECK(res->body.find("reviewer-permission check could not be completed") !=
                  std::string::npos);
            CHECK(res->body.find(f.id) == std::string::npos);
            CHECK(res->body.find("<tr") == std::string::npos);
            CHECK(res->body.find("No approval requests.") == std::string::npos);
            CHECK(h.tier_calls == 1);
        }
    }
}

TEST_CASE("read tier: the denied note and the no-store note are "
          "unchanged and never reach the tier probe",
          "[server][routes][approvals_fragment_routes][read_tier]") {
    SECTION("denied: a 200 data-denied note, tier never asked") {
        Harness h;
        h.perm_allow = false;
        h.tier_answer = std::nullopt; // would degrade if it were asked
        h.wire();
        auto res = h.sink.Get("/fragments/approvals");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("data-denied=\"true\"") != std::string::npos);
        CHECK(res->body.find("data-degraded") == std::string::npos);
        CHECK(h.tier_calls == 0);
    }
    SECTION("no store: Not available, tier never asked") {
        Harness h;
        h.tier_answer = std::nullopt;
        h.wire();
        auto res = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(res);
        CHECK(res->body == "<div class=\"empty-state\">Not available</div>");
        CHECK(h.tier_calls == 0);
    }
}

TEST_CASE("read tier: the tier probe adds no permission gate call; "
          "three reduced renders make exactly the existing gate and can-decide calls",
          "[pg][server][routes][approvals_fragment_routes][read_tier]") {
    // perm_fn and probe_perm_fn are the closures that write `auth.permission_required` rows on a
    // refusal; the tier closure is separate and, in production, is the non-auditing probe. So the
    // number of denial-capable calls is the pin: one Read gate per render, and the existing
    // can-decide probe only for another person's pending row. The tier adds none.
    TierFixture f;
    Harness h;
    h.approval_manager = f.mgr.get();
    h.auth_username = "outsider1";
    h.tier_answer = TierAuthority::kApproveDenied;
    h.probe_allow = false;
    h.wire();
    for (int i = 0; i < 3; ++i) {
        auto res = h.sink.Get(i == 1 ? "/fragments/approvals" : "/fragments/approvals?view=page");
        REQUIRE(res);
        CHECK(res->status == 200);
    }
    CHECK(h.tier_calls == 3);
    REQUIRE(h.perm_calls.size() == 3);
    for (const auto& c : h.perm_calls)
        CHECK(c == std::pair<std::string, std::string>{"Approval", "Read"});
    REQUIRE(h.probe_calls.size() == 3);
    for (const auto& c : h.probe_calls)
        CHECK(c == std::pair<std::string, std::string>{"Approval", "Approve"});
}

// ── Four-eyes P3: the page follows the person mapping, and withholds on a degraded read ─────────

namespace {
void rename_table(pg::PgPool& pool, const std::string& from, const std::string& to) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto r = pg::exec_params(lease.get(),
                             ("ALTER TABLE account_person_store." + from + " RENAME TO " + to).c_str(),
                             std::vector<std::string>{});
    REQUIRE(r.ok());
}
} // namespace

TEST_CASE("approvals_fragment_routes: the page and the tab follow the person mapping",
          "[pg][server][routes][approvals_fragment_routes][account_person]") {
    yuzu::test::ApprovalManagerPg mgr;
    ScimStore scim{mgr.pool()};
    REQUIRE(scim.is_open());
    AuditStore audit{mgr.pool()};
    REQUIRE(audit.is_open());
    AccountPersonStore people{mgr.pool(), &audit};
    REQUIRE(people.is_open());
    mgr->set_human_root_resolver(&people);
    AuditEvent ev;
    ev.principal = "admin";
    REQUIRE(mgr->submit("def-frag-person", "judy", "ostype = 'linux'", "", ApprovalOrigin::kInstruction)
                .has_value());

    Harness h;
    h.approval_manager = mgr.get();
    h.auth_username = "kim";
    h.wire();

    SECTION("a viewer mapped to the submitter's person is the submitter: no buttons") {
        REQUIRE(people.set_person("judy", "p-shared", ev).has_value());
        REQUIRE(people.set_person("kim", "p-shared", ev).has_value());
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-mine=\"1\"") != std::string::npos);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("You submitted this") != std::string::npos);
        CHECK(tab->body.find("/approve\"") == std::string::npos);
        CHECK(tab->body.find("/reject\"") == std::string::npos);
    }
    SECTION("an unmapped viewer is a different person and is offered both verbs") {
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-mine=\"0\"") != std::string::npos);
        CHECK(page->body.find("data-person-unknown") == std::string::npos);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("/approve\"") != std::string::npos);
        CHECK(tab->body.find("/reject\"") != std::string::npos);
    }
    SECTION("an unreadable mapping withholds BOTH verbs and says why (person_unknown)") {
        rename_table(mgr.pool(), "principal_version", "pv_gone");
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-person-unknown=\"1\"") != std::string::npos);
        CHECK(page->body.find("data-mine=\"0\"") != std::string::npos);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("Your person mapping could not be read") != std::string::npos);
        CHECK(tab->body.find("/approve\"") == std::string::npos);
        CHECK(tab->body.find("/reject\"") == std::string::npos);
        rename_table(mgr.pool(), "pv_gone", "principal_version");
        auto back = h.sink.Get("/fragments/approvals");
        REQUIRE(back);
        CHECK(back->body.find("/approve\"") != std::string::npos);
    }
    SECTION("a submitter whose mapping can never be decided: Approve withheld, Reject kept") {
        const std::string huge = "oidc:" + std::string(3000, 'q') + "#s";
        REQUIRE(mgr->submit("def-frag-undecidable", huge, "ostype = 'linux'", "",
                            ApprovalOrigin::kInstruction)
                    .has_value());
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-approve-hold=\"undecidable\"") != std::string::npos);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("can never be decided") != std::string::npos);
        CHECK(tab->body.find("/reject\"") != std::string::npos);
    }
    SECTION("a viewer whose own account can never be decided is told another reviewer may") {
        h.auth_username = "oidc:" + std::string(3000, 'q') + "#s";
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-approve-hold=\"undecidable_viewer\"") != std::string::npos);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("Another reviewer whose account resolves may approve it") !=
              std::string::npos);
        CHECK(tab->body.find("/approve\"") == std::string::npos);
        CHECK(tab->body.find("/reject\"") != std::string::npos);
    }
    SECTION("an undecidable viewer is promised no other reviewer when the request side cannot "
            "be read") {
        h.auth_username = "oidc:" + std::string(3000, 'q') + "#s";
        rename_table(mgr.pool(), "principal_version", "pv_gone");
        // The submitter's mapping cannot be read, so nothing is known about the request side.
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-approve-hold=\"undecidable_viewer_only\"") !=
              std::string::npos);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("Another reviewer whose account resolves") == std::string::npos);
        CHECK(tab->body.find("so you cannot approve this request") != std::string::npos);
        rename_table(mgr.pool(), "pv_gone", "principal_version");
    }
    SECTION("an undecidable viewer on an unapprovable row is promised no other reviewer") {
        // Every mapping reads: only the broken digest stops another reviewer.
        h.auth_username = "oidc:" + std::string(3000, 'q') + "#s";
        {
            auto lease = mgr.pool().acquire();
            REQUIRE(lease);
            REQUIRE(pg::exec_params(lease.get(),
                                    "UPDATE approval_manager.approvals SET request_digest = 'x'",
                                    std::vector<std::string>{})
                        .status() == PGRES_COMMAND_OK);
        }
        auto page = h.sink.Get("/fragments/approvals?view=page");
        REQUIRE(page);
        CHECK(page->body.find("data-approve-hold=\"undecidable_viewer_only\"") !=
              std::string::npos);
        auto tab = h.sink.Get("/fragments/approvals");
        REQUIRE(tab);
        CHECK(tab->body.find("Another reviewer whose account resolves") == std::string::npos);
        CHECK(tab->body.find("/reject\"") != std::string::npos);
    }
}
