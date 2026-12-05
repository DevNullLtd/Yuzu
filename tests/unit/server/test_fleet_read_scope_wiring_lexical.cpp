/**
 * test_fleet_read_scope_wiring_lexical.cpp -- S3 (#4041): a LEXICAL pin of which gate two routes
 * sit on, and of the one server.cpp statement that supplies the guard page's gate.
 *
 * WHAT THIS IS, AND IS NOT. A source-text scan (the test_hw_ci_detail_wiring_lexical.cpp style),
 * NOT a behavioural test: it reads the comment-stripped source at test run time
 * (YUZU_SERVER_SRC_DIR) and cannot tell that a statement is reachable or that its arguments are
 * right. The behaviour is pinned by test_compliance_legacy_real_gate_authz.cpp and
 * test_guardian_guard_page_real_gate_authz.cpp, over the real gate. This pin exists because a
 * refactor that put either route back on the bare `perm_fn_` would leave every test that fakes
 * `perm_fn` green. It matches identifiers with whitespace removed, so a reformat does not turn it
 * red; a rename of a member or setter does, and the fix is to update the names here.
 *
 * The names assumed for what the change adds: the member `list_read_fn_` and the setter
 * `set_list_read_fn` on GuardianRoutes (design 2.2: "a ListReadFn typedef and member beside
 * perm_fn_, supplied through a setter").
 */

#include "source_scan.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <string>
#include <string_view>

namespace {

using yuzu::test::source_scan::comment_free_source;
using yuzu::test::source_scan::count_occurrences;

std::string squeeze(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char c : text)
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
            out.push_back(c);
    return out;
}

/// The squeezed text from the first occurrence of `marker` (a squeezed `sink.Get(R"(<pattern>)"`)
/// up to the next `sink.Get(` / `sink.Post(` registration. Empty when `marker` is absent.
std::string route_segment(const std::string& flat, std::string_view marker) {
    const std::size_t at = flat.find(marker);
    if (at == std::string::npos)
        return {};
    std::size_t end = flat.size();
    for (const std::string_view next : {std::string_view("sink.Get("), std::string_view("sink.Post(")}) {
        const std::size_t n = flat.find(next, at + marker.size());
        if (n != std::string::npos && n < end)
            end = n;
    }
    return flat.substr(at, end - at);
}

} // namespace

// The legacy per-policy compliance route: the audit-safe floor on the id runs first (before the
// service-scoped denial row, whose detail carries the decoded path), then `deny_service_scoped_`,
// then the fleet-read gate as the sole read gate (never stacked with perm_fn_), and the body is
// built from the confined tally, not from the store's own unfiltered aggregate.
TEST_CASE("legacy /api/compliance/{id} wiring (LEXICAL pin, not behaviour): fleet-read gate, "
          "confined tally, no store aggregate",
          "[compliance][wiring][lexical][s3]") {
    const std::string flat = squeeze(comment_free_source("compliance_routes.cpp"));
    const std::string seg = route_segment(flat, R"X(sink.Get(R"(/api/compliance/([^/]+))")X");
    REQUIRE_FALSE(seg.empty());

    CHECK(count_occurrences(seg, "perm_fn_(") == 0); // sole gate: never stacked
    CHECK(count_occurrences(seg, R"(fleet_read_fn_(req,res,"Policy","Read"))") == 1);
    CHECK(count_occurrences(seg, "deny_service_scoped_(req,res)") == 1);
    const auto deny = seg.find("deny_service_scoped_(req,res)");
    const auto gate = seg.find("fleet_read_fn_(req,res,");
    REQUIRE(deny != std::string::npos);
    REQUIRE(gate != std::string::npos);
    CHECK(deny < gate); // the service-token refusal runs before the gate admits anything
    CHECK(count_occurrences(seg, "detail::refuse_unsafe_policy_id_a4(res,policy_id)") == 1);
    const auto floor = seg.find("detail::refuse_unsafe_policy_id_a4(res,policy_id)");
    REQUIRE(floor != std::string::npos);
    CHECK(floor < deny); // no row of any kind before the id is known to be audit-safe
    CHECK(count_occurrences(seg, "api_->compliance_summary(") == 0);
    CHECK(count_occurrences(seg, "confined_policy_compliance(") == 1);
}

// The guard page route: its read admission is the list-read gate, `deny_service_scoped_` stays in
// front, and the Write and Delete probes that only decide which buttons to draw stay on perm_fn_.
TEST_CASE("guard page wiring (LEXICAL pin, not behaviour): read admission is the list-read gate",
          "[guardian][wiring][lexical][s3]") {
    const std::string flat = squeeze(comment_free_source("guardian_routes.cpp"));
    const std::string seg =
        route_segment(flat, R"X(sink.Get(R"(/fragments/guardian/guard/([A-Za-z0-9._\-]+)/page)")X");
    REQUIRE_FALSE(seg.empty());

    CHECK(count_occurrences(seg, R"(perm_fn_(req,res,"GuaranteedState","Read"))") == 0);
    CHECK(count_occurrences(seg, R"(list_read_fn_(req,res,"GuaranteedState","Read"))") == 1);
    CHECK(count_occurrences(seg, "deny_service_scoped_(req,res)") == 1);
    const auto deny = seg.find("deny_service_scoped_(req,res)");
    const auto gate = seg.find("list_read_fn_(req,res,");
    REQUIRE(deny != std::string::npos);
    REQUIRE(gate != std::string::npos);
    CHECK(deny < gate);
    // Render-only capability probes: still the global check, mutations stay global-only.
    CHECK(count_occurrences(seg, R"(perm_fn_(req,probe,"GuaranteedState","Write"))") == 1);
    CHECK(count_occurrences(seg, R"(perm_fn_(req,probe,"GuaranteedState","Delete"))") == 1);
}

// server.cpp hands the guard page its gate from the SAME list_read_fn closure the REST and MCP
// twins use, once, before register_routes runs.
TEST_CASE("guardian_routes_ wiring (LEXICAL pin, not behaviour): the list-read closure is wired "
          "once, before register_routes",
          "[guardian][wiring][lexical][s3]") {
    const std::string flat = squeeze(comment_free_source("server.cpp"));

    CHECK(count_occurrences(flat, "guardian_routes_->set_list_read_fn(list_read_fn);") == 1);
    const auto made = flat.find("guardian_routes_=std::make_unique<GuardianRoutes>();");
    const auto wired = flat.find("guardian_routes_->set_list_read_fn(list_read_fn);");
    const auto registered = flat.find("guardian_routes_->register_routes(");
    REQUIRE(made != std::string::npos);
    REQUIRE(registered != std::string::npos);
    CHECK(count_occurrences(flat, "guardian_routes_->register_routes(") == 1);
    REQUIRE(wired != std::string::npos);
    CHECK(made < wired);
    CHECK(wired < registered);
}
