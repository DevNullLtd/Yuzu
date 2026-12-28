/**
 * test_compliance_routes.cpp — guardian-confinement-2298 PR3 §3e coverage for
 * the two compliance dashboard fragments (`/fragments/compliance/summary` and
 * `/fragments/compliance/{policy_id}`): both were `auth_fn`-only, no
 * `perm_fn` at all, rendering per-agent compliance rows fleet-wide with no
 * per-target parameter to scope against.
 *
 * ComplianceRoutes had no route-level test coverage before this file — the
 * sink-based `register_routes` overload (mirrors AuthRoutes/WorkflowRoutes,
 * added alongside this test) is what makes that possible without the #438
 * TSan-hostile live-socket pattern.
 */

#include "authz_gates.hpp"
#include "compliance_api.hpp"
#include "compliance_api_local.hpp" // make_local_compliance_api — ADR-0031 WS-A4
#include "compliance_routes.hpp"
#include "pg/pg_pool.hpp"
#include "policy_restricted_verdict.hpp"
#include "policy_store.hpp"
#include "test_route_sink.hpp"

#include "../test_helpers.hpp"
#include "test_policy_fragment_helper.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <expected>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

using namespace yuzu::server;

// The compliance page shell is a raw-string constant in its own TU (compliance_ui.cpp).
extern const char* const kComplianceHtml;

namespace {

struct AuditCall {
    std::string action, result, target_type, target_id, detail;
};

/// A wired seam that answers every read with success and nothing in it: the
/// store is reachable and nothing is defined. Lets a test tell that state from
/// "no seam at all" without Postgres, since what the route tests pin is the
/// degrade decision, not the query.
class EmptyComplianceApi final : public ComplianceApi {
public:
    std::expected<std::vector<PolicyFragment>, PolicyReadError>
    list_fragments(const FragmentQuery&) const override {
        return std::vector<PolicyFragment>{};
    }
    std::expected<std::vector<Policy>, PolicyReadError>
    list_policies(const PolicyQuery&) const override {
        return std::vector<Policy>{};
    }
    std::expected<std::optional<PolicyDetail>, PolicyReadError>
    get_policy(const std::string&) const override {
        return std::optional<PolicyDetail>{};
    }
    std::expected<FleetCompliance, PolicyReadError> fleet_compliance() const override {
        return FleetCompliance{};
    }
    std::expected<ComplianceSummary, PolicyReadError>
    compliance_summary(const std::string&) const override {
        return ComplianceSummary{};
    }
    std::expected<std::vector<PolicyAgentStatus>, PolicyReadError>
    policy_agent_statuses(const std::string&) const override {
        return std::vector<PolicyAgentStatus>{};
    }
    std::expected<std::vector<ComplianceSummary>, PolicyReadError>
    compliance_by_policy() const override {
        return std::vector<ComplianceSummary>{};
    }
};

ComplianceRoutes::ComplianceApiPtr empty_seam() {
    return std::make_shared<EmptyComplianceApi>();
}

struct ComplianceHarness {
    // Declaration order matters (CLAUDE.md TestRouteSink convention): `sink`
    // captures `routes`'s `this` in its registered handlers, so `routes`
    // must outlive `sink` — declare it FIRST so it destructs LAST.
    ComplianceRoutes routes;
    yuzu::server::test::TestRouteSink sink;
    std::vector<AuditCall> audit_calls;
    /// Empty ⇒ an ordinary session; a test sets this to prove the fragment
    /// deny fires independently of any perm_fn grant.
    std::string mock_token_scope_service;
    /// #4034: when false, audit_fn reports a persistence failure (returns
    /// false) so a test can exercise the set-and-proceed Sec-Audit-Failed
    /// header on GET /api/v1/compliance/{id}.
    bool audit_ok{true};

    /// #4034 — a fake `authz::FleetReadGate` gate the harness controls per
    /// test, same shape as test_rest_inventory_software.cpp's `InvHarness`.
    /// `nullopt` (default) ⇒ the gate does not exist (registered with no
    /// fleet_read_fn at all — misconfigured call site, 503); a test that
    /// wants the gate wired sets this via `wire_fleet_read_fn()` before
    /// constructing the harness is not possible (register_routes runs in
    /// the ctor), so this harness always wires a real fake gate and a test
    /// drives its behaviour via `fleet_admitted`/`fleet_scope` below.
    bool fleet_admitted{true};
    std::optional<std::unordered_set<std::string>> fleet_scope; // nullopt = TOP/unfiltered

    /// #4042 — `perm_fn` outcome the test controls, plus the (securable,
    /// operation) pairs it was asked for, so a test can pin WHICH grant a
    /// fragment requires and that a denial stops the render.
    /// Registry snapshot the detail fragment reads for hostname/OS, and how
    /// many times it was read (once per render, never once per row).
    std::string agents_json{"[]"};
    int agents_json_calls{0};
    /// The MCP tier of the token the mock session carries ("" = a cookie session).
    std::string mock_mcp_tier;
    bool perm_admitted{true};
    /// Deny only this operation (e.g. "Write"); empty = deny none.
    std::string perm_deny_op;
    std::vector<std::pair<std::string, std::string>> perm_calls;
    /// Number of times the fleet-read gate was consulted.
    int fleet_read_calls{0};

    /// #4034 follow-up — `policy_store` defaults to nullptr (every
    /// pre-existing test above and the null-store 503 tests below rely on
    /// that), but a test can pass a REAL, live-Postgres-backed PolicyStore
    /// (see `policy_store_tpl` below) to exercise query parsing, pagination,
    /// and the audit fail-closed path end to end — the one thing the
    /// null-store harness can never reach. ADR-0031 WS-A4: routes now
    /// consume the store-free ComplianceApi seam, so a non-null store is
    /// wrapped in `make_local_compliance_api` before registration; a null
    /// store leaves the seam nullptr, matching the pre-seam null-store
    /// degrade path exactly.
    /// `wire_fleet_read = false` registers with NO fleet_read_fn (the
    /// misconfigured call site the detail fragment must 503 on).
    /// `seam` wires a ComplianceApi directly (e.g. `empty_seam()`) when a test
    /// needs a reachable store without Postgres; a non-null `policy_store`
    /// replaces it.
    explicit ComplianceHarness(PolicyStore* policy_store = nullptr, bool wire_fleet_read = true,
                               ComplianceRoutes::ComplianceApiPtr seam = nullptr) {
        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = "tester";
            s.role = auth::Role::admin;
            s.token_scope_service = mock_token_scope_service;
            s.mcp_tier = mock_mcp_tier;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& securable, const std::string& op) -> bool {
            perm_calls.emplace_back(securable, op);
            if (!perm_admitted || (!perm_deny_op.empty() && op == perm_deny_op)) {
                res.status = 403;
                res.set_content(R"({"error":{"message":"permission denied"}})",
                                "application/json");
                return false;
            }
            return true;
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            audit_calls.push_back({action, result, target_type, target_id, detail});
            return audit_ok;
        };
        auto agents_json_fn = [this]() -> std::string {
            ++agents_json_calls;
            return agents_json;
        };
        ComplianceRoutes::FleetReadFn fleet_read_fn =
            [this](const httplib::Request&, httplib::Response& res, const std::string&,
                  const std::string&) -> authz::FleetReadGate {
            ++fleet_read_calls;
            if (!fleet_admitted) {
                res.status = 403;
                res.set_content(R"({"error":{"message":"permission denied"}})",
                                "application/json");
                return {};
            }
            return {true, fleet_scope};
        };

        ComplianceRoutes::ComplianceApiPtr api = std::move(seam);
        if (policy_store)
            api = make_local_compliance_api(*policy_store);

        if (!wire_fleet_read)
            fleet_read_fn = {};
        routes.register_routes(sink, auth_fn, perm_fn, audit_fn, api, agents_json_fn,
                               std::move(fleet_read_fn));
    }
};

// ---- PG fixtures for the live-store tests below ---------------------------
// Same template KEY and byte-identical setup callback as
// test_policy_store.cpp's `policy_store_tpl` — PgTestTemplate explicitly
// supports (and replay-verifies) sharing a name across files that need the
// exact same store set, so this reuses that file's already-built template
// instead of paying a second migration pass.
yuzu::test::PgTestTemplate policy_store_tpl{
    "policystore", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        PolicyStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("policy_store template: failed to migrate");
    }};

const std::string kFragmentYaml = R"(
apiVersion: yuzu.io/v1alpha1
kind: PolicyFragment
displayName: Check Service Running
description: Verify a Windows service is running
spec:
  check:
    instruction: get_service_status
    compliance: "result.status == 'running'"
)";

// Fragment `name` (displayName) is uniqueness-checked pre-insert
// (policy_store.cpp #396) — a test that creates more than one fragment in
// the same (per-test, freshly-cloned) database must give each a distinct
// name, unlike policies, which carry no such constraint.
std::string make_fragment_yaml(const std::string& name) {
    return R"(
apiVersion: yuzu.io/v1alpha1
kind: PolicyFragment
displayName: )" +
           name + R"(
description: Verify a Windows service is running
spec:
  check:
    instruction: get_service_status
    compliance: "result.status == 'running'"
)";
}

std::string make_policy_yaml(const std::string& fragment_id, const std::string& name) {
    return R"(
apiVersion: yuzu.io/v1alpha1
kind: Policy
displayName: )" +
           name + R"(
description: A test policy
fragment: )" +
           fragment_id + R"(
scope: "tags.env == 'production'"
)";
}

} // namespace

TEST_CASE("/fragments/compliance/summary: a service-scoped token is denied",
          "[compliance][security]") {
    ComplianceHarness h;
    h.mock_token_scope_service = "printers";

    auto res = h.sink.Get("/fragments/compliance/summary");
    REQUIRE(res);
    CHECK(res->status == 403);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["message"].get<std::string>().find("service-scoped") != std::string::npos);
    // No permission field: this is a blanket deny with no perm_fn gate — the
    // A4 builder omits the field rather than name a grant that wouldn't help.
    CHECK_FALSE(j["error"].contains("permission"));
    // Header/body correlation-id parity (consistency-auditor, Gate 4): a
    // hand-built id used to land in the body only, never the header.
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
    CHECK(res->get_header_value("X-Correlation-Id") ==
          j["error"]["correlation_id"].get<std::string>());

    bool saw_denied = false;
    for (const auto& c : h.audit_calls) {
        if (c.action == "compliance.fragment.access_denied" && c.result == "denied")
            saw_denied = true;
    }
    CHECK(saw_denied);
}

TEST_CASE("/fragments/compliance/summary: an ordinary session reaches the summary",
          "[compliance]") {
    // A reachable store with nothing defined: the "No policies defined"
    // empty-state branch, not a denial and not an unavailable note. Confirms
    // the deny above didn't also block the legitimate path.
    ComplianceHarness h{nullptr, true, empty_seam()};

    auto res = h.sink.Get("/fragments/compliance/summary");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("No policies defined") != std::string::npos);
    CHECK(res->body.find("temporarily unavailable") == std::string::npos);
    for (const auto& c : h.audit_calls) {
        CHECK(c.action != "compliance.fragment.access_denied");
    }
}

TEST_CASE("/fragments/compliance/summary: a supervised-tier token's render probes no ticketed pair, "
          "so the gate writes no approval-required row for it",
          "[compliance][security]") {
    // The supervised tier tickets Policy:Write/Execute/Delete on this transport, and probing the
    // gate for a token caller writes one auth.approval_required row per probe. The render answers
    // those three from the session (mcp::approval_gated_hint) and never asks the gate.
    ComplianceHarness h{nullptr, true, empty_seam()};
    h.mock_mcp_tier = "supervised";

    auto res = h.sink.Get("/fragments/compliance/summary");
    REQUIRE(res);
    CHECK(res->status == 200);
    for (const auto& [securable, op] : h.perm_calls) {
        CHECK(securable == "Policy");
        CHECK(op == "Read");
    }
    CHECK(h.perm_calls.size() == 1);

    // Control: an untiered session still probes all three, so the controls render for it.
    ComplianceHarness cookie{nullptr, true, empty_seam()};
    auto res2 = cookie.sink.Get("/fragments/compliance/summary");
    REQUIRE(res2);
    CHECK(cookie.perm_calls.size() == 4);
}

TEST_CASE("/fragments/compliance/summary: a missing store seam is an unavailable note, not an "
          "empty state",
          "[compliance]") {
    // No ComplianceApi wired: rendering "No policies defined" would read as a
    // healthy fleet with nothing authored, the lie ADR-0056 forbids for a
    // degraded read. The note carries no controls, so no permission echo either.
    ComplianceHarness h;

    auto res = h.sink.Get("/fragments/compliance/summary");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("store not available") != std::string::npos);
    CHECK(res->body.find("No policies defined") == std::string::npos);
    CHECK(res->body.find("data-can-write") == std::string::npos);
}

TEST_CASE("compliance page: cell text rules are table-prefixed so they outrank the td default",
          "[compliance]") {
    // `.policy-table td { color: var(--ink2); white-space: nowrap }` has specificity (0,1,1); a
    // bare single-class cell rule (0,1,0) loses to it, so the muted/faint/ink hierarchy and the
    // Scope / Detail wrapping never apply.
    const std::string page = kComplianceHtml;
    CHECK(page.find(".policy-table .policy-scope { color: var(--mut); white-space: normal;") !=
          std::string::npos);
    CHECK(page.find(".detail-table .cell-wrap { white-space: normal; }") != std::string::npos);
}

TEST_CASE("/fragments/compliance/{policy_id}: a service-scoped token is denied",
          "[compliance][security]") {
    ComplianceHarness h;
    h.mock_token_scope_service = "printers";

    auto res = h.sink.Get("/fragments/compliance/pol_1");
    REQUIRE(res);
    CHECK(res->status == 403);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["message"].get<std::string>().find("service-scoped") != std::string::npos);
    // Header/body correlation-id parity (consistency-auditor, Gate 4).
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
    CHECK(res->get_header_value("X-Correlation-Id") ==
          j["error"]["correlation_id"].get<std::string>());

    bool saw_denied = false;
    for (const auto& c : h.audit_calls) {
        if (c.action == "compliance.fragment.access_denied" && c.result == "denied")
            saw_denied = true;
    }
    CHECK(saw_denied);
}

TEST_CASE("/fragments/compliance/{policy_id}: an ordinary session reaches the detail",
          "[compliance]") {
    // A reachable store that has no rows for the policy: the "No compliance
    // data yet" empty-state branch, not a denial and not a degrade.
    ComplianceHarness h{nullptr, true, empty_seam()};

    auto res = h.sink.Get("/fragments/compliance/pol_1");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("No compliance data yet") != std::string::npos);
    CHECK(res->body.find("temporarily unavailable") == std::string::npos);
    for (const auto& c : h.audit_calls) {
        CHECK(c.action != "compliance.fragment.access_denied");
    }
}

TEST_CASE("/fragments/compliance/{policy_id}: ids with '.', '_' and '-' anywhere reach the "
          "detail handler",
          "[compliance][url_path_segment]") {
    // Every id the create check allows ([A-Za-z0-9._-]{1,128}) must be openable from its
    // View link, including ones that start with '.' or '-'.
    for (const std::string id : {"pol.one_2", ".hidden", "-lead", "a..b", "v1.2.3"}) {
        INFO("id=" << id);
        ComplianceHarness h{nullptr, true, empty_seam()};
        auto res = h.sink.Get("/fragments/compliance/" + id);
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("No compliance data yet") != std::string::npos);
        CHECK(h.fleet_read_calls == 1);
    }
}

// ═════════════════════════════════════════════════════════════════════════
// #4034 — GET /api/v1/compliance* + /api/v1/polic* REST v1 twins. The
// harness's `policy_store` is always nullptr (matching the pre-existing
// #3559 item 3 gap: ComplianceHarness cannot exercise a store-backed
// branch), so these pin the auth/gate/envelope/degraded-service wiring, not
// the real query/builder output — the confined_policy_compliance tally
// itself is unit-tested directly (pure, no store) in
// test_compliance_model.cpp.
// ═════════════════════════════════════════════════════════════════════════

TEST_CASE("GET /api/v1/policy-fragments: null store -> 503 A4 body",
          "[compliance][rest]") {
    ComplianceHarness h;
    auto res = h.sink.Get("/api/v1/policy-fragments");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
    CHECK_FALSE(j["error"]["correlation_id"].get<std::string>().empty());
    CHECK(res->get_header_value("X-Correlation-Id") ==
          j["error"]["correlation_id"].get<std::string>());
    CHECK(j["meta"]["api_version"].get<std::string>() == "v1");
}

TEST_CASE("GET /api/v1/policies: null store -> 503 A4 body", "[compliance][rest]") {
    ComplianceHarness h;
    auto res = h.sink.Get("/api/v1/policies");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
}

TEST_CASE("GET /api/v1/policies/{id}: null store -> 503 A4 body", "[compliance][rest]") {
    ComplianceHarness h;
    auto res = h.sink.Get("/api/v1/policies/pol_1");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
}

TEST_CASE("GET /api/v1/compliance: null store -> 503 A4 body", "[compliance][rest]") {
    ComplianceHarness h;
    auto res = h.sink.Get("/api/v1/compliance");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
}

TEST_CASE("GET /api/v1/compliance/{id}: fleet_read_fn denies -> gate's own response, "
          "no store touched, no route audit",
          "[compliance][rest][security]") {
    ComplianceHarness h;
    h.fleet_admitted = false;

    auto res = h.sink.Get("/api/v1/compliance/pol_1");
    REQUIRE(res);
    CHECK(res->status == 403); // the fake gate's own denial response
    for (const auto& c : h.audit_calls)
        CHECK(c.action != "compliance.agent_statuses.view");
}

TEST_CASE("GET /api/v1/compliance/{id}: fleet_read_fn admits, null store -> 503, "
          "gate is the SOLE authorization (never stacked with perm_fn)",
          "[compliance][rest]") {
    ComplianceHarness h;
    h.fleet_admitted = true;

    auto res = h.sink.Get("/api/v1/compliance/pol_1");
    REQUIRE(res);
    CHECK(res->status == 503);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["code"].get<int>() == 503);
    // The route never reached the audit call (null-store short-circuit
    // precedes it) — same "no access, no audit row" contract as the null
    // store case above.
    for (const auto& c : h.audit_calls)
        CHECK(c.action != "compliance.agent_statuses.view");
}

// ═════════════════════════════════════════════════════════════════════════
// #4034 follow-up — live-store coverage for the REST v1 list routes' query
// parsing. The tests above pin the auth/gate/envelope/degraded-service
// wiring against a permanently-null store; these exercise the actual
// `enabled_only`/`limit`/`pagination.page_size` handling end to end against
// a real PolicyStore, closing the "no test reaches a successful response"
// gap the null-store harness could never reach. PG-gated: skips when
// YUZU_TEST_POSTGRES_DSN is unset.
// ═════════════════════════════════════════════════════════════════════════

TEST_CASE("GET /api/v1/policies: enabled_only=false does NOT filter (regression — "
          "presence alone used to silently mean true)",
          "[compliance][rest][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    auto p1 = store.create_policy(make_policy_yaml(frag.value(), "Enabled Policy"));
    auto p2 = store.create_policy(make_policy_yaml(frag.value(), "Disabled Policy"));
    REQUIRE(p1.has_value());
    REQUIRE(p2.has_value());
    REQUIRE(store.disable_policy(p2.value()).has_value());

    ComplianceHarness h{&store};
    auto res = h.sink.Get("/api/v1/policies?enabled_only=false");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    // Both policies present — the filter must NOT have engaged.
    CHECK(j["data"].size() == 2);
}

TEST_CASE("GET /api/v1/policies: enabled_only=true filters to enabled only",
          "[compliance][rest][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    auto p1 = store.create_policy(make_policy_yaml(frag.value(), "Enabled Policy"));
    auto p2 = store.create_policy(make_policy_yaml(frag.value(), "Disabled Policy"));
    REQUIRE(p1.has_value());
    REQUIRE(p2.has_value());
    REQUIRE(store.disable_policy(p2.value()).has_value());

    ComplianceHarness h{&store};
    auto res = h.sink.Get("/api/v1/policies?enabled_only=true");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    REQUIRE(j["data"].size() == 1);
    CHECK(j["data"][0]["name"].get<std::string>() == "Enabled Policy");
}

TEST_CASE("GET /api/v1/policies: enabled_only with an unrecognized value -> 400",
          "[compliance][rest][pg]") {
    // Needs a real (non-null) store: the null-store 503 short-circuit runs
    // BEFORE query-parameter parsing, so a null-store harness can never
    // reach this branch (see the null-store 503 test above).
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    ComplianceHarness h{&store};
    auto res = h.sink.Get("/api/v1/policies?enabled_only=maybe");
    REQUIRE(res);
    CHECK(res->status == 400);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["error"]["message"].get<std::string>().find("enabled_only") != std::string::npos);
}

TEST_CASE("GET /api/v1/policies: limit clamps and pagination.page_size reflects the "
          "resolved limit, not a hard-coded 50",
          "[compliance][rest][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    REQUIRE(store.create_policy(make_policy_yaml(frag.value(), "Policy A")).has_value());
    REQUIRE(store.create_policy(make_policy_yaml(frag.value(), "Policy B")).has_value());
    REQUIRE(store.create_policy(make_policy_yaml(frag.value(), "Policy C")).has_value());

    ComplianceHarness h{&store};
    auto res = h.sink.Get("/api/v1/policies?limit=2");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"].size() == 2);
    CHECK(j["pagination"]["page_size"].get<int64_t>() == 2); // NOT the list_json default of 50
}

TEST_CASE("GET /api/v1/policies: a negative limit clamps to 1 rather than binding "
          "unbounded SQL LIMIT (no cap defeat)",
          "[compliance][rest][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    REQUIRE(store.create_policy(make_policy_yaml(frag.value(), "Policy A")).has_value());
    REQUIRE(store.create_policy(make_policy_yaml(frag.value(), "Policy B")).has_value());

    ComplianceHarness h{&store};
    auto res = h.sink.Get("/api/v1/policies?limit=-5");
    REQUIRE(res);
    REQUIRE(res->status == 200); // clamps, does not 400 and does not defeat the cap
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"].size() == 1);
    CHECK(j["pagination"]["page_size"].get<int64_t>() == 1);
}

TEST_CASE("GET /api/v1/policy-fragments: limit clamps and page_size reflects the "
          "resolved limit",
          "[compliance][rest][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    REQUIRE(yuzu::test::create_fragment_for_test(store, make_fragment_yaml("Fragment A")).has_value());
    REQUIRE(yuzu::test::create_fragment_for_test(store, make_fragment_yaml("Fragment B")).has_value());
    REQUIRE(yuzu::test::create_fragment_for_test(store, make_fragment_yaml("Fragment C")).has_value());

    ComplianceHarness h{&store};
    auto res = h.sink.Get("/api/v1/policy-fragments?limit=1");
    REQUIRE(res);
    REQUIRE(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"].size() == 1);
    CHECK(j["pagination"]["page_size"].get<int64_t>() == 1);
}

// ═════════════════════════════════════════════════════════════════════════
// #4034 follow-up — GET /api/v1/compliance/{id}'s audit-failure posture,
// reclassified from set-and-proceed to fail-closed (503). See that route's
// own comment in compliance_routes.cpp for the full rationale.
// ═════════════════════════════════════════════════════════════════════════

TEST_CASE("GET /api/v1/compliance/{id}: audit-persist failure fails CLOSED (503), "
          "no per-agent data served — replaces the old set-and-proceed posture",
          "[compliance][rest][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    auto pol = store.create_policy(make_policy_yaml(frag.value(), "Audit Test Policy"));
    REQUIRE(pol.has_value());
    REQUIRE(store.update_agent_status(pol.value(), "agent-1", "compliant").has_value());

    ComplianceHarness h{&store};
    h.fleet_admitted = true;
    h.audit_ok = false; // simulate a dropped audit row

    auto res = h.sink.Get("/api/v1/compliance/" + pol.value());
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    // No per-agent data leaked on the known-audit-failure path.
    CHECK(res->body.find("agent-1") == std::string::npos);

    bool saw_attempt = false;
    for (const auto& c : h.audit_calls)
        if (c.action == "compliance.agent_statuses.view")
            saw_attempt = true;
    CHECK(saw_attempt); // the audit was attempted (and reported failed), not skipped
}

TEST_CASE("GET /api/v1/compliance/{id}: audit succeeds -> 200 with the per-agent list "
          "and a confined summary tally",
          "[compliance][rest][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    auto pol = store.create_policy(make_policy_yaml(frag.value(), "Audit Success Policy"));
    REQUIRE(pol.has_value());
    REQUIRE(store.update_agent_status(pol.value(), "agent-1", "compliant").has_value());
    REQUIRE(store.update_agent_status(pol.value(), "agent-2", "non_compliant").has_value());

    ComplianceHarness h{&store};
    h.fleet_admitted = true;
    h.audit_ok = true;

    auto res = h.sink.Get("/api/v1/compliance/" + pol.value());
    REQUIRE(res);
    REQUIRE(res->status == 200);
    auto j = nlohmann::json::parse(res->body);
    CHECK(j["data"]["agents"].size() == 2);
    CHECK(j["data"]["summary"]["compliant"].get<int64_t>() == 1);
    CHECK(j["data"]["summary"]["non_compliant"].get<int64_t>() == 1);

    bool saw_success = false;
    for (const auto& c : h.audit_calls)
        if (c.action == "compliance.agent_statuses.view" && c.result == "success")
            saw_success = true;
    CHECK(saw_success);
}

// #9402: a check on a restricted action leaves only its verdict and the fixed token in
// policy_status; the REST and fragment reads serve the token and nothing else.
TEST_CASE("compliance reads: a restricted check row serves its status and the fixed token only",
          "[compliance][rest][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    auto pol = store.create_policy(make_policy_yaml(frag.value(), "Restricted Verdict Policy"));
    REQUIRE(pol.has_value());
    REQUIRE(store.update_agent_status(pol.value(), "agent-1", "compliant",
                                      std::string(yuzu::server::kRestrictedCheckResult))
                .has_value());

    ComplianceHarness h{&store};
    h.fleet_admitted = true;
    h.audit_ok = true;

    auto rest = h.sink.Get("/api/v1/compliance/" + pol.value());
    REQUIRE(rest);
    REQUIRE(rest->status == 200);
    auto j = nlohmann::json::parse(rest->body);
    REQUIRE(j["data"]["agents"].size() == 1);
    const auto& row = j["data"]["agents"][0];
    CHECK(row["status"].get<std::string>() == "compliant");
    CHECK(row["check_result"].get<std::string>() == R"({"reason":"restricted_answer"})");
    CHECK(row.size() == 5);

    auto frag_res = h.sink.Get("/fragments/compliance/" + pol.value());
    REQUIRE(frag_res);
    CHECK(frag_res->status == 200);
    CHECK(frag_res->body.find("restricted_answer") != std::string::npos);
    CHECK(frag_res->body.find(R"(<span class="pill ok">Compliant</span>)") != std::string::npos);
}

// #4644: the policy-fragment and policy list routes read `limit` strictly.
// The LEGACY list routes hand `limit` straight to the store's SQL LIMIT (the v1 twins clamp it
// to 1..1000 first, see the negative-limit case above): a negative one is PG's `LIMIT must not
// be negative`, a store degrade that surfaced as a 503 for a client mistake.
TEST_CASE("GET /api/policy-fragments and /api/policies: a negative limit is a 400 not a 503",
          "[pg][compliance][rest][numeric_params]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};
    ComplianceHarness h{&store};
    for (const char* route : {"/api/policy-fragments", "/api/policies"}) {
        auto res = h.sink.Get(std::string(route) + "?limit=-1");
        INFO(route);
        REQUIRE(res);
        CHECK(res->status == 400);
        auto ok = h.sink.Get(std::string(route) + "?limit=10");
        REQUIRE(ok);
        CHECK(ok->status == 200);
    }
}

TEST_CASE("GET /api/v1/policy-fragments and /policies: a trailing-garbage or overflowing limit "
          "is a 400 not its numeric prefix",
          "[pg][compliance][rest]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};
    ComplianceHarness h{&store};
    for (const char* route : {"/api/v1/policy-fragments", "/api/v1/policies",
                              "/api/policy-fragments", "/api/policies"}) {
        for (const char* bad : {"limit=100abc", "limit=1e3", "limit=0x10", "limit=", "limit=99999999999999999999"}) {
            INFO(route << "?" << bad);
            auto res = h.sink.Get(std::string(route) + "?" + bad);
            REQUIRE(res);
            CHECK(res->status == 400);
        }
        auto ok = h.sink.Get(std::string(route) + "?limit=10");
        REQUIRE(ok);
        CHECK(ok->status == 200);
    }
}

// ═════════════════════════════════════════════════════════════════════════
// #4042 — the two dashboard fragments carry their REST twins' gate.
// ═════════════════════════════════════════════════════════════════════════

TEST_CASE("/fragments/compliance/summary: requires Policy:Read, a denial stops the render",
          "[compliance][security][authz]") {
    ComplianceHarness h;
    h.perm_admitted = false;

    auto res = h.sink.Get("/fragments/compliance/summary");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(res->body.find("No policies defined") == std::string::npos);
    REQUIRE(h.perm_calls.size() == 1);
    CHECK(h.perm_calls[0] == std::pair<std::string, std::string>{"Policy", "Read"});
}

TEST_CASE("/fragments/compliance/summary: a service-scoped token is denied before the grant check",
          "[compliance][security][authz]") {
    ComplianceHarness h;
    h.mock_token_scope_service = "printers";

    auto res = h.sink.Get("/fragments/compliance/summary");
    REQUIRE(res);
    CHECK(res->status == 403);
    // The blanket deny owns the response: the grant gate was never asked.
    CHECK(h.perm_calls.empty());
}

TEST_CASE("/fragments/compliance/{id}: the fleet-read gate is the sole gate, a denial stops the render",
          "[compliance][security][authz]") {
    ComplianceHarness h;
    h.fleet_admitted = false;

    auto res = h.sink.Get("/fragments/compliance/pol_1");
    REQUIRE(res);
    CHECK(res->status == 403);
    CHECK(h.fleet_read_calls == 1);
    // Never stacked with perm_fn_ (routed-concerns RBAC row).
    CHECK(h.perm_calls.empty());
    CHECK(res->body.find("No compliance data") == std::string::npos);
    for (const auto& c : h.audit_calls)
        CHECK(c.action != "compliance.agent_statuses.view");
}

TEST_CASE("/fragments/compliance/{id}: an unwired fleet_read_fn is 503, never an ungated render",
          "[compliance][security][authz]") {
    ComplianceHarness h{nullptr, /*wire_fleet_read=*/false};

    auto res = h.sink.Get("/fragments/compliance/pol_1");
    REQUIRE(res);
    CHECK(res->status == 503);
    CHECK(res->body.find("No compliance data") == std::string::npos);
    // perm_fn_ would have admitted: the route must not fall back to it.
    CHECK(h.perm_calls.empty());
}

TEST_CASE("/fragments/compliance/{id}: null store is a degraded note, nothing read, nothing audited",
          "[compliance][security][authz]") {
    ComplianceHarness h;

    auto res = h.sink.Get("/fragments/compliance/pol_1");
    REQUIRE(res);
    CHECK(res->status == 200);
    // The honest degrade, never the empty state that tells an operator to wait.
    CHECK(res->body.find("temporarily unavailable") != std::string::npos);
    CHECK(res->body.find("No compliance data yet") == std::string::npos);
    // No rows were read, so no behavioural-PII access is audited.
    for (const auto& c : h.audit_calls)
        CHECK(c.action != "compliance.agent_statuses.view");
}

TEST_CASE("/fragments/compliance/{id}: confined to the caller's scope, audited with the row count",
          "[compliance][rest][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    auto pol = store.create_policy(make_policy_yaml(frag.value(), "Confined Policy"));
    REQUIRE(pol.has_value());
    REQUIRE(store.update_agent_status(pol.value(), "agent-in", "compliant").has_value());
    REQUIRE(store.update_agent_status(pol.value(), "agent-out", "non_compliant").has_value());

    ComplianceHarness h{&store};
    h.fleet_scope = std::unordered_set<std::string>{"agent-in"};

    auto res = h.sink.Get("/fragments/compliance/" + pol.value());
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("agent-in") != std::string::npos);
    CHECK(res->body.find("agent-out") == std::string::npos);
    CHECK(res->body.find("Rows cover devices in your scope") != std::string::npos);
    // Definition reads are a global Policy:Read on the REST twins; a confined
    // caller gets the per-device rows only (name, scope expression, check).
    CHECK(res->body.find("Confined Policy") == std::string::npos);
    CHECK(res->body.find("Applies to") == std::string::npos);
    CHECK(res->body.find("data-act=\"remediate\"") == std::string::npos);

    const AuditCall* seen = nullptr;
    for (const auto& c : h.audit_calls)
        if (c.action == "compliance.agent_statuses.view")
            seen = &c;
    REQUIRE(seen != nullptr);
    CHECK(seen->result == "success");
    CHECK(seen->target_type == "Policy");
    CHECK(seen->target_id == pol.value());
    CHECK(seen->detail.find("agents=1") != std::string::npos);
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
}

TEST_CASE("/fragments/compliance/{id}: an audit-persist failure flags the header and still renders",
          "[compliance][rest][pg][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    auto pol = store.create_policy(make_policy_yaml(frag.value(), "Audit Flag Policy"));
    REQUIRE(pol.has_value());
    REQUIRE(store.update_agent_status(pol.value(), "agent-1", "compliant").has_value());

    ComplianceHarness h{&store};
    h.audit_ok = false;

    auto res = h.sink.Get("/fragments/compliance/" + pol.value());
    REQUIRE(res);
    CHECK(res->status == 200); // dashboard posture: proceed, flag
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->body.find("agent-1") != std::string::npos);
    // Unconfined caller: the definition header is present (counterpart of the
    // confined case, which must not show it).
    CHECK(res->body.find("Audit Flag Policy") != std::string::npos);
    CHECK(res->body.find("Applies to") != std::string::npos);
}

// ═════════════════════════════════════════════════════════════════════════
// N1 — GET /fragments/policy-fragments (the HTML twin of the fragment list)
// ═════════════════════════════════════════════════════════════════════════

TEST_CASE("/fragments/policy-fragments: is not shadowed by the per-policy id route",
          "[compliance][fragments]") {
    // The detail regex /fragments/compliance/(\w[\w\-]*) is the policy-id
    // namespace; the list lives outside it so no registration order and no
    // policy id can swallow it. A policy literally named "fragments" still
    // resolves through the detail route.
    ComplianceHarness h;

    auto list = h.sink.Get("/fragments/policy-fragments");
    REQUIRE(list);
    CHECK(list->status == 200);
    CHECK(list->body.find("Fragments temporarily unavailable") != std::string::npos);
    CHECK(h.fleet_read_calls == 0); // did not route to the detail fragment

    auto detail = h.sink.Get("/fragments/compliance/fragments");
    REQUIRE(detail);
    CHECK(detail->status == 200);
    CHECK(h.fleet_read_calls == 1);
}

TEST_CASE("/fragments/policy-fragments: gated on service scope then Policy:Read",
          "[compliance][security][authz]") {
    {
        ComplianceHarness h;
        h.mock_token_scope_service = "printers";
        auto res = h.sink.Get("/fragments/policy-fragments");
        REQUIRE(res);
        CHECK(res->status == 403);
        CHECK(h.perm_calls.empty());
    }
    {
        ComplianceHarness h;
        h.perm_admitted = false;
        auto res = h.sink.Get("/fragments/policy-fragments");
        REQUIRE(res);
        CHECK(res->status == 403);
        REQUIRE(h.perm_calls.size() == 1);
        CHECK(h.perm_calls[0] == std::pair<std::string, std::string>{"Policy", "Read"});
    }
}

TEST_CASE("/fragments/policy-fragments: counts policies per fragment, honest empty state",
          "[compliance][rest][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    ComplianceHarness h{&store};
    auto empty = h.sink.Get("/fragments/policy-fragments");
    REQUIRE(empty);
    CHECK(empty->body.find("No policy fragments") != std::string::npos);

    auto used = yuzu::test::create_fragment_for_test(store, make_fragment_yaml("Used Fragment"));
    auto idle = yuzu::test::create_fragment_for_test(store, make_fragment_yaml("Idle Fragment"));
    REQUIRE(used.has_value());
    REQUIRE(idle.has_value());
    REQUIRE(store.create_policy(make_policy_yaml(used.value(), "P1")).has_value());
    REQUIRE(store.create_policy(make_policy_yaml(used.value(), "P2")).has_value());

    auto res = h.sink.Get("/fragments/policy-fragments");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("Used Fragment") != std::string::npos);
    CHECK(res->body.find("2 policies") != std::string::npos);
    CHECK(res->body.find("Idle Fragment") != std::string::npos);
    CHECK(res->body.find("0 policies") != std::string::npos);
}

TEST_CASE("/fragments/policy-fragments: a capped policy list falls back to per-fragment counts",
          "[compliance][rest][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto used = yuzu::test::create_fragment_for_test(store, make_fragment_yaml("Capped Fragment"));
    auto idle = yuzu::test::create_fragment_for_test(store, make_fragment_yaml("Free Fragment"));
    REQUIRE(used.has_value());
    REQUIRE(idle.has_value());
    // PolicyQuery{}.limit policies: the one policy read is cut at its cap, so
    // counting from it would undercount and make Delete look safe.
    const int cap = PolicyQuery{}.limit;
    for (int i = 0; i < cap; ++i)
        REQUIRE(store.create_policy(make_policy_yaml(used.value(), "Cap " + std::to_string(i)))
                    .has_value());

    ComplianceHarness h{&store};
    auto res = h.sink.Get("/fragments/policy-fragments");
    REQUIRE(res);
    CHECK(res->status == 200);
    // The filtered read for the used fragment also hits its cap: "N+", Delete disabled.
    CHECK(res->body.find(std::to_string(cap) + "+ policies") != std::string::npos);
    CHECK(res->body.find("disabled title=\"In use by policies\"") != std::string::npos);
    // The idle fragment is counted from its own filtered read, not the capped list.
    CHECK(res->body.find("Free Fragment") != std::string::npos);
    CHECK(res->body.find("0 policies") != std::string::npos);
}

TEST_CASE("compliance page: hosts the summary, detail, fragments and tag panels with denied notes",
          "[compliance][fragments]") {
    const std::string page = kComplianceHtml;
    CHECK(page.find("hx-get=\"/fragments/compliance/summary\"") != std::string::npos);
    CHECK(page.find("hx-get=\"/fragments/policy-fragments\"") != std::string::npos);
    CHECK(page.find("hx-get=\"/fragments/settings/tag-compliance\"") != std::string::npos);
    CHECK(page.find("id=\"compliance-detail\"") != std::string::npos);
    // htmx drops 4xx bodies: each loader names its denied note, and one
    // listener writes it into the targeted panel.
    CHECK(page.find("data-denied=\"Needs the Policy Read permission.\"") != std::string::npos);
    CHECK(page.find("data-denied=\"Needs the Tag Read permission.\"") != std::string::npos);
    const auto on_error = page.find("addEventListener('htmx:responseError'");
    REQUIRE(on_error != std::string::npos);
    // A 401 is an expired session, not a missing permission: it goes to login,
    // and only a 403 shows the panel's own denied note.
    const std::string handler = page.substr(on_error, 400);
    CHECK(handler.find("st === 401") != std::string::npos);
    CHECK(handler.find("location.assign('/login')") != std::string::npos);
    CHECK(handler.find("st === 403 ? null") != std::string::npos);
    CHECK(page.find("st === 401 || st === 403") == std::string::npos);
    // A network failure or a timeout swaps nothing; both must reach the panel,
    // and htmx has no timeout unless the page sets one.
    CHECK(page.find("addEventListener('htmx:sendError'") != std::string::npos);
    CHECK(page.find("addEventListener('htmx:timeout'") != std::string::npos);
    CHECK(page.find("Could not reach the server") != std::string::npos);
    CHECK(page.find("taking too long to answer") != std::string::npos);
    // An expired session redirects a fragment GET to the landing page (/home; the old
    // /login forwards there) and XHR follows it: the page must catch that by final URL,
    // before the sign-in page is swapped into a panel, since no 401 ever reaches htmx.
    const auto before = page.find("addEventListener('htmx:beforeSwap'");
    REQUIRE(before != std::string::npos);
    const std::string swap = page.substr(before, 500);
    CHECK(swap.find("responseURL") != std::string::npos);
    CHECK(swap.find("shouldSwap = false") != std::string::npos);
    CHECK(swap.find("pn !== '/home' && pn !== '/login'") != std::string::npos);
    CHECK(swap.find("location.assign('/home')") != std::string::npos);
    CHECK(page.find("htmx.config.timeout") != std::string::npos);
    // CSP forbids hx-on; the page also carries no inline handler attributes.
    CHECK(page.find("hx-on") == std::string::npos);
    CHECK(page.find(" onclick=") == std::string::npos);
}

TEST_CASE("/fragments/compliance/{id}: reads the agent registry once per render and names hosts",
          "[compliance][rest][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    auto pol = store.create_policy(make_policy_yaml(frag.value(), "Registry Read Policy"));
    REQUIRE(pol.has_value());
    for (const char* a : {"agent-1", "agent-2", "agent-3"})
        REQUIRE(store.update_agent_status(pol.value(), a, "compliant").has_value());

    ComplianceHarness h{&store};
    h.agents_json = R"([{"agent_id":"agent-1","hostname":"host-one","os":"linux"},
                        {"agent_id":"agent-2","hostname":"host-two","os":"windows"}])";

    auto res = h.sink.Get("/fragments/compliance/" + pol.value());
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(h.agents_json_calls == 1); // three rows, one registry read
    CHECK(res->body.find("host-one") != std::string::npos);
    CHECK(res->body.find("host-two") != std::string::npos);
    CHECK(res->body.find("agent-3") != std::string::npos); // unknown host falls back to its id
}

TEST_CASE("compliance page: actions use one delegated [data-act] listener, no inline handlers",
          "[compliance][fragments]") {
    const std::string page = kComplianceHtml;
    for (const char* act : {"toggle-enabled", "evaluate", "invalidate-all", "invalidate", "remediate",
                            "delete-policy", "delete-fragment", "new-policy", "new-fragment"}) {
        CAPTURE(act);
        CHECK(page.find(std::string("'") + act + "':") != std::string::npos);
    }
    CHECK(page.find("document.addEventListener('click'") != std::string::npos);
    CHECK(page.find("hx-on") == std::string::npos);
    CHECK(page.find(" onclick=") == std::string::npos);
    CHECK(page.find("innerHTML =") == std::string::npos);
    // The dialog module loads before the script that reads it, and the page
    // falls back to window.confirm when it is absent.
    const auto dlg = page.find("<script src=\"/static/yuzu-dialog.js\"></script>");
    const auto own = page.find("function confirmAct(");
    REQUIRE(dlg != std::string::npos);
    REQUIRE(own != std::string::npos);
    CHECK(dlg < own);
    CHECK(page.find("window.confirm(") != std::string::npos);
    // Confirm copy and the delete boolean the route actually answers with.
    CHECK(page.find("the fix runs on whichever are non-compliant when you confirm") != std::string::npos);
    CHECK(page.find("r.data.deleted === true") != std::string::npos);
}

TEST_CASE("compliance page: the remediate copy says what policy evaluation refuses, and a refused "
          "dispatch toast carries its reason",
          "[compliance][fragments]") {
    const std::string page = kComplianceHtml;
    // The confirm copy no longer says the fix has no approval step: a fix whose action has an
    // execute gate, is destructive or is reserved for the server is refused, not dispatched.
    // Both approval controls are named: the action's execute gate and the instruction's own
    // approval_mode (policy evaluation refuses a definition whose mode is not auto).
    CHECK(page.find("with no approval step") == std::string::npos);
    CHECK(page.find("A fix whose action has an execute gate, is destructive or is reserved for "
                    "the server, or whose instruction needs approval, is refused, not dispatched") !=
          std::string::npos);
    CHECK(page.find("A fix that needs approval") == std::string::npos);
    // The toast text is composed from the A4 body's remediation when the 409 is a refused
    // dispatch, so the reason reaches the operator and not only "policy dispatch refused".
    CHECK(page.find("policy_dispatch_refused: ") != std::string::npos);
    CHECK(page.find("d.error.remediation") != std::string::npos);
    // An authoring 400 keeps the instruction id its message names.
    CHECK(page.find("m.indexOf('instruction ') === 0") != std::string::npos);
}

TEST_CASE("/fragments/compliance/summary: probes Write, Execute and Delete once and echoes them",
          "[compliance][fragments]") {
    {
        ComplianceHarness h{nullptr, true, empty_seam()};
        auto res = h.sink.Get("/fragments/compliance/summary");
        REQUIRE(res);
        CHECK(res->status == 200);
        using P = std::pair<std::string, std::string>;
        REQUIRE(h.perm_calls.size() == 4);
        CHECK(h.perm_calls[0] == P{"Policy", "Read"});
        CHECK(h.perm_calls[1] == P{"Policy", "Write"});
        CHECK(h.perm_calls[2] == P{"Policy", "Execute"});
        CHECK(h.perm_calls[3] == P{"Policy", "Delete"});
        CHECK(res->body.find("data-can-write=\"1\"") != std::string::npos);
        CHECK(res->body.find("data-act=\"new-policy\"") != std::string::npos);
    }
    {
        // A viewer with Read only: probes failing must leave the response
        // untouched (throwaway Response) and render no controls.
        ComplianceHarness h{nullptr, true, empty_seam()};
        h.perm_deny_op = "Write";
        auto res = h.sink.Get("/fragments/compliance/summary");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->body.find("data-can-write=\"0\"") != std::string::npos);
        CHECK(res->body.find("data-can-execute=\"1\"") != std::string::npos);
        CHECK(res->body.find("data-act=\"new-policy\"") == std::string::npos);
        CHECK(res->body.find("data-act=\"invalidate-all\"") != std::string::npos);
    }
    {
        // The detail and fragment fragments never re-probe Write/Execute/Delete.
        ComplianceHarness h;
        h.sink.Get("/fragments/policy-fragments");
        REQUIRE(h.perm_calls.size() == 1);
    }
}

namespace {

/// One enabled policy whose devices are all blocked (policy evaluation refused to dispatch its
/// check), so the summary route has a blocked tally to carry end to end.
class BlockedPolicyApi final : public ComplianceApi {
public:
    std::expected<std::vector<PolicyFragment>, PolicyReadError>
    list_fragments(const FragmentQuery&) const override {
        return std::vector<PolicyFragment>{};
    }
    std::expected<std::vector<Policy>, PolicyReadError>
    list_policies(const PolicyQuery&) const override {
        Policy p;
        p.id = "pol-blocked";
        p.name = "blocked policy";
        p.scope_expression = "tag:env == 'prod'";
        p.enabled = true;
        return std::vector<Policy>{p};
    }
    std::expected<std::optional<PolicyDetail>, PolicyReadError>
    get_policy(const std::string&) const override {
        return std::optional<PolicyDetail>{};
    }
    std::expected<FleetCompliance, PolicyReadError> fleet_compliance() const override {
        FleetCompliance fc;
        fc.total_checks = 3;
        fc.blocked = 3;
        return fc;
    }
    std::expected<ComplianceSummary, PolicyReadError>
    compliance_summary(const std::string&) const override {
        ComplianceSummary cs;
        cs.policy_id = "pol-blocked";
        cs.blocked = 3;
        cs.total = 3;
        return cs;
    }
    std::expected<std::vector<PolicyAgentStatus>, PolicyReadError>
    policy_agent_statuses(const std::string&) const override {
        return std::vector<PolicyAgentStatus>{};
    }
    std::expected<std::vector<ComplianceSummary>, PolicyReadError>
    compliance_by_policy() const override {
        return std::vector<ComplianceSummary>{};
    }
};

} // namespace

TEST_CASE("/fragments/compliance/summary: a policy whose devices are blocked reads as failing, "
          "not compliant",
          "[compliance]") {
    ComplianceHarness h{nullptr, true, std::make_shared<BlockedPolicyApi>()};

    auto res = h.sink.Get("/fragments/compliance/summary");
    REQUIRE(res);
    CHECK(res->status == 200);
    CHECK(res->body.find("3 failing") != std::string::npos);
    CHECK(res->body.find("Compliant</span>") == std::string::npos);
}

// The three legacy `/api/*` producers build their JSON inline (the v1 twins and the MCP tools go
// through the shared builders), so each needs its own pin that `blocked` reaches the response.
TEST_CASE("legacy /api/policies/{id}, /api/compliance and /api/compliance/{id} carry the blocked "
          "tally",
          "[compliance][rest][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, policy_store_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    PolicyStore store{pool};

    auto frag = yuzu::test::create_fragment_for_test(store, kFragmentYaml);
    REQUIRE(frag.has_value());
    auto pid = store.create_policy(make_policy_yaml(frag.value(), "Blocked Policy"));
    REQUIRE(pid.has_value());
    auto marked = store.mark_blocked(pid.value(), {"agentA", "agentB"}, "check", "content_dist",
                                     "execute_staged", "gated");
    REQUIRE(marked.has_value());
    REQUIRE(marked->changed == 2);

    ComplianceHarness h{&store};

    auto detail = h.sink.Get("/api/policies/" + pid.value());
    REQUIRE(detail);
    REQUIRE(detail->status == 200);
    auto dj = nlohmann::json::parse(detail->body);
    REQUIRE(dj["compliance"].contains("blocked"));
    CHECK(dj["compliance"]["blocked"] == 2);
    CHECK(dj["compliance"]["total"] == 2);

    auto fleet = h.sink.Get("/api/compliance");
    REQUIRE(fleet);
    REQUIRE(fleet->status == 200);
    auto fj = nlohmann::json::parse(fleet->body);
    REQUIRE(fj.contains("blocked"));
    CHECK(fj["blocked"] == 2);
    CHECK(fj["total_checks"] == 2);
    CHECK(fj["compliant"] == 0);

    auto per_policy = h.sink.Get("/api/compliance/" + pid.value());
    REQUIRE(per_policy);
    REQUIRE(per_policy->status == 200);
    auto pj = nlohmann::json::parse(per_policy->body);
    REQUIRE(pj["summary"].contains("blocked"));
    CHECK(pj["summary"]["blocked"] == 2);
    CHECK(pj["summary"]["total"] == 2);
}
