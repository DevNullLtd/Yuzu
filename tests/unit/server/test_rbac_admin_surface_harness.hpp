#pragma once

/// test_rbac_admin_surface_harness.hpp — shared REST+MCP harness for the
/// "durable Administrator" gate surface (rbac_admin_predicate.hpp's
/// is_rbac_administrator): A2's global human role assignment
/// (POST/DELETE /api/v1/rbac/roles/{name}/assignments[/{principal_id}]; the DELETE has a path
/// form for a plain username and a `?principal_id=` query form for any assignable id, incl. an
/// SSO id (`unassign_rest` / `unassign_rest_by_query`), +
/// assign_rbac_role/unassign_rbac_role) and A1's enforcement toggle
/// (PUT /api/v1/rbac/enforcement + set_rbac_enforcement).
///
/// Extracted VERBATIM (A1 Step 6.1) from test_rbac_role_assignment.cpp,
/// which now `#include`s this header — the class name (RbacRoleHarness) and
/// every existing member are UNCHANGED, so that file's references stay
/// valid. Two additions for A1: the `put_rest`/`set_enforcement_rest`
/// convenience wrappers, and a `make_caller_admin(/*rbac_on=*/true)` fix — an
/// active `auth.users` row alongside the RBAC grant, needed so an RBAC-on
/// caller also passes `check_caller_authorized_under_current_regime`'s
/// `list_authenticatable_admin_grants` JOIN (A1's Gate 8 HIGH fix, now also
/// gating A2's own assign/unassign routes) — `is_rbac_administrator`'s own
/// RBAC-on branch never needed this (bare `principal_roles` membership, no
/// `auth.users` join), so origin A2 tests never needed the row either.
/// Everything else, including the REST/MCP `mcp_tier` split
/// (`rest_session_mcp_tier` / `session_mcp_tier`) and the real, testable
/// `step_up`/`step_up_actions` MFA seam, is A2's own already-shipped,
/// Doomgoose-and-Fable-adjudicated design (PR #4985) — A1 reuses it
/// verbatim rather than forking a parallel mechanism.
///
/// PG-gated: RbacStore, AuthDB, AND ApprovalManager are all born-on-Postgres
/// (ADR-0006/ADR-0065). Skips when YUZU_TEST_POSTGRES_DSN is unset, fails
/// when set but broken.

#include "baseline_store.hpp"        // optional Guardian stores (guardian_stores ctor argument)
#include "guaranteed_state_store.hpp" // optional Guardian stores (guardian_stores ctor argument)
#include "mcp_jsonrpc.hpp" // mcp::kApprovalRequired — the ticket-then-recall dance
#include "mcp_server.hpp"
#include "mfa_step_up.hpp" // StepUpFn — A1's PUT /api/v1/rbac/enforcement calls it
#include "pg/pg_exec.hpp"   // RealSessions::elevated_rows
#include "rbac_store.hpp"
#include "rest_api_v1.hpp"
#include "session_store.hpp"
#include "test_route_sink.hpp"

#include "test_approval_manager_pg_helper.hpp"
#include "test_auth_db_pg_helper.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <libpq-fe.h>

#include <httplib.h>
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>

#include <cctype>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "../test_helpers.hpp"

namespace {

struct AuditRecord {
    std::string action, result, target_id, detail;
    std::string target_type;
};

/// RbacStore co-located on AuthDbPg's own pool/database, NOT RbacStorePg's
/// separate ephemeral one (governance BLOCKING #1, full-pipeline review on
/// 765bc7ec1): `unassign_role`'s last-admin guard now runs a same-transaction
/// `rbac_store.principal_roles JOIN auth.users` (rbac_admin_authority_owner.cpp), which is
/// safe ONLY because production always constructs both stores on the SAME
/// PgPool/database (ADR-0006, server.cpp) — an `auth` schema that
/// does not exist in THIS harness's rbac database would make every
/// `role_name=="Administrator"` unassign fail the lock query outright (a raw
/// Postgres "relation does not exist" error, not the intended 409 refusal).
/// Exposes the same `get()`/`operator->`/`operator*` shape as `RbacStorePg`
/// so every existing `rbac->`/`h.rbac->` call site below is unchanged.
class RbacStoreOnAuthPool {
public:
    explicit RbacStoreOnAuthPool(yuzu::server::pg::PgPool& pool) : store_(pool) {
        REQUIRE(store_.is_open());
    }
    [[nodiscard]] yuzu::server::RbacStore* get() noexcept { return &store_; }
    yuzu::server::RbacStore* operator->() noexcept { return &store_; }
    yuzu::server::RbacStore& operator*() noexcept { return store_; }

private:
    yuzu::server::RbacStore store_;
};

/// One harness driving BOTH the REST TestRouteSink and the MCP JSON-RPC
/// handler off the SAME RbacStore/AuthDB/ApprovalManager. RbacStore and
/// AuthDB share ONE database (RbacStoreOnAuthPool, above) — the last-admin
/// guard's auth.users JOIN needs it; ApprovalManager stays on its own
/// independent database (no cross-store transaction requirement with either
/// store), mirroring test_rest_access_review.cpp's AuthDbPgShared-alongside-
/// RbacStore composition for that one piece.
/// Which Guardian stores an RbacRoleHarness wires into its REST routes and MCP handler. The
/// default `kNone` leaves both null, exactly as every harness user predating the Guardian
/// policy-generation raise expects.
enum class GuardianStores { kNone, kBoth, kGuardianOnly };

struct RbacRoleHarness {
    yuzu::server::test::TestRouteSink sink;

    // Declaration order is construction order: auth_db's pool must exist
    // before rbac borrows it.
    yuzu::test::AuthDbPg auth_db;
    RbacStoreOnAuthPool rbac{auth_db.pool()};
    yuzu::test::ApprovalManagerPg appr;
    /// A real durable `SessionStore` on the SAME pool plus an `AuthManager` over it, for the
    /// tests that need an unassign to find LIVE elevations to clear. Absent by default:
    /// every other user of this harness has no `session_store` schema and an Administrator
    /// unassign that succeeds is not part of its test. `use_real_sessions()` creates it.
    struct RealSessions {
        yuzu::server::SessionStore store;
        yuzu::server::auth::AuthManager mgr;
        yuzu::test::AuthDbPg& db;
        RealSessions(yuzu::test::AuthDbPg& d, RbacStoreOnAuthPool& rbac) : store(d.pool()), db(d) {
            REQUIRE(store.is_open());
            mgr.set_auth_db(d.get());
            mgr.set_session_store(&store);
            mgr.set_rbac_store(rbac.get());
        }
        ~RealSessions() {
            mgr.set_rbac_store(nullptr);
            mgr.set_session_store(nullptr);
            mgr.set_auth_db(nullptr);
        }
        RealSessions(const RealSessions&) = delete;
        RealSessions& operator=(const RealSessions&) = delete;

        /// Gives `user` (created if absent) `n` durable sessions that each hold a live JIT
        /// elevation, and returns how many durable session rows now carry one.
        int seed_elevated(const std::string& user, int n) {
            (void)db->upsert_user(user, "hash", "salt", yuzu::server::auth::Role::user);
            for (int i = 0; i < n; ++i) {
                const auto token = mgr.create_local_session_for_test(
                    user, yuzu::server::auth::Role::user, false);
                REQUIRE_FALSE(token.empty());
                REQUIRE(mgr.elevate_session(token, std::chrono::seconds(300)).has_value());
            }
            return elevated_rows(user);
        }
        /// Durable `session_store.sessions` rows of `user` whose elevation is set.
        int elevated_rows(const std::string& user) {
            auto lease = db.pool().acquire();
            REQUIRE(lease);
            auto r = yuzu::server::pg::exec_params(
                lease.get(),
                "SELECT 1 FROM session_store.sessions WHERE username = $1 AND elevated_until_ms <> 0",
                std::vector<std::string>{user});
            return PQntuples(r.get());
        }
    };
    std::unique_ptr<RealSessions> sessions;
    RealSessions& use_real_sessions() {
        if (!sessions)
            sessions = std::make_unique<RealSessions>(auth_db, rbac);
        return *sessions;
    }
    // Optional Guardian stores on the SAME database as auth_db/rbac, constructed from the
    // `guardian_stores` argument. Null under the default `kNone`.
    std::unique_ptr<yuzu::server::GuaranteedStateStore> guardian_store;
    std::unique_ptr<yuzu::server::BaselineStore> baseline_store;

    std::string session_user{"admin"};
    std::string session_token_scope_service;
    std::string session_principal_kind{"human"};
    std::string session_auth_source{"local"};
    // Both MCP tools deny an empty mcp_tier outright (#4309, adversarial-
    // review PR1/A2 round-2) and are approval-gated at "supervised" once a
    // real tier is presented — default to the tier the tool descriptions
    // themselves claim, so an MCP call reaches the tool handler via the
    // real ticket-then-recall dance (mcp_call_tool_approved below) rather
    // than being intercepted by C8 before ever reaching it. The two
    // dedicated empty-tier tests reset this to "" explicitly. MCP-transport
    // sessions ONLY — see `rest_session_mcp_tier` below for why REST's own
    // sessions do NOT share this field.
    std::string session_mcp_tier{"supervised"};
    // #520/Doomgoose (PR #4985 round-2, CRITICAL/BLOCKING): REST sessions
    // MUST default to an EMPTY mcp_tier. Before this fix, BOTH transports
    // shared `session_mcp_tier` (default "supervised"), so every REST
    // happy-path test in this file was UNKNOWINGLY exercising an MCP-tiered
    // session against the REST route — exactly the credential-confusion gap
    // `is_rbac_administrator(..., RbacAdminSurface::kRest)` now structurally
    // denies. A REST test wanting to exercise the (mostly theoretical, since
    // a real browser session never carries an mcp_tier) MCP-token-on-REST
    // denial path sets THIS field directly.
    std::string rest_session_mcp_tier{""};
    bool auth_enabled{true};
    bool audit_allow{true};
    // When non-empty, an audit row whose result equals this value is not persisted (the audit
    // function returns false for it) while every other row is; empty (the default) drops
    // nothing, including a row whose own result is empty. Lets a test drop one stage of a
    // multi-row sequence, e.g. "attempted" or "success", without `audit_allow`'s all-or-nothing.
    std::string audit_fail_result;

    /// nullptr = always allow — the default every is_rbac_administrator-gated
    /// route in this file relies on (assign_rbac_role/unassign_rbac_role/
    /// set_rbac_enforcement never call perm_fn at all). Set to a predicate
    /// returning FALSE to deny a (securable_type, operation) pair — needed
    /// for the READ-ONLY GET /api/v1/rbac/roles/assignments route (+ its
    /// list_rbac_role_assignments MCP twin), which DOES gate on
    /// perm_fn(AccessReview, Read). Mirrors
    /// AccessReviewHarness::perm_override (test_rest_access_review.cpp).
    std::function<bool(const std::string&, const std::string&)> perm_override;

    std::vector<AuditRecord> audit_log;
    /// Serialises appends to `audit_log` so a test may drive several REST requests from
    /// concurrent threads (the chaos suite). A test reads `audit_log` only after joining them.
    std::mutex audit_mu;
    // MFA step-up seam. Unset = permissive, the default for every test. A test sets it
    // to stand in for a failed or stale step-up: the route contract under test is that
    // a gate returning false has already written its own response and the route stops
    // before mutating. `step_up_actions` records every action label the routes passed —
    // A2's assign/unassign routes never call it (neither has an MFA gate); A1's PUT
    // /api/v1/rbac/enforcement DOES, so this is exercised by that suite's step-up tests.
    yuzu::server::StepUpFn step_up;
    std::vector<std::string> step_up_actions;

    // Live registry (not nullptr) — governance follow-up (full-pipeline
    // round on 765bc7ec1, item 3): the last-admin-guard-refused metric's
    // increment sites were previously guarded-but-unexercised (the branch
    // logic that decides WHETHER to fire was already proven by the existing
    // last-admin-refusal tests; only the metric call itself was untested).
    // Mirrors test_mcp_server.cpp's `ts.metrics_for_test = &reg` idiom.
    yuzu::MetricsRegistry metrics;

    /// The session this harness hands a route: the `session_*` fields above plus `tier` as the
    /// mcp_tier. The ONE place the field list lives.
    yuzu::server::auth::Session session_with_tier(const std::string& tier) const {
        yuzu::server::auth::Session s;
        s.username = session_user;
        s.token_scope_service = session_token_scope_service;
        s.principal_kind = session_principal_kind;
        s.auth_source = session_auth_source;
        s.mcp_tier = tier;
        return s;
    }
    /// The session the REST routes see (`rest_session_mcp_tier`), for a test that must ask a
    /// helper about exactly the caller the route is given.
    yuzu::server::auth::Session rest_session() const {
        return session_with_tier(rest_session_mcp_tier);
    }

    yuzu::server::RestApiV1 api;
    yuzu::server::mcp::McpServer mcp;
    yuzu::server::mcp::McpServer::HandlerFn mcp_handler;
    bool read_only_mode_{false};
    bool mcp_disabled_{false};

    /// Whether the audit seam persists a row with this result. Both transports' audit
    /// functions answer through it: `audit_allow` gates every row, and a non-empty
    /// `audit_fail_result` drops only rows whose result equals it.
    bool audit_persists(const std::string& result) const {
        return audit_allow && (audit_fail_result.empty() || result != audit_fail_result);
    }

    /// `csrf_trusted_origins` is handed to `RestApiV1::set_csrf_trusted_origins` BEFORE the
    /// routes register, because the route captures the list by value; empty (the default)
    /// leaves the same-host-only behaviour every existing harness user relies on. REST
    /// requests carry a same-site Host and Origin by default (see `sink.default_headers`).
    explicit RbacRoleHarness(GuardianStores guardian_stores = GuardianStores::kNone,
                             std::vector<std::string> csrf_trusted_origins = {}) {
        REQUIRE(rbac->is_open());
        REQUIRE(auth_db->is_open());
        REQUIRE(appr->is_open());
        if (guardian_stores != GuardianStores::kNone) {
            guardian_store = std::make_unique<yuzu::server::GuaranteedStateStore>(auth_db.pool());
            REQUIRE(guardian_store->is_open());
        }
        if (guardian_stores == GuardianStores::kBoth) {
            baseline_store = std::make_unique<yuzu::server::BaselineStore>(auth_db.pool());
            REQUIRE(baseline_store->is_open());
        }

        // `tier` is the mcp_tier to stamp onto the built session — REST and
        // MCP each pass their OWN member (`rest_session_mcp_tier` /
        // `session_mcp_tier`) so the two transports can never accidentally
        // share one convention again (#520/Doomgoose PR #4985 round-2).
        auto session_of = [this](const std::string& tier) { return session_with_tier(tier); };

        auto rest_auth_fn = [this, session_of](const httplib::Request& req,
                                               httplib::Response&) -> std::optional<yuzu::server::auth::Session> {
            if (!auth_enabled)
                return std::nullopt;
            // is_rbac_administrator(..., RbacAdminSurface::kRest) structurally
            // denies ANY non-empty mcp_tier — a real browser/cookie REST
            // session never carries one, so this defaults empty.
            auto s = session_of(rest_session_mcp_tier);
            // A concurrent test names a DIFFERENT caller per request with this header (the
            // single `session_user` cannot express two callers racing). Absent, every existing
            // user of this harness sees exactly the session it always did.
            if (const auto who = req.get_header_value("X-Yuzu-Test-Caller"); !who.empty()) {
                s.username = who;
                s.auth_source = who.rfind("oidc:", 0) == 0   ? "oidc"
                                : who.rfind("saml:", 0) == 0 ? "saml"
                                                             : "local";
            }
            return s;
        };
        // Permissive by default — assign_rbac_role/unassign_rbac_role/
        // set_rbac_enforcement never call perm_fn at all (gated on
        // is_rbac_administrator instead); GET /api/v1/rbac/roles/assignments
        // DOES call it (perm_fn(AccessReview, Read)), so `perm_override` lets
        // a test simulate a denial for that route without disturbing the
        // is_rbac_administrator-gated routes' own tests.
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res,
                              const std::string& type, const std::string& op) -> bool {
            if (perm_override && !perm_override(type, op)) {
                res.status = 403;
                res.set_content(R"({"error":"forbidden"})", "application/json");
                return false;
            }
            return true;
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& target_type,
                               const std::string& target_id, const std::string& detail) -> bool {
            {
                const std::lock_guard<std::mutex> lk(audit_mu);
                audit_log.push_back({action, result, target_id, detail, target_type});
            }
            return audit_persists(result);
        };

        // The REST routes refuse a cookie session whose Origin/Referer does not name this
        // site, so every REST request carries a same-site Host and Origin, as a browser's
        // does. A test varies the cross-site cases by assigning `sink.default_headers`.
        sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};

        api.set_csrf_trusted_origins(std::move(csrf_trusted_origins));
        api.register_routes(sink, rest_auth_fn, perm_fn, audit_fn,
                            /*rbac_store=*/rbac.get(),
                            /*mgmt_store=*/nullptr,
                            /*token_store=*/nullptr,
                            /*quarantine_store=*/nullptr,
                            /*response_store=*/nullptr,
                            /*instruction_store=*/nullptr,
                            /*execution_tracker=*/nullptr,
                            /*schedule_engine=*/nullptr,
                            /*approval_manager=*/nullptr,
                            /*tag_store=*/nullptr,
                            /*audit_store=*/nullptr,
                            /*service_group_fn=*/{},
                            /*tag_push_fn=*/{},
                            /*inventory_store=*/nullptr,
                            /*product_pack_store=*/nullptr,
                            /*sw_deploy_store=*/nullptr,
                            /*device_token_store=*/nullptr,
                            /*license_store=*/nullptr,
                            /*guaranteed_state_store=*/guardian_store.get(),
                            /*metrics_registry=*/&metrics,
                            /*session_revoke_fn=*/{},
                            /*execution_event_bus=*/nullptr,
                            /*result_set_store=*/nullptr,
                            /*command_dispatch_fn=*/{},
                            /*step_up_fn=*/
                            [this](const httplib::Request& req, httplib::Response& res,
                                   const yuzu::server::auth::Session& session,
                                   const std::string& action) -> bool {
                                {
                                    const std::lock_guard<std::mutex> lk(audit_mu);
                                    step_up_actions.push_back(action);
                                }
                                return !step_up || step_up(req, res, session, action);
                            },
                            /*guardian_push_fn=*/{},
                            /*dex_perf_fn=*/{},
                            /*network_api=*/{},
                            /*lockout_clear_fn=*/{},
                            /*baseline_store=*/baseline_store.get(),
                            /*scoped_perm_fn=*/{},
                            /*software_inventory_store=*/nullptr,
                            /*response_scope_fn=*/{},
                            /*engine_principal_store=*/nullptr,
                            /*access_review_store=*/nullptr,
                            /*auth_db=*/auth_db.get());

        auto mcp_auth_fn = [this, session_of](const httplib::Request&,
                                              httplib::Response&) -> std::optional<yuzu::server::auth::Session> {
            if (!auth_enabled)
                return std::nullopt;
            return session_of(session_mcp_tier); // mcp_tier from session_mcp_tier — see its own doc comment
        };
        // Same perm_override shape as the REST perm_fn above — mirrors
        // AccessReviewHarness::mcp_perm_fn (test_rest_access_review.cpp).
        auto mcp_perm_fn = [this](const httplib::Request&, httplib::Response& res,
                                  const std::string& type, const std::string& op) -> bool {
            if (perm_override && !perm_override(type, op)) {
                res.status = 403;
                res.set_content(R"({"error":"forbidden"})", "application/json");
                return false;
            }
            return true;
        };
        auto mcp_audit_fn = [this](const httplib::Request&, const std::string& action,
                                   const std::string& result, const std::string& target_type,
                                   const std::string& target_id, const std::string& detail) -> bool {
            {
                const std::lock_guard<std::mutex> lk(audit_mu);
                audit_log.push_back({action, result, target_id, detail, target_type});
            }
            return audit_persists(result);
        };
        auto agents_fn = []() -> nlohmann::json { return nlohmann::json::array(); };

        mcp_handler = mcp.build_handler(
            std::move(mcp_auth_fn), std::move(mcp_perm_fn), std::move(mcp_audit_fn),
            std::move(agents_fn),
            /*rbac_store=*/rbac.get(),
            /*instruction_store=*/nullptr,
            /*execution_tracker=*/nullptr,
            /*response_store=*/nullptr,
            /*audit_store=*/nullptr,
            /*tag_store=*/nullptr,
            /*inventory_store=*/nullptr,
            /*policy_store=*/nullptr,
            /*mgmt_store=*/nullptr,
            /*approval_manager=*/appr.get(),
            /*schedule_engine=*/nullptr, read_only_mode_, mcp_disabled_,
            /*dispatch_fn=*/nullptr,
            /*ca_store=*/nullptr,
            /*publish_crl_fn=*/nullptr,
            /*guaranteed_state_store=*/guardian_store.get(),
            /*dex_perf_fn=*/{},
            /*network_api=*/{},
            /*response_scope_fn=*/{},
            /*software_inventory_store=*/nullptr,
            /*metrics=*/&metrics,
            /*quarantine_store=*/nullptr,
            /*tag_push_fn=*/{},
            /*agent_registry=*/nullptr,
            /*scoped_perm_fn=*/{},
            /*sessions=*/nullptr,
            /*mcp_streaming_disabled=*/nullptr,
            /*mcp_streamed_post_enabled=*/nullptr,
            /*allowed_origins=*/{},
            /*software_licensing_store=*/nullptr,
            /*engine_principal_store=*/nullptr,
            /*access_review_store=*/nullptr,
            /*auth_db=*/auth_db.get(),
            /*directory_sync=*/nullptr);
        mcp.set_baseline_store(baseline_store.get());
    }

    /// GET /api/v1/rbac/roles/assignments — the fleet-wide grant-table
    /// listing (gated on perm_fn(AccessReview, Read), unlike every other
    /// route this harness drives).
    auto list_assignments_rest() { return sink.Get("/api/v1/rbac/roles/assignments"); }

    auto assign_rest(const std::string& role, const std::string& body) {
        return sink.Post("/api/v1/rbac/roles/" + role + "/assignments", body);
    }
    auto unassign_rest(const std::string& role, const std::string& principal_id) {
        return sink.Delete("/api/v1/rbac/roles/" + role + "/assignments/" + principal_id);
    }
    /// DELETE /api/v1/rbac/roles/{role}/assignments?principal_id=<id>: the query-parameter
    /// address form, which is how an SSO id (`oidc:...#...`, not a path segment) is revoked.
    /// `raw_principal_id` is percent-encoded here (every byte outside the RFC 3986 unreserved
    /// set), so the handler sees exactly the bytes the caller meant, as it would behind httplib.
    auto unassign_rest_by_query(const std::string& role, const std::string& raw_principal_id) {
        return sink.Delete("/api/v1/rbac/roles/" + role + "/assignments?principal_id=" +
                           percent_encode(raw_principal_id));
    }
    static std::string percent_encode(const std::string& raw) {
        static constexpr char kHex[] = "0123456789ABCDEF";
        std::string out;
        for (const unsigned char c : raw) {
            if (std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
                out.push_back(static_cast<char>(c));
            } else {
                out.push_back('%');
                out.push_back(kHex[c >> 4]);
                out.push_back(kHex[c & 0x0F]);
            }
        }
        return out;
    }
    /// A1: generic PUT wrapper — used by the enforcement-toggle tests
    /// (currently the toggle is the sole PUT route this harness exercises).
    auto put_rest(const std::string& path, const std::string& body) {
        return sink.Put(path, body);
    }
    /// A1: PUT /api/v1/rbac/enforcement {"enabled": <enabled>}.
    auto set_enforcement_rest(bool enabled) {
        return put_rest("/api/v1/rbac/enforcement",
                        std::string("{\"enabled\":") + (enabled ? "true" : "false") + "}");
    }

    std::unique_ptr<httplib::Response> mcp_call(const std::string& json_body) {
        httplib::Request req;
        req.method = "POST";
        req.path = "/mcp/v1/";
        req.body = json_body;
        req.set_header("Content-Type", "application/json");
        auto res = std::make_unique<httplib::Response>();
        res->status = 200;
        REQUIRE(mcp_handler);
        mcp_handler(req, *res);
        return res;
    }
    std::unique_ptr<httplib::Response> mcp_call_tool(const std::string& name,
                                                      const nlohmann::json& args) {
        nlohmann::json req = {{"jsonrpc", "2.0"},
                              {"id", 1},
                              {"method", "tools/call"},
                              {"params", {{"name", name}, {"arguments", args}}}};
        return mcp_call(req.dump());
    }

    /// Ticket-then-recall mint+approve for one approval-gated MCP call
    /// (mirrors test_mcp_server.cpp's SchemaGateHarness pattern): the FIRST
    /// `mcp_call_tool(name, args)` call must mint a pending ticket
    /// (kApprovalRequired), approved here as "reviewer-bob". Returns the
    /// approval_id — the caller embeds it into `args` for the recall.
    /// REQUIREs `audit_allow` to be `true` for this call (the ticket's own
    /// mint/approve-path audit is not what an audit_failclose test exercises
    /// — flip `audit_allow` AFTER calling this, before the recall).
    std::string mcp_mint_and_approve(const std::string& name, const nlohmann::json& args) {
        auto first = mcp_call_tool(name, args);
        REQUIRE(first);
        auto body = nlohmann::json::parse(first->body, nullptr, false);
        REQUIRE_FALSE(body.is_discarded());
        REQUIRE(body.contains("error"));
        REQUIRE(body["error"]["code"] == yuzu::server::mcp::kApprovalRequired);
        REQUIRE(body["error"].contains("data"));
        REQUIRE(body["error"]["data"].contains("approval_id"));
        const std::string approval_id = body["error"]["data"]["approval_id"].get<std::string>();
        REQUIRE(appr->approve(approval_id, "reviewer-bob", "").has_value());
        return approval_id;
    }

    /// Full ticket-then-recall for a call meant to reach the tool handler
    /// (mint+approve via mcp_mint_and_approve, then recall with
    /// `approval_id` embedded in the SAME args). Use this instead of a bare
    /// `mcp_call_tool` for every MCP call to assign_rbac_role/
    /// unassign_rbac_role/set_rbac_enforcement in this suite EXCEPT the
    /// dedicated empty-tier tests (which deliberately bypass C8's ticket
    /// flow) and the schema-enum-rejection test (which fails BEFORE a
    /// ticket is ever minted).
    std::unique_ptr<httplib::Response> mcp_call_tool_approved(const std::string& name,
                                                               const nlohmann::json& args) {
        const std::string approval_id = mcp_mint_and_approve(name, args);
        nlohmann::json recall_args = args;
        recall_args["approval_id"] = approval_id;
        return mcp_call_tool(name, recall_args);
    }

    /// Provisions the durable `auth.users` row an OIDC sign-in writes for `principal`
    /// (`oidc:<iss>#<sub>`; `saml:` ids never get one in production). The row is active, role
    /// `user`, `identity_source` `oidc`. Returns false when the store refused it.
    bool seed_sso_row(const std::string& principal, const std::string& source = "oidc") {
        const auto hash = principal.find('#');
        const std::string iss = principal.substr(0, hash);
        const std::string sub = hash == std::string::npos ? "" : principal.substr(hash + 1);
        return auth_db->upsert_sso_identity(principal, iss, sub, "SSO Test User", source)
            .has_value();
    }

    /// Makes `principal` the session's caller and a durable RBAC administrator through an SSO
    /// identity: RBAC enforcement ON, a provisioned active SSO row, and the fleet-wide
    /// `Administrator` grant. The caller's authority comes from the grant alone, as for a real
    /// OIDC administrator; the `auth.users` row is what lets it pass the regime check.
    void make_sso_caller_admin(const std::string& principal) {
        session_user = principal;
        session_auth_source = "oidc";
        REQUIRE(rbac->set_rbac_enabled(true).has_value());
        REQUIRE(seed_sso_row(principal));
        REQUIRE(rbac->assign_role({"user", principal, "Administrator"}).has_value());
    }

    /// Seeds `admin` as a durable RBAC administrator for the default
    /// `session_user` ("admin"), via whichever branch `rbac_on` selects.
    void make_caller_admin(bool rbac_on) {
        if (rbac_on) {
            rbac->set_rbac_enabled(true);
            // Gate 8 HIGH: an active auth.users row alongside the grant — a
            // "local" auth_source session (this harness's default) can only
            // exist for a real local account in production, so a bare
            // principal_roles row with no corresponding account is an
            // internally-inconsistent double for a "local" caller (it IS a
            // legitimate shape for an SSO/OIDC caller, which never has an
            // auth.users row at all — a different, already-tracked #4966
            // gap, not this one). Needed so this caller passes
            // check_caller_authorized_under_current_regime's
            // list_authenticatable_admin_grants JOIN, the fresh source-regime
            // read reused from set_rbac_enforcement's own Fix 1 check. Local
            // role is deliberately 'user', not 'admin' — this caller's
            // authority comes entirely from the RBAC grant while RBAC is on,
            // never from the (irrelevant, while on) local role field.
            REQUIRE(auth_db->upsert_user(session_user, "hash", "salt", yuzu::server::auth::Role::user)
                       .has_value());
            REQUIRE(rbac->assign_role({"user", session_user, "Administrator"}).has_value());
        } else {
            REQUIRE(auth_db->upsert_user(session_user, "hash", "salt", yuzu::server::auth::Role::admin)
                       .has_value());
        }
    }
};

} // namespace
