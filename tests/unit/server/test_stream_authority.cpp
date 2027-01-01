/**
 * test_stream_authority.cpp -- #7815: AuthRoutes::stream_authority, the per-tick authority
 * recheck of a held-open SSE execution stream.
 *
 * Runs against the shared real-gate rig (test_execution_owner_scope_rig.hpp): one real
 * AuthRoutes, a real RbacStore, TagStore, management groups and API tokens on live Postgres. The
 * cases pin that the recheck answers exactly what a fresh request would (credential and scope),
 * that it has none of a request's side effects (no idle-window slide, no audit row), and that the
 * session injection it uses cannot outlive the call or be reached by a request.
 */

#include "test_auth_db_pg_helper.hpp"
#include <yuzu/server/auth.hpp>
#include "test_execution_owner_engine.hpp"
#include "test_execution_owner_scope_rig.hpp"
#include "test_principal_lock_gate.hpp"

#include "oidc_principal.hpp"
#include "saml_principal.hpp"
#include "session_store.hpp"
#include "stream_attach.hpp"
#include "stream_authority_api.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <chrono>
#include <optional>
#include <string>
#include <unordered_set>
#include <vector>

using namespace yuzu::server;
using yuzu::test::ExecutionOwnerRig;
using Agents = std::vector<std::string>;

namespace {

/// Binds a session store to an AuthManager and unbinds it when the test unwinds, so a REQUIRE that
/// throws never leaves the manager pointing at a store that is about to be destroyed. Declare it
/// after the store it binds.
struct SessionStoreBinding {
    auth::AuthManager& mgr;
    SessionStoreBinding(auth::AuthManager& m, SessionStore* store) : mgr(m) {
        mgr.set_session_store(store);
    }
    ~SessionStoreBinding() { mgr.set_session_store(nullptr); }
    SessionStoreBinding(const SessionStoreBinding&) = delete;
    SessionStoreBinding& operator=(const SessionStoreBinding&) = delete;
};

httplib::Request request_with(const ExecutionOwnerRig::Headers& headers) {
    httplib::Request req;
    for (const auto& [k, v] : headers)
        req.set_header(k, v);
    return req;
}

std::optional<Agents> agents_of(const authz::VisibleSet& scope) {
    if (!scope)
        return std::nullopt;
    Agents v(scope->begin(), scope->end());
    std::sort(v.begin(), v.end());
    return v;
}

StreamAuthority recheck(ExecutionOwnerRig& r, const ExecutionOwnerRig::Headers& headers,
                        const std::string& principal) {
    const auto req = request_with(headers);
    return r.auth->stream_authority(req, principal, "Execution", "Read");
}

} // namespace

TEST_CASE("stream_authority: the scope is exactly what a fresh request is admitted with",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    const auto& c = r.creds;

    struct Case {
        const char* name;
        std::string token;
        std::string principal;
    };
    const Case cases[] = {
        {"global grant", c.mina, "mina"},
        {"management-group grant", c.bob, "bob"},
        {"service A", c.svc_a, "mina"},
        {"service B", c.svc_b, "mina"},
        {"service tagging no agent", c.svc_none, "mina"},
        {"service A over a group grant", c.svc_bob_a, "bob"},
        {"MCP-tier service A", c.mcp_svc_a, "mina"},
    };
    for (const auto& k : cases) {
        INFO(k.name);
        const auto headers = ExecutionOwnerRig::bearer(k.token);
        const auto expected = r.fleet_scope(headers);
        REQUIRE(expected.admitted);
        const auto got = recheck(r, headers, k.principal);
        CHECK(got.credential == auth::CredentialCheck::kValid);
        REQUIRE(got.scope.has_value());
        CHECK(agents_of(*got.scope) == expected.agents);
    }
    // The three shapes are not interchangeable: unfiltered, engaged, and engaged-empty.
    CHECK_FALSE(recheck(r, ExecutionOwnerRig::bearer(c.mina), "mina").scope->has_value());
    CHECK(agents_of(*recheck(r, ExecutionOwnerRig::bearer(c.svc_none), "mina").scope) ==
          std::optional<Agents>(Agents{}));
}

TEST_CASE("stream_authority: a cookie session is rechecked as the same principal",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    const auto cookie = ExecutionOwnerRig::cookie(r.cookie_session("mina"));
    const auto got = recheck(r, cookie, "mina");
    CHECK(got.credential == auth::CredentialCheck::kValid);
    REQUIRE(got.scope.has_value());
    CHECK(agents_of(*got.scope) == r.fleet_scope(cookie).agents);
}

TEST_CASE("stream_authority: every caller kind a stream can be attached on is rechecked as valid, "
          "with the scope a fresh request gets",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    SessionStore sessions{r.pool};
    REQUIRE(sessions.is_open());
    const SessionStoreBinding binding{r.auth_mgr, &sessions};
    const auto grant = [&](const std::string& principal) {
        REQUIRE(r.rbac.assign_role({"user", principal, "ExecutionReader5557"}).has_value());
    };

    struct Case {
        const char* name;
        ExecutionOwnerRig::Headers headers;
        std::string principal;
        bool engaged; // a management-group grant narrows the scope; every other kind is unfiltered
    };
    std::vector<Case> cases;
    const std::string oidc_iss = "https://idp.example.test/";
    const auto oidc_principal = oidc::oidc_principal_id(oidc_iss, "sub-olive");
    grant(oidc_principal);
    cases.push_back({"OIDC session",
                     ExecutionOwnerRig::cookie(r.auth_mgr.create_oidc_session(
                         "Olive", "olive@example.test", "sub-olive", oidc_iss)),
                     oidc_principal, false});
    const std::string saml_entity = "https://idp.example.test/saml";
    const auto saml_principal = saml::saml_principal_id(saml_entity, "sam@example.test");
    grant(saml_principal);
    cases.push_back({"SAML session",
                     ExecutionOwnerRig::cookie(
                         r.auth_mgr.create_saml_session("sam@example.test", saml_entity)),
                     saml_principal, false});
    // A federated principal whose only grant is through a management group is narrowed like bob.
    const auto saml_group_principal = saml::saml_principal_id(saml_entity, "gail@example.test");
    REQUIRE(r.mgmt.assign_role({r.bob_group, "user", saml_group_principal, "ExecutionReader5557"})
                .has_value());
    cases.push_back({"SAML session, management-group grant",
                     ExecutionOwnerRig::cookie(
                         r.auth_mgr.create_saml_session("gail@example.test", saml_entity)),
                     saml_group_principal, true});
    // dan holds no Execution:Read of his own: only the elevation admits him.
    const auto elevated = r.cookie_session("dan");
    REQUIRE(r.auth_mgr.elevate_session(elevated, std::chrono::seconds(600)).has_value());
    cases.push_back({"JIT-elevated session", ExecutionOwnerRig::cookie(elevated), "dan", false});
    cases.push_back({"MCP-tier token, global grant", ExecutionOwnerRig::bearer(r.creds.mcp_mina),
                     "mina", false});
    cases.push_back({"MCP-tier token, management-group grant",
                     ExecutionOwnerRig::bearer(r.creds.mcp_bob), "bob", true});

    for (const auto& k : cases) {
        INFO(k.name);
        const auto expected = r.fleet_scope(k.headers);
        REQUIRE(expected.admitted);
        // Pinned apart from the comparison below, which reads nullopt == nullopt for every
        // unfiltered kind: a kind that lost its grant or gained a narrowing fails here.
        CHECK(expected.agents.has_value() == k.engaged);
        const auto got = recheck(r, k.headers, k.principal);
        CHECK(got.credential == auth::CredentialCheck::kValid);
        REQUIRE(got.scope.has_value());
        CHECK(got.scope->has_value() == k.engaged);
        CHECK(agents_of(*got.scope) == expected.agents);
        if (k.engaged)
            CHECK(agents_of(*got.scope) == std::optional<Agents>(Agents{"a1"}));
    }
}

TEST_CASE("stream_authority: the credential precedence is revalidate_stream's, fall-through included",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    // A dead cookie and a live bearer token: a fresh request authenticates through the token.
    auto headers = ExecutionOwnerRig::bearer(r.creds.mina);
    headers["Cookie"] = "yuzu_session=" + std::string(64, 'a');
    const auto got = recheck(r, headers, "mina");
    CHECK(got.credential == auth::CredentialCheck::kValid);
    REQUIRE(got.scope.has_value());
    // An oversized cookie is a hard refusal, exactly as resolve_session treats it.
    auto oversized = ExecutionOwnerRig::bearer(r.creds.mina);
    oversized["Cookie"] = "yuzu_session=" + std::string(65, 'a');
    CHECK(recheck(r, oversized, "mina").credential == auth::CredentialCheck::kRevoked);
    // No credential at all.
    CHECK(recheck(r, {}, "mina").credential == auth::CredentialCheck::kRevoked);
}

TEST_CASE("stream_authority: a revoked, rebound or unknown credential is kRevoked with no scope",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    const auto token = r.mint("mina");
    const auto headers = ExecutionOwnerRig::bearer(token);
    REQUIRE(recheck(r, headers, "mina").credential == auth::CredentialCheck::kValid);

    // The stream was admitted for mina; the same bytes now authenticate as someone else.
    const auto rebound = recheck(r, headers, "bob");
    CHECK(rebound.credential == auth::CredentialCheck::kRevoked);
    REQUIRE_FALSE(rebound.scope.has_value());
    CHECK(rebound.scope.error() == authz::GateFailure::Unauthenticated);

    r.revoke_token(token);
    const auto gone = recheck(r, headers, "mina");
    CHECK(gone.credential == auth::CredentialCheck::kRevoked);
    REQUIRE_FALSE(gone.scope.has_value());
    CHECK(gone.scope.error() == authz::GateFailure::Unauthenticated);

    // A signed-out cookie session.
    const auto cookie_token = r.cookie_session("mina");
    const auto cookie = ExecutionOwnerRig::cookie(cookie_token);
    REQUIRE(recheck(r, cookie, "mina").credential == auth::CredentialCheck::kValid);
    r.sign_out(cookie_token);
    CHECK(recheck(r, cookie, "mina").credential == auth::CredentialCheck::kRevoked);
}

TEST_CASE("stream_authority: an unreadable session store is kIndeterminate, never a revocation",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    SessionStore sessions{r.pool};
    REQUIRE(sessions.is_open());
    const SessionStoreBinding binding{r.auth_mgr, &sessions};

    const auto cookie_token = r.cookie_session("mina");
    const auto cookie = ExecutionOwnerRig::cookie(cookie_token);
    REQUIRE(recheck(r, cookie, "mina").credential == auth::CredentialCheck::kValid);

    {
        yuzu::test::SqlFault store_gone{
            r.pool, "ALTER TABLE session_store.sessions RENAME TO sessions_gone_7815",
            "ALTER TABLE session_store.sessions_gone_7815 RENAME TO sessions"};
        store_gone.arm();
        // Past the stale-serve bound the cached entry is no longer trusted, so the recheck has
        // to ask the store, which cannot answer.
        r.auth_mgr.suppress_session_generation_poll_for_test();
        r.auth_mgr.age_session_generation_refresh_for_test(std::chrono::minutes(5));

        const auto got = recheck(r, cookie, "mina");
        CHECK(got.credential == auth::CredentialCheck::kIndeterminate);
        REQUIRE_FALSE(got.scope.has_value());
        CHECK(got.scope.error() == authz::GateFailure::Degraded);
        // The MCP pump's and workflow boundary's verdict is unchanged: fail closed.
        CHECK(r.auth->revalidate_stream(request_with(cookie), "mina",
                                        auth::CredentialReadMode::kAuthoritative) ==
              auth::CredentialCheck::kRevoked);
        // A live token beside the unreadable cookie still answers for itself.
        auto both = ExecutionOwnerRig::bearer(r.creds.mina);
        both["Cookie"] = cookie.at("Cookie");
        CHECK(recheck(r, both, "mina").credential == auth::CredentialCheck::kValid);
    }
    r.auth_mgr.expire_session_generation_poll_for_test();
    CHECK(recheck(r, cookie, "mina").credential == auth::CredentialCheck::kValid);
    // With the store readable again, a sign-out is still a definitive revocation.
    r.sign_out(cookie_token);
    CHECK(recheck(r, cookie, "mina").credential == auth::CredentialCheck::kRevoked);
}

// #7815 UP-7: a session served from a cache the database has not freshly confirmed must not reset
// the outage grace, or the 30 s cache bound and the grace add up.
TEST_CASE("stream_authority: a cookie served from an unrefreshed session cache rides the grace "
          "from the last database confirmation",
          "[pg][stream_authority][7815]") {
    namespace sr = yuzu::server::stream_revalidate;
    using namespace std::chrono_literals;
    using Act = sr::StreamAuthorityWatch::Action;
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    SessionStore sessions{r.pool};
    REQUIRE(sessions.is_open());
    const SessionStoreBinding binding{r.auth_mgr, &sessions};

    // An elevated session needs no store read for its scope; a plain one reads the grants.
    const bool elevated = GENERATE(false, true);
    CAPTURE(elevated);
    const std::string user = elevated ? "dan" : "mina";
    const auto token = r.cookie_session(user);
    if (elevated)
        REQUIRE(r.auth_mgr.elevate_session(token, 600s).has_value());
    const auto cookie = ExecutionOwnerRig::cookie(token);
    const auto req = std::make_shared<const httplib::Request>(request_with(cookie));

    std::chrono::steady_clock::time_point now{std::chrono::steady_clock::time_point{} + 1h};
    sr::StreamAuthorityWatch::Config cfg; // production tick, grace and lifetime
    cfg.tick_jitter_max = 0ms;
    cfg.grace_jitter_max = 0ms;
    auto api = sr::make_stream_authority_api(
        sr::recheck_via_auth_routes(*r.auth), {}, nullptr, [&now] { return now; }, cfg);
    const auto watch_for = [&] {
        return sr::make_stream_watch(api, req, user, {{"Execution", "Read"}}, {std::nullopt}, {});
    };
    // Only the session store fails: the grant reads behind the gate keep answering.
    yuzu::test::SqlFault no_generation{
        r.pool, "ALTER TABLE session_store.session_meta RENAME TO session_meta_gone",
        "ALTER TABLE session_store.session_meta_gone RENAME TO session_meta"};
    yuzu::test::SqlFault no_sessions{r.pool,
                                     "ALTER TABLE session_store.sessions RENAME TO sessions_gone",
                                     "ALTER TABLE session_store.sessions_gone RENAME TO sessions"};
    // Time passes for the watch and for the replica's session view alike.
    const auto elapse = [&](std::chrono::milliseconds by) {
        now += by;
        r.auth_mgr.age_session_generation_refresh_for_test(by);
        r.auth_mgr.expire_session_generation_poll_for_test();
    };

    SECTION("attached while healthy") {
        auto watch = watch_for();
        elapse(cfg.tick);
        REQUIRE(watch.on_pass().action == Act::kContinue);
        const auto confirmed = now;
        no_generation.arm();
        no_sessions.arm();

        elapse(12s);
        const auto stale = recheck(r, cookie, user);
        CHECK(stale.credential == auth::CredentialCheck::kValidStale);
        CHECK(stale.confirmation_age >= 12s);
        REQUIRE(stale.scope.has_value());
        const auto folded = api->recheck(*req, user, {{"Response", "Read"}, {"Execution", "Read"}});
        CHECK(folded.credential == auth::CredentialCheck::kValidStale);
        CHECK(folded.confirmation_age >= 12s);
        // Ordinary requests and the other revalidation callers are unchanged.
        CHECK(r.session_of(cookie).has_value());
        CHECK(r.auth->revalidate_stream(*req, user, auth::CredentialReadMode::kAuthoritative) ==
              auth::CredentialCheck::kValid);
        CHECK(watch.on_pass().action == Act::kContinue);

        // The view ages on the real clock too, so stay well clear of the deadline.
        elapse(std::chrono::duration_cast<std::chrono::milliseconds>(confirmed + 25s - now));
        CHECK(watch.on_pass().action == Act::kContinue);
        now += 6s; // no recheck is due: the deadline armed above closes it
        const auto closed = watch.on_pass();
        CHECK(closed.action == Act::kClose);
        CHECK(closed.reason == sr::StreamCloseReason::kAuthUnavailable);
    }
    SECTION("only the generation read fails: a session read from the store is confirmed") {
        REQUIRE(recheck(r, cookie, user).credential == auth::CredentialCheck::kValid);
        no_generation.arm();
        elapse(31s); // past the 30 s cache bound, so the session is read from the store
        const auto read = recheck(r, cookie, user);
        CHECK(read.credential == auth::CredentialCheck::kValid);
        CHECK(read.confirmation_age == 0ms);
    }
    SECTION("attached on an already unrefreshed cache") {
        // What the attach itself does: one validation, the last one the database answers.
        REQUIRE(recheck(r, cookie, user).credential == auth::CredentialCheck::kValid);
        no_generation.arm();
        no_sessions.arm();
        elapse(20s);
        auto watch = watch_for();
        elapse(11s); // past the 30 s cache bound: the first recheck cannot read the session
        const auto closed = watch.on_pass();
        CHECK(closed.action == Act::kClose);
        CHECK(closed.reason == sr::StreamCloseReason::kAuthUnavailable);
    }
}

TEST_CASE("stream_authority: a healthy session store never looks unconfirmed",
          "[pg][stream_authority][7815]") {
    namespace sr = yuzu::server::stream_revalidate;
    using namespace std::chrono_literals;
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    SessionStore sessions{r.pool};
    REQUIRE(sessions.is_open());
    const SessionStoreBinding binding{r.auth_mgr, &sessions};
    const auto token = r.cookie_session("mina");
    const auto cookie = ExecutionOwnerRig::cookie(token);
    const auto req = std::make_shared<const httplib::Request>(request_with(cookie));
    std::chrono::steady_clock::time_point now{std::chrono::steady_clock::time_point{} + 1h};
    sr::StreamAuthorityWatch::Config cfg;
    cfg.tick_jitter_max = 0ms;
    cfg.grace_jitter_max = 0ms;
    auto api = sr::make_stream_authority_api(
        sr::recheck_via_auth_routes(*r.auth), {}, nullptr, [&now] { return now; }, cfg);
    auto watch =
        sr::make_stream_watch(api, req, "mina", {{"Execution", "Read"}}, {std::nullopt}, {});
    for (int tick = 0; tick < 12; ++tick) { // two minutes, four grace windows
        CAPTURE(tick);
        now += cfg.tick;
        // Ten seconds since the last poll: this recheck polls, and the poll answers.
        r.auth_mgr.age_session_generation_refresh_for_test(cfg.tick);
        r.auth_mgr.expire_session_generation_poll_for_test();
        CHECK(watch.on_pass().action == sr::StreamAuthorityWatch::Action::kContinue);
    }
    CHECK(recheck(r, cookie, "mina").credential == auth::CredentialCheck::kValid);
    // Another caller holds the poll slot: a view a few seconds old is still confirmed.
    r.auth_mgr.suppress_session_generation_poll_for_test();
    r.auth_mgr.age_session_generation_refresh_for_test(2s);
    const auto lost = recheck(r, cookie, "mina");
    CHECK(lost.credential == auth::CredentialCheck::kValid);
    CHECK(lost.confirmation_age >= 2s);
}

TEST_CASE("stream_authority: a grant that no longer exists is a Forbidden scope on a valid credential",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    // dan authenticates and holds no Execution:Read.
    const auto got = recheck(r, ExecutionOwnerRig::bearer(r.creds.dan), "dan");
    CHECK(got.credential == auth::CredentialCheck::kValid);
    REQUIRE_FALSE(got.scope.has_value());
    CHECK(got.scope.error() == authz::GateFailure::Forbidden);
}

TEST_CASE("stream_authority: an unreadable tag store is Degraded, never a widened scope",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    const auto headers = ExecutionOwnerRig::bearer(r.creds.svc_a);
    REQUIRE(recheck(r, headers, "mina").scope.has_value());

    r.exec_sql("ALTER TABLE tag_store.tags RENAME TO tags_hidden_7815");
    const auto got = recheck(r, headers, "mina");
    r.exec_sql("ALTER TABLE tag_store.tags_hidden_7815 RENAME TO tags");
    CHECK(got.credential == auth::CredentialCheck::kValid);
    REQUIRE_FALSE(got.scope.has_value());
    CHECK(got.scope.error() == authz::GateFailure::Degraded);

    // And it recovers: the next recheck, with the store back, is the real scope again.
    const auto healed = recheck(r, headers, "mina");
    REQUIRE(healed.scope.has_value());
    CHECK(agents_of(*healed.scope) == std::optional<Agents>(Agents{"a1", "a2"}));
}

TEST_CASE("stream_authority: rechecking a cookie stream never slides the idle window",
          "[pg][stream_authority][idle][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    r.auth_mgr.set_session_inactivity(std::chrono::seconds(40));
    const auto token = r.cookie_session("mina");
    const auto cookie = ExecutionOwnerRig::cookie(token);
    const auto age_of_activity = [&] {
        const auto s = r.auth_mgr.validate_session(token, auth::SessionTouch::kNone);
        REQUIRE(s.has_value());
        return std::chrono::system_clock::now() - s->last_activity_at;
    };

    // 20 s idle, inside the 40 s window and past the 10 s touch granularity: a request would slide
    // it.
    r.auth_mgr.idle_session_for_test(token, std::chrono::milliseconds(20000));
    for (int i = 0; i < 5; ++i)
        REQUIRE(recheck(r, cookie, "mina").credential == auth::CredentialCheck::kValid);
    CHECK(age_of_activity() >= std::chrono::milliseconds(19900));

    // The control: a normal request through the gate slides it.
    REQUIRE(r.session_of(cookie).has_value());
    CHECK(age_of_activity() < std::chrono::seconds(10));

    // And the stream ends on idle exactly as a request would be refused: 50 s idle.
    r.auth_mgr.idle_session_for_test(token, std::chrono::milliseconds(50000));
    CHECK(recheck(r, cookie, "mina").credential == auth::CredentialCheck::kRevoked);
}

TEST_CASE("stream_authority: a recheck writes no audit row, for any caller class",
          "[pg][stream_authority][audit][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};

    // Denied token caller (dan), denied cookie caller, and a degraded read: three rows if the
    // gate's own audit were live.
    (void)recheck(r, ExecutionOwnerRig::bearer(r.creds.dan), "dan");
    (void)recheck(r, ExecutionOwnerRig::cookie(r.cookie_session("dan")), "dan");
    r.exec_sql("ALTER TABLE tag_store.tags RENAME TO tags_hidden_7815");
    (void)recheck(r, ExecutionOwnerRig::bearer(r.creds.svc_a), "mina");
    r.exec_sql("ALTER TABLE tag_store.tags_hidden_7815 RENAME TO tags");
    CHECK(r.audit("auth.fleet_read_required").empty());

    // The control: the loud gate on the same denied token caller DOES write its row, so the
    // marker did not outlive the recheck and the emptiness above is the marker's doing.
    const auto denied = r.fleet_scope(ExecutionOwnerRig::bearer(r.creds.dan));
    REQUIRE_FALSE(denied.admitted);
    CHECK(r.audit("auth.fleet_read_required").size() == 1);
}

TEST_CASE("stream_authority: the injected session cannot outlive the call or reach a request",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};

    // mina's recheck injects mina's session on this thread for the duration of the call only.
    REQUIRE(recheck(r, ExecutionOwnerRig::bearer(r.creds.mina), "mina").scope.has_value());

    // The next authentication on the same thread resolves ITS OWN request.
    CHECK_FALSE(r.session_of({}).has_value());
    const auto dan = r.session_of(ExecutionOwnerRig::bearer(r.creds.dan));
    REQUIRE(dan.has_value());
    CHECK(dan->username == "dan");
    {
        httplib::Response res;
        const auto req = request_with({});
        CHECK_FALSE(r.auth->require_auth(req, res).has_value());
        CHECK(res.status == 401);
    }
    // And a recheck that is refused (a revoked credential, which injects nothing) leaves no scope
    // behind either.
    const auto token = r.mint("mina");
    r.revoke_token(token);
    REQUIRE(recheck(r, ExecutionOwnerRig::bearer(token), "mina").credential ==
            auth::CredentialCheck::kRevoked);
    CHECK_FALSE(r.session_of({}).has_value());

    // A request cannot ask for the injected path: the credential headers it controls are the
    // only input the gates read, and a header naming the mechanism changes nothing.
    auto spoof = ExecutionOwnerRig::bearer(r.creds.dan);
    spoof["X-Yuzu-Stream-Recheck"] = "1";
    spoof["X-Yuzu-Injected-Session"] = "mina";
    const auto spoofed = r.fleet_scope(spoof);
    CHECK_FALSE(spoofed.admitted);
    CHECK(spoofed.status == 403);
}

TEST_CASE("stream_authority: a stale legacy-open view is Degraded, never a lost grant",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    r.rbac.set_rbac_enabled(false);
    // dan holds no grant: he is admitted only because enforcement is off.
    const auto dan = ExecutionOwnerRig::bearer(r.creds.dan);
    const auto fresh = recheck(r, dan, "dan");
    REQUIRE(fresh.scope.has_value());
    CHECK_FALSE(fresh.scope->has_value());
    // bob holds a management-group grant: unfiltered too while enforcement is off, and narrowed
    // (not refused) by a gate that skips the legacy-open arm.
    const auto bob = ExecutionOwnerRig::bearer(r.creds.bob);
    const auto bob_fresh = recheck(r, bob, "bob");
    REQUIRE(bob_fresh.scope.has_value());
    CHECK_FALSE(bob_fresh.scope->has_value());

    // The generation row turns unreadable, so no refresh lands, and the view ages past its bound.
    r.exec_sql("ALTER TABLE rbac_store.rbac_meta RENAME TO rbac_meta_gone");
    r.rbac.age_refresh_state_for_test(std::chrono::seconds(60));
    REQUIRE(rbac_enforcement_label(&r.rbac) == RbacEnforcementLabel::kDegraded);

    const auto stale = recheck(r, dan, "dan");
    CHECK(stale.credential == auth::CredentialCheck::kValid);
    CHECK_FALSE(stale.scope.has_value());
    if (!stale.scope.has_value())
        CHECK(stale.scope.error() == authz::GateFailure::Degraded);
    const auto bob_stale = recheck(r, bob, "bob");
    REQUIRE(bob_stale.scope.has_value());
    CHECK(bob_stale.scope->has_value());
    CHECK(bob_stale.narrowed_on_stale_view);
    CHECK_FALSE(bob_fresh.narrowed_on_stale_view);
}

TEST_CASE("stream_authority: a caller that attached narrowed on a stale view is not cycled",
          "[pg][stream_authority][7815]") {
    namespace sr = yuzu::server::stream_revalidate;
    using namespace std::chrono_literals;
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    r.rbac.set_rbac_enabled(false);
    r.exec_sql("ALTER TABLE rbac_store.rbac_meta RENAME TO rbac_meta_gone");
    r.rbac.age_refresh_state_for_test(std::chrono::seconds(60));
    const auto bob = ExecutionOwnerRig::bearer(r.creds.bob);
    const auto attached = recheck(r, bob, "bob");
    REQUIRE(attached.scope.has_value());
    REQUIRE(attached.narrowed_on_stale_view);

    std::chrono::steady_clock::time_point now{std::chrono::steady_clock::time_point{} + 1h};
    sr::StreamAuthorityWatch::Config cfg;
    cfg.tick_jitter_max = 0ms;
    cfg.grace_jitter_max = 0ms;
    auto api = sr::make_stream_authority_api(
        sr::recheck_via_auth_routes(*r.auth), {}, nullptr, [&now] { return now; }, cfg);
    auto watch =
        sr::make_stream_watch(api, std::make_shared<const httplib::Request>(request_with(bob)),
                              "bob", {{"Execution", "Read"}}, {*attached.scope}, {});
    for (int tick = 0; tick < 12; ++tick) { // two minutes, four grace windows
        CAPTURE(tick);
        now += cfg.tick;
        CHECK(watch.on_pass().action == sr::StreamAuthorityWatch::Action::kContinue);
    }
}

TEST_CASE("stream_authority: a recheck of two targets reads the credential once, and one target's "
          "failure hides nothing on the other",
          "[pg][stream_authority][7815]") {
    namespace sr = yuzu::server::stream_revalidate;
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    int reads = 0;
    r.auth->set_after_stream_credential_read_for_test([&reads] { ++reads; });
    const auto run = sr::recheck_via_auth_routes(*r.auth);
    const std::vector<sr::ScopeTarget> targets{{"Execution", "Read"}, {"Execution", "Read"}};

    const auto healthy =
        run(request_with(ExecutionOwnerRig::bearer(r.creds.mina)), "mina", targets);
    CHECK(reads == 1);
    CHECK(healthy.credential == auth::CredentialCheck::kValid);
    CHECK(healthy.scopes.size() == 2);

    // The first gate throws; dan holds no Execution:Read, so the second is a refusal.
    int gates = 0;
    r.auth->set_recheck_gate_hooks_for_test(
        [&gates] {
            if (++gates == 1)
                throw std::runtime_error("gate threw");
        },
        {});
    const auto mixed = run(request_with(ExecutionOwnerRig::bearer(r.creds.dan)), "dan", targets);
    CHECK(mixed.credential == auth::CredentialCheck::kValid);
    REQUIRE(mixed.scopes.size() == 2);
    CHECK(mixed.scopes[0].answer == sr::ScopeAnswer::kDegraded);
    CHECK(mixed.scopes[1].answer == sr::ScopeAnswer::kForbidden);
    r.auth->set_recheck_gate_hooks_for_test({}, {});
    r.auth->set_after_stream_credential_read_for_test({});
}

TEST_CASE("session cache: a reader between a found generation change and the clear is not told the "
          "view is fresh",
          "[pg][session_generation][stream_authority][7815]") {
    using namespace std::chrono_literals;
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    SessionStore sessions{r.pool};
    REQUIRE(sessions.is_open());
    const SessionStoreBinding binding{r.auth_mgr, &sessions};
    const auto token = r.cookie_session("mina");
    const auto validate = [&](std::chrono::milliseconds* age) {
        return r.auth_mgr.validate_session(token, auth::SessionTouch::kNone, nullptr, age)
            .has_value();
    };
    std::chrono::milliseconds age{0};
    REQUIRE(validate(&age));
    (void)r.cookie_session("dan"); // moves the durable generation
    r.auth_mgr.age_session_generation_refresh_for_test(10s);
    r.auth_mgr.expire_session_generation_poll_for_test();
    std::optional<std::chrono::milliseconds> seen;
    r.auth_mgr.set_before_session_cache_clear_for_test([&] {
        std::chrono::milliseconds inner{0};
        if (validate(&inner)) // served from the cache the change has not yet dropped
            seen = inner;
    });
    REQUIRE(validate(&age));
    r.auth_mgr.set_before_session_cache_clear_for_test({});
    REQUIRE(seen.has_value());
    CHECK(*seen >= 10s);
}

TEST_CASE("stream_authority: a stale legacy-open view downgrades only a narrowed admit and a "
          "refusal",
          "[stream_authority][7815]") {
    using authz::GateFailure;
    using Answer = std::expected<authz::VisibleSet, GateFailure>;
    const auto refused = [](GateFailure f) {
        return Answer{std::unexpected(f)};
    };
    CHECK_FALSE(authz::stale_view_unreliable(Answer{authz::VisibleSet{}}));
    CHECK(authz::stale_view_unreliable(
        Answer{authz::VisibleSet{std::unordered_set<std::string>{"a1"}}}));
    CHECK(
        authz::stale_view_unreliable(Answer{authz::VisibleSet{std::unordered_set<std::string>{}}}));
    CHECK(authz::stale_view_unreliable(refused(GateFailure::Forbidden)));
    CHECK_FALSE(authz::stale_view_unreliable(refused(GateFailure::Unauthenticated)));
    CHECK_FALSE(authz::stale_view_unreliable(refused(GateFailure::Degraded)));
    CHECK_FALSE(authz::stale_view_unreliable(refused(GateFailure::InvariantViolated)));
}

TEST_CASE("stream_authority: a view that goes stale or recovers while the gate reads is still "
          "seen",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    r.rbac.set_rbac_enabled(false);
    // dan is refused and bob is narrowed by a gate that skips the legacy-open arm.
    const auto user = GENERATE(as<std::string>{}, "dan", "bob");
    CAPTURE(user);
    const auto headers = ExecutionOwnerRig::bearer(user == "dan" ? r.creds.dan : r.creds.bob);
    const auto go_stale = [&r] {
        r.exec_sql("ALTER TABLE rbac_store.rbac_meta RENAME TO rbac_meta_gone");
        r.rbac.age_refresh_state_for_test(std::chrono::seconds(60));
    };
    const auto recover = [&r] {
        r.exec_sql("ALTER TABLE rbac_store.rbac_meta_gone RENAME TO rbac_meta");
        r.rbac.age_refresh_state_for_test(std::chrono::seconds(60));
    };
    StreamAuthority answer;
    SECTION("goes stale after the first sample") {
        REQUIRE(rbac_enforcement_label(&r.rbac) == RbacEnforcementLabel::kDisabled);
        r.auth->set_recheck_gate_hooks_for_test(go_stale, {});
        answer = recheck(r, headers, user);
        CHECK(rbac_enforcement_label(&r.rbac) == RbacEnforcementLabel::kDegraded);
    }
    SECTION("recovers before the second sample") {
        go_stale();
        REQUIRE(rbac_enforcement_label(&r.rbac) == RbacEnforcementLabel::kDegraded);
        r.auth->set_recheck_gate_hooks_for_test({}, recover);
        answer = recheck(r, headers, user);
        CHECK(rbac_enforcement_label(&r.rbac) == RbacEnforcementLabel::kDisabled);
    }
    r.auth->set_recheck_gate_hooks_for_test({}, {});
    CHECK(answer.credential == auth::CredentialCheck::kValid);
    if (user == "dan") {
        REQUIRE_FALSE(answer.scope.has_value());
        CHECK(answer.scope.error() == authz::GateFailure::Degraded);
    } else {
        REQUIRE(answer.scope.has_value());
        CHECK(answer.narrowed_on_stale_view);
    }
}

TEST_CASE("stream_authority: rechecking a service-scoped token does not count another capped "
          "session",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    yuzu::MetricsRegistry metrics; // declared first: the rig's AuthManager points at it
    ExecutionOwnerRig r{db.dsn()};
    r.auth_mgr.set_metrics_registry(&metrics);
    auto& capped = metrics.counter("yuzu_auth_service_token_role_capped_total");

    const auto svc = ExecutionOwnerRig::bearer(r.creds.svc_a);
    REQUIRE(r.session_of(svc).has_value());
    REQUIRE(capped.value() == 1.0); // a request counts its session
    for (int i = 0; i < 3; ++i)
        CHECK(recheck(r, svc, "mina").credential == auth::CredentialCheck::kValid);
    CHECK(capped.value() == 1.0);
}

TEST_CASE("stream_authority: a token revoked behind the store's cache is kRevoked at once",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    const auto mina = ExecutionOwnerRig::bearer(r.creds.mina);
    REQUIRE(r.session_of(mina).has_value()); // a request warms the 60 s token cache
    // Revoked by another replica: this process's cache is not told.
    {
        // The token store lives in its own database, so this opens its own side connection.
        yuzu::server::pg::PgConn conn{PQconnectdb(r.api_tokens.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult res{PQexec(
            conn.get(),
            "UPDATE api_token_store.api_tokens SET revoked = TRUE WHERE principal_id = 'mina'")};
        REQUIRE(res.ok());
    }
    CHECK(recheck(r, mina, "mina").credential == auth::CredentialCheck::kRevoked);
}

TEST_CASE("make_stream_watch: a stopping server does not start the next target's reads",
          "[pg][stream_authority][7815]") {
    namespace sr = yuzu::server::stream_revalidate;
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    std::chrono::steady_clock::time_point now{std::chrono::steady_clock::time_point{} +
                                              std::chrono::hours(1)};
    sr::StreamAuthorityWatch::Config cfg;
    cfg.tick_jitter_max = std::chrono::milliseconds(0);
    auto api = sr::make_stream_authority_api(
        sr::recheck_via_auth_routes(*r.auth), {}, nullptr, [&now] { return now; }, cfg);
    auto req = std::make_shared<const httplib::Request>(
        request_with(ExecutionOwnerRig::bearer(r.creds.mina)));
    // The second attach scope is deliberately not what the gate answers, so a recheck that reads
    // both targets closes the stream; one that stops between them reports "unknown" instead.
    const std::vector<sr::ScopeTarget> targets{{"Execution", "Read"}, {"Execution", "Read"}};
    const std::vector<sr::ScopeSet> attach{std::nullopt, std::unordered_set<std::string>{}};
    bool stopping = false;
    auto make = [&] {
        return sr::make_stream_watch(api, req, "mina", targets, attach,
                                     [&stopping] { return stopping; });
    };
    auto running = make();
    auto draining = make();
    now += cfg.tick;
    CHECK(running.on_pass().action == sr::StreamAuthorityWatch::Action::kClose);
    stopping = true;
    CHECK(draining.on_pass().action == sr::StreamAuthorityWatch::Action::kContinue);

    // What the first target already answered still counts: here it differs from the attach-time
    // scope, so the stream closes although the second target was never read.
    auto answered = sr::make_stream_watch(api, req, "mina", targets,
                                          {std::unordered_set<std::string>{}, std::nullopt},
                                          [&stopping] { return stopping; });
    now += cfg.tick;
    const auto closed = answered.on_pass();
    CHECK(closed.action == sr::StreamAuthorityWatch::Action::kClose);
    CHECK(closed.reason == sr::StreamCloseReason::kAuthorityChanged);
}

TEST_CASE("make_stream_watch: a service-scoped stream closes when its creating account is "
          "inactive, and rides the grace only while that account cannot be read",
          "[pg][stream_authority][minter]") {
    namespace sr = yuzu::server::stream_revalidate;
    using namespace std::chrono_literals;
    using Act = sr::StreamAuthorityWatch::Action;
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    std::chrono::steady_clock::time_point now{std::chrono::steady_clock::time_point{} + 1h};
    sr::StreamAuthorityWatch::Config cfg; // production tick, grace and lifetime
    cfg.tick_jitter_max = 0ms;
    cfg.grace_jitter_max = 0ms;
    auto api = sr::make_stream_authority_api(
        sr::recheck_via_auth_routes(*r.auth), {}, nullptr, [&now] { return now; }, cfg);
    const auto req = std::make_shared<const httplib::Request>(
        request_with(ExecutionOwnerRig::bearer(r.creds.svc_a)));
    const sr::ScopeSet attached{std::unordered_set<std::string>{"a1", "a2"}};
    auto watch = sr::make_stream_watch(api, req, "mina", {{"Execution", "Read"}}, {attached}, {});

    // Control: the creating account is active, so the stream goes on.
    now += cfg.tick;
    REQUIRE(watch.on_pass().action == Act::kContinue);

    SECTION("the account is deactivated: closed at once, never a grace") {
        REQUIRE(r.auth_mgr.remove_user("mina"));
        now += cfg.tick;
        const auto closed = watch.on_pass();
        CHECK(closed.action == Act::kClose);
        CHECK(closed.reason == sr::StreamCloseReason::kAuthorityChanged);
        CHECK(closed.cause == sr::StreamCloseCause::kForbidden);
    }
    SECTION("the account cannot be read: the grace, then closed as unavailable") {
        // The rig keeps accounts in memory; an account store is bound here so its read can fail.
        yuzu::test::AuthDbPg accounts;
        r.auth_mgr.set_auth_db(accounts.get());
        // Unbinds before `accounts` is destroyed, also when a REQUIRE unwinds.
        const struct AuthDbUnbind {
            auth::AuthManager& mgr;
            ~AuthDbUnbind() { mgr.set_auth_db(nullptr); }
        } unbind{r.auth_mgr};
        REQUIRE(r.auth_mgr.upsert_user("mina", "correct-horse-battery-staple", auth::Role::user));
        yuzu::test::SqlFault unreadable{accounts.pool(), "ALTER TABLE auth.users RENAME TO users_gone",
                                        "ALTER TABLE auth.users_gone RENAME TO users"};
        // Control: with the account store bound and healthy the stream goes on, so the grace and
        // the close below are caused by the fault and not by the binding.
        now += cfg.tick;
        REQUIRE(watch.on_pass().action == Act::kContinue);
        const auto healthy = now;
        unreadable.arm();
        now += cfg.tick;
        CHECK(watch.on_pass().action == Act::kContinue); // an outage is not a revocation
        now = healthy + cfg.grace + 1s;
        const auto closed = watch.on_pass();
        CHECK(closed.action == Act::kClose);
        CHECK(closed.reason == sr::StreamCloseReason::kAuthUnavailable);
        CHECK(closed.cause == sr::StreamCloseCause::kDegradedGraceExpired);
    }
}

TEST_CASE("stream_authority: an engine token is valid while its principal is Active and revoked "
          "once it is not",
          "[pg][stream_authority][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    yuzu::MetricsRegistry metrics; // declared first: the rig's AuthManager points at it
    ExecutionOwnerRig r{db.dsn()};
    yuzu::test::OwnerEngineCreds engines{r, metrics};
    const auto token = ExecutionOwnerRig::bearer(engines.mint("engine:rig", "ExecutionReader5557"));

    const auto live = recheck(r, token, "engine:rig");
    CHECK(live.credential == auth::CredentialCheck::kValid);
    REQUIRE(live.scope.has_value());

    REQUIRE(engines.store().revoke("engine:rig").has_value());
    const auto gone = recheck(r, token, "engine:rig");
    CHECK(gone.credential == auth::CredentialCheck::kRevoked);
    CHECK_FALSE(gone.scope.has_value());
}

// A recheck reads the request again, so a token beside an unreadable cookie answers for it. That is
// neither a confirmation of the cookie stream nor evidence that anything was revoked.
TEST_CASE("stream_authority: a token answering for a cookie that cannot be read rides the grace",
          "[pg][stream_authority][7815]") {
    namespace sr = yuzu::server::stream_revalidate;
    using namespace std::chrono_literals;
    using Act = sr::StreamAuthorityWatch::Action;
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    SessionStore sessions{r.pool};
    REQUIRE(sessions.is_open());
    const SessionStoreBinding binding{r.auth_mgr, &sessions};

    const auto token = r.cookie_session("mina");
    auto both = ExecutionOwnerRig::cookie(token);
    both["Authorization"] = "Bearer " + r.creds.mina;
    const auto req = std::make_shared<const httplib::Request>(request_with(both));
    const auto admitted = r.session_of(both);
    REQUIRE(admitted);
    REQUIRE(admitted->api_token_id.empty()); // the attach is on the cookie

    std::chrono::steady_clock::time_point now{std::chrono::steady_clock::time_point{} + 1h};
    sr::StreamAuthorityWatch::Config cfg; // production tick, grace and lifetime
    cfg.tick_jitter_max = 0ms;
    cfg.grace_jitter_max = 0ms;
    auto api = sr::make_stream_authority_api(
        sr::recheck_via_auth_routes(*r.auth), {}, nullptr, [&now] { return now; }, cfg);
    auto watch = sr::make_stream_watch(api, req, "mina", {{"Execution", "Read"}}, {std::nullopt},
                                       {}, stream_attach::credential_id(*admitted));

    // Both credentials alive: the recheck is answered by the admitted one and the stream goes on.
    now += cfg.tick;
    REQUIRE(watch.on_pass().action == Act::kContinue);
    const auto confirmed = now;

    // The cache is dropped (a newer write generation) and the session rows cannot be read.
    yuzu::test::SqlFault no_sessions{r.pool,
                                     "ALTER TABLE session_store.sessions RENAME TO sessions_gone",
                                     "ALTER TABLE session_store.sessions_gone RENAME TO sessions"};
    r.exec_sql("UPDATE session_store.session_meta SET value = (value::bigint + 1)::text "
               "WHERE key = 'write_generation'");
    no_sessions.arm();
    r.auth_mgr.expire_session_generation_poll_for_test();
    const auto read = recheck(r, both, "mina");
    REQUIRE(read.credential == auth::CredentialCheck::kValid); // the token answers
    REQUIRE(read.unread_cookie_age.has_value());

    now += cfg.tick;
    REQUIRE(watch.on_pass().action == Act::kContinue);

    SECTION("the token never resets the grace") {
        now = confirmed + cfg.grace + 1s;
        const auto closed = watch.on_pass();
        CHECK(closed.action == Act::kClose);
        CHECK(closed.reason == sr::StreamCloseReason::kAuthUnavailable);
    }
    SECTION("the cookie is confirmed again, then ends for good") {
        no_sessions.repair();
        r.auth_mgr.expire_session_generation_poll_for_test();
        now += cfg.tick;
        REQUIRE(watch.on_pass().action == Act::kContinue);
        now += cfg.tick; // past the first grace deadline: the confirmation reset it
        REQUIRE(watch.on_pass().action == Act::kContinue);

        r.sign_out(token);
        CHECK_FALSE(recheck(r, both, "mina").unread_cookie_age.has_value());
        now += cfg.tick;
        const auto closed = watch.on_pass();
        CHECK(closed.action == Act::kClose);
        CHECK(closed.reason == sr::StreamCloseReason::kCredentialRevoked);
    }
}

TEST_CASE("stream credential: a service-scoped token's stream is no longer admitted once its "
          "creating account is removed",
          "[pg][events][stream_recheck][minter]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    const auto headers = ExecutionOwnerRig::bearer(r.creds.svc_a);
    const auto before = recheck(r, headers, "mina");
    REQUIRE(before.credential == auth::CredentialCheck::kValid);
    REQUIRE(before.scope.has_value());
    REQUIRE(r.auth_mgr.remove_user("mina"));
    const auto after = recheck(r, headers, "mina");
    // The token itself still resolves; the scope is what is refused, which closes the stream.
    CHECK(after.credential == auth::CredentialCheck::kValid);
    REQUIRE_FALSE(after.scope.has_value());
    CHECK(after.scope.error() == authz::GateFailure::Forbidden);
}
