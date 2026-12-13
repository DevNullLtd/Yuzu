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

#include "test_execution_owner_scope_rig.hpp"
#include "test_principal_lock_gate.hpp"

#include "session_store.hpp"

#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <chrono>
#include <optional>
#include <string>
#include <vector>

using namespace yuzu::server;
using yuzu::test::ExecutionOwnerRig;
using Agents = std::vector<std::string>;

namespace {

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
    r.auth_mgr.set_session_store(&sessions);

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
    r.auth_mgr.set_session_store(nullptr);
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
    r.auth_mgr.set_session_inactivity(std::chrono::seconds(2));
    const auto token = r.cookie_session("mina");
    const auto cookie = ExecutionOwnerRig::cookie(token);
    const auto age_of_activity = [&] {
        const auto s = r.auth_mgr.validate_session(token, auth::SessionTouch::kNone);
        REQUIRE(s.has_value());
        return std::chrono::system_clock::now() - s->last_activity_at;
    };

    // 1.5 s idle, inside the 2 s window and past the touch granularity: a request would slide it.
    r.auth_mgr.idle_session_for_test(token, std::chrono::milliseconds(1500));
    for (int i = 0; i < 5; ++i)
        REQUIRE(recheck(r, cookie, "mina").credential == auth::CredentialCheck::kValid);
    CHECK(age_of_activity() >= std::chrono::milliseconds(1400));

    // The control: a normal request through the gate slides it.
    REQUIRE(r.session_of(cookie).has_value());
    CHECK(age_of_activity() < std::chrono::milliseconds(500));

    // And the stream ends on idle exactly as a request would be refused: 2.7 s idle.
    r.auth_mgr.idle_session_for_test(token, std::chrono::milliseconds(2700));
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
