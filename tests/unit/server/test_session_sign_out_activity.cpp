/**
 * test_session_sign_out_activity.cpp -- sign-out while the session store is unreadable, which
 * requests count as session activity, and what a held stream's credential check
 * (`AuthRoutes::stream_authority`) answers for a cookie session in each of those states. Driven
 * through the real AuthRoutes (the shared real-gate rig) and a durable SessionStore.
 */

#include "../test_log_capture.hpp"
#include <yuzu/server/auth.hpp>
#include "audit_store.hpp"
#include "auth_routes.hpp"
#include "credential_change_owner.hpp"
#include "mfa_disable_owner.hpp"
#include "rbac_store.hpp"
#include "request_activity.hpp"
#include "request_credential_pin.hpp"
#include "test_analytics_pg_helper.hpp"
#include "test_auth_db_pg_helper.hpp"
#include "test_auth_db_rbac_pg_template.hpp"
#include "same_site_write_gate.hpp"
#include "session_store.hpp"
#include "test_execution_owner_scope_rig.hpp"
#include "test_route_sink.hpp"
#include "unauthenticated_response.hpp"
#include "web_utils.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <libpq-fe.h>

#include <chrono>
#include <memory>
#include <string>
#include <vector>

using namespace yuzu::server;
using yuzu::test::ExecutionOwnerRig;
using Hdrs = ExecutionOwnerRig::Headers;

namespace {

constexpr auto kIdleWindow = std::chrono::seconds(600);

struct Streams {
    ExecutionOwnerRig& r;
    SessionStore sessions;
    yuzu::MetricsRegistry metrics;

    explicit Streams(ExecutionOwnerRig& rig) : r(rig), sessions(rig.pool) {
        REQUIRE(sessions.is_open());
        r.auth_mgr.set_session_store(&sessions);
        r.auth_mgr.set_session_inactivity(kIdleWindow);
    }
    // Unbinds before `sessions` is destroyed, also when a REQUIRE unwinds.
    ~Streams() { r.auth_mgr.set_session_store(nullptr); }
    Streams(const Streams&) = delete;
    Streams& operator=(const Streams&) = delete;

    /// The credential half of a held stream's re-check for this request: kRevoked closes the
    /// stream at once, kIndeterminate rides its grace window.
    auth::CredentialCheck check(const httplib::Request& req,
                                const std::string& principal = "mina") {
        return r.auth->stream_authority(req, principal, "Execution", "Read").credential;
    }

    auth::CredentialCheck check(const std::string& cookie) {
        httplib::Request req;
        req.headers.emplace("Cookie", "yuzu_session=" + cookie);
        return check(req);
    }

    std::string sql_value(const std::string& sql) {
        yuzu::server::pg::PgConn conn{PQconnectdb(r.dsn_.c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult res{PQexec(conn.get(), sql.c_str())};
        REQUIRE(res.status() == PGRES_TUPLES_OK);
        REQUIRE(PQntuples(res.get()) == 1);
        return PQgetvalue(res.get(), 0, 0);
    }

    void exec_sql(const std::string& sql) {
        yuzu::server::pg::PgConn conn{PQconnectdb(r.dsn_.c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult res{PQexec(conn.get(), sql.c_str())};
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    /// Advances the durable generation and forces the next read to poll it, so the validate cache
    /// is dropped.
    void drop_cache() {
        (void)sql_value("UPDATE session_store.session_meta SET value = (value::bigint + 1)::text "
                        "WHERE key = 'write_generation' RETURNING value");
        r.auth_mgr.expire_session_generation_poll_for_test();
    }

    /// Every session row read fails from here on; the test database is dropped afterwards.
    void make_sessions_unreadable() {
        exec_sql("ALTER TABLE session_store.sessions RENAME TO sessions_unreadable");
    }

    /// Moves the durable row's idle anchor back, leaving the validate cache alone.
    void age_row(std::chrono::seconds by) {
        const auto ms = std::to_string(std::chrono::milliseconds(by).count());
        (void)sql_value("UPDATE session_store.sessions SET last_activity_ms = last_activity_ms - " +
                        ms + " WHERE username = 'mina' RETURNING last_activity_ms");
    }

    std::string durable_last_activity() {
        return sql_value("SELECT last_activity_ms FROM session_store.sessions "
                         "WHERE username = 'mina'");
    }

    /// Makes mina's cookie session `by` older in idle terms: the durable row is moved back and
    /// the validate cache dropped, so the next read derives its anchor from that row.
    void age(std::chrono::seconds by) {
        age_row(by);
        drop_cache();
    }
};

/// `POST /logout` as server.cpp serves a cookie request: the pre-routing resolution, its answer
/// for an unresolved request, the same-site gate, then the real route.
struct SignOutRoute {
    Streams& st;
    yuzu::server::test::TestRouteSink sink;

    explicit SignOutRoute(Streams& streams) : st(streams) {
        st.r.cfg.https_enabled = false; // a plain listener, as the gate below is told
        st.r.auth->register_routes(sink);
    }

    std::unique_ptr<httplib::Response> post(const std::string& cookie,
                                            const std::string& origin = "http://yuzu.test",
                                            bool htmx = false) {
        std::unordered_map<std::string, std::string> headers{{"Cookie", "yuzu_session=" + cookie},
                                                             {"Host", "yuzu.test"}};
        if (!origin.empty())
            headers.emplace("Origin", origin);
        if (htmx)
            headers.emplace("HX-Request", "true");
        httplib::Request req;
        req.method = "POST";
        req.path = "/logout";
        for (const auto& [name, value] : headers)
            req.headers.emplace(name, value);
        auto res = std::make_unique<httplib::Response>();
        const auto session = st.r.auth->resolve_session_or_sign_out(req);
        if (!session) {
            respond_unauthenticated(
                unauthenticated_answer(req.path, htmx, AuthRoutes::session_unreadable(req)), req,
                *res);
            return res;
        }
        const yuzu::server::detail::SameSitePrincipalAuditFn audit =
            [this](const httplib::Request& r, const std::string& action, const std::string& result,
                   const yuzu::server::detail::SameSiteAuditPrincipal& p, const std::string& tt,
                   const std::string& tid, const std::string& detail) {
                return st.r.auth->audit_log_for_principal(r, action, result, p.id, p.role, tt, tid,
                                                          detail, p.cls);
            };
        if (yuzu::server::detail::apply_same_site_write_gate(req, *res, *session, {},
                                                             /*listener_is_tls=*/false, st.metrics,
                                                             audit))
            return res;
        return sink.dispatch("POST", "/logout", "", "application/json", headers);
    }
};

/// Keeps the real `/logout` handler, so a test can hand it the SAME request object the
/// pre-routing step read, as httplib does. `TestRouteSink::dispatch` builds its own.
struct LogoutCapture : yuzu::server::HttpRouteSink {
    Handler logout;
    void Get(const std::string&, Handler) override {}
    void Post(const std::string& pattern, Handler handler) override {
        if (pattern == "/logout")
            logout = std::move(handler);
    }
    void Put(const std::string&, Handler) override {}
    void Delete(const std::string&, Handler) override {}
    void Patch(const std::string&, Handler) override {}
    void Options(const std::string&, Handler) override {}
};

/// Who the durable `auth.logout` rows name.
std::vector<std::string> logout_principals(ExecutionOwnerRig& r) {
    AuditQuery q;
    q.action = "auth.logout";
    const auto rows = r.audit_store.query(q);
    REQUIRE(rows.has_value());
    std::vector<std::string> out;
    for (const auto& row : *rows)
        out.push_back(row.principal);
    return out;
}

bool cleared_cookie(const httplib::Response& res) {
    return res.get_header_value("Set-Cookie").find("Max-Age=0") != std::string::npos;
}

httplib::Request cookie_request(const std::string& session_token, const std::string& path) {
    httplib::Request req;
    req.method = "GET";
    req.path = path;
    req.headers.emplace("Cookie", "yuzu_session=" + session_token);
    return req;
}

} // namespace

TEST_CASE("stream credential: a session ended while the store is unreadable is revoked at once",
          "[pg][events][stream_recheck]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    using R = auth::CredentialCheck;
    const auto cookie = r.cookie_session("mina");
    const auto other = r.cookie_session("bob");
    const auto second = r.cookie_session("mina");
    REQUIRE(st.check(cookie) == R::kValid);
    REQUIRE(st.check(second) == R::kValid);
    const int how = GENERATE(0, 1, 2);
    const bool uncached = GENERATE(false, true);
    CAPTURE(how, uncached);
    if (uncached) {
        st.drop_cache();
        REQUIRE(r.auth_mgr.validate_session(other, auth::SessionTouch::kSlide).has_value()); // runs the poll
    }
    st.make_sessions_unreadable();
    // None of the durable deletes can succeed now.
    if (how == 0)
        CHECK_FALSE(r.auth_mgr.invalidate_session(cookie)); // /logout
    else if (how == 1)
        CHECK_FALSE(r.auth_mgr.invalidate_user_sessions("mina").db_persisted); // admin, SCIM
    else
        CHECK_FALSE(r.auth_mgr.upsert_user("mina", "correct-horse-battery-staple",
                                           auth::Role::admin)); // role change
    st.drop_cache(); // every later read is cold, and the store cannot answer it

    CHECK(st.check(cookie) == R::kRevoked);
    // Signing out one session leaves the account's other session its grace; the two
    // account-wide changes end it too.
    CHECK(st.check(second) == (how == 0 ? R::kIndeterminate : R::kRevoked));
    // Another account is untouched: still "unknown", so a 503 for its page and grace for it.
    bool unreadable = false;
    CHECK_FALSE(
        r.auth_mgr.validate_session(other, auth::SessionTouch::kNone, &unreadable).has_value());
    CHECK(unreadable);

    // And the page's own requests are sent to sign-in.
    auto poll = cookie_request(cookie, "/fragments/scope-list");
    poll.headers.emplace(kAutomaticRequestHeader, "1");
    httplib::Response gated;
    CHECK_FALSE(r.auth->require_auth(poll, gated).has_value());
    CHECK(gated.status == 401);
}

TEST_CASE("sign-out: POST /logout works while the session store is unreadable, and this server "
          "then refuses the session",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    auth::AuthManager other; // another server on the same store
    other.set_session_store(&st.sessions);
    const auto cookie = r.cookie_session("mina");
    const auto kept = r.cookie_session("mina");
    REQUIRE(st.check(cookie) == auth::CredentialCheck::kValid);
    const std::string count = "SELECT count(*) FROM session_store.sessions";
    const auto rows = std::stoi(st.sql_value(count));
    st.drop_cache();
    st.make_sessions_unreadable();

    // The cross-site rule applies to the unresolved session too.
    const auto cross = route.post(cookie, "http://evil.example");
    CHECK(cross->status == 403);
    CHECK(r.audit("auth.logout").empty());

    const auto own = route.post(cookie);
    CHECK(own->status == 503);
    CHECK_FALSE(own->has_header("Set-Cookie")); // kept for the retry
    CHECK(own->body.find("has signed the session out") != std::string::npos);
    CHECK(r.audit("auth.logout") == std::vector<std::string>{"partial|db_error=true"});
    CHECK(st.check(cookie) == auth::CredentialCheck::kRevoked);
    // A later failed account-wide revoke does not weaken the refusal.
    CHECK_FALSE(r.auth_mgr.invalidate_user_sessions("mina").db_persisted);

    // The store answers again; the row was never deleted.
    st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");
    st.drop_cache();
    CHECK(std::stoi(st.sql_value(count)) == rows);
    CHECK_FALSE(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value());
    // The other server never heard of it.
    CHECK(other.validate_session(cookie, auth::SessionTouch::kSlide).has_value());
    CHECK(r.auth_mgr.validate_session(kept, auth::SessionTouch::kSlide).has_value());

    // The retry still deletes the row.
    const auto retry = route.post(cookie);
    CHECK(retry->status == 200);
    CHECK(cleared_cookie(*retry));
    CHECK(std::stoi(st.sql_value(count)) == rows - 1);
}

TEST_CASE("sign-out: a request that already found the session unreadable deletes without "
          "asking whether the row exists",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    const auto gone = r.cookie_session("mina");
    const auto also_gone = r.cookie_session("mina");
    const auto failing = r.cookie_session("mina");
    st.exec_sql("DELETE FROM session_store.sessions");
    const std::string generation =
        "SELECT value FROM session_store.session_meta WHERE key='write_generation'";
    // Asked first, the store answers "no such session": nothing is deleted and nothing advances.
    const auto before = st.sql_value(generation);
    CHECK(r.auth_mgr.sign_out_session(gone, /*store_unreadable_this_request=*/false) ==
          auth::AuthManager::SignOut::kNoSession);
    CHECK(st.sql_value(generation) == before);
    // Not asked (the request already found the session unreadable), the delete is attempted at
    // once: an absent row reads as done and the delete advances the generation.
    CHECK(r.auth_mgr.sign_out_session(also_gone, /*store_unreadable_this_request=*/true) ==
          auth::AuthManager::SignOut::kDone);
    CHECK(st.sql_value(generation) != before);
    // A delete that fails is refused on this server (it admitted the cookie), never read as done.
    st.make_sessions_unreadable();
    const auto outcome =
        r.auth_mgr.sign_out_session(failing, /*store_unreadable_this_request=*/true);
    CHECK(outcome == auth::AuthManager::SignOut::kRefusedHere);
    st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");
}

TEST_CASE("sign-out: a store that answers again after pre-routing still names the signed-out "
          "account",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    LogoutCapture routes;
    r.auth->register_routes(routes);
    REQUIRE(routes.logout);
    const auto cookie = r.cookie_session("mina");
    httplib::Request req;
    req.method = "POST";
    req.path = "/logout";
    req.headers.emplace("Cookie", "yuzu_session=" + cookie);
    st.drop_cache();
    st.make_sessions_unreadable();
    REQUIRE(r.auth->resolve_session_or_sign_out(req).has_value());
    REQUIRE(AuthRoutes::session_unreadable(req));
    st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");

    httplib::Response res;
    routes.logout(req, res);
    CHECK(cleared_cookie(res));
    CHECK(logout_principals(r) == std::vector<std::string>{"mina"});
}

TEST_CASE("sign-out: a request that also carries another account's token never names that "
          "account",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    // Its own AuthRoutes, so the analytics event is observable too.
    yuzu::test::AnalyticsEventStorePg analytics;
    std::unique_ptr<oidc::OidcProvider> no_oidc;
    AuthRoutes auth{r.cfg,         r.auth_mgr,      &r.rbac, r.api_tokens.get(),
                    &r.audit_store, &r.mgmt,        &r.tags, analytics.get(),
                    r.oidc_mu,     no_oidc};
    LogoutCapture routes;
    auth.register_routes(routes);
    REQUIRE(routes.logout);
    const auto token = r.api_tokens->create_token("sign-out-other", "olga", /*expires_at=*/0);
    REQUIRE(token.has_value());
    const auto cookie = r.cookie_session("mina");
    httplib::Request req;
    req.method = "POST";
    req.path = "/logout";
    req.headers.emplace("Cookie", "yuzu_session=" + cookie);
    if (GENERATE(true, false))
        req.headers.emplace("Authorization", "Bearer " + *token);
    else
        req.headers.emplace("X-Yuzu-Token", *token);
    // Pre-routing cannot read the cookie and pins the request to the token; the store answers
    // again before the handler runs.
    const bool recovers = GENERATE(true, false);
    CAPTURE(recovers);
    st.drop_cache();
    st.make_sessions_unreadable();
    const yuzu::server::request_pin::RequestScope scope;
    REQUIRE(auth.resolve_session_or_sign_out(req).has_value());
    if (recovers)
        st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");

    httplib::Response res;
    routes.logout(req, res);
    CHECK(logout_principals(r) == std::vector<std::string>{recovers ? "mina" : ""});
    const auto events = analytics->query_recent(50);
    REQUIRE(events.has_value());
    int logout_events = 0;
    for (const auto& e : *events) {
        if (e.event_type != "auth.logout")
            continue;
        ++logout_events;
        CHECK(e.principal == (recovers ? "mina" : ""));
        CHECK(e.principal_role.empty() != recovers);
    }
    CHECK(logout_events == 1);
    if (!recovers)
        st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");
}

TEST_CASE("sign-out: a failed delete still names the signed-out account in its audit row",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    const auto cookie = r.cookie_session("mina");
    // Reads work, the delete does not.
    st.exec_sql("CREATE FUNCTION session_store.refuse_delete() RETURNS trigger LANGUAGE plpgsql "
                "AS 'BEGIN RAISE EXCEPTION ''no delete''; END'");
    st.exec_sql("CREATE TRIGGER refuse_delete BEFORE DELETE ON session_store.sessions FOR EACH "
                "ROW EXECUTE FUNCTION session_store.refuse_delete()");
    CHECK(route.post(cookie)->status == 503);
    CHECK(logout_principals(r) == std::vector<std::string>{"mina"});
    CHECK_FALSE(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value());
}

TEST_CASE("sign-out: a successful sign-out's audit row names the signed-out account",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    CHECK(route.post(r.cookie_session("mina"))->status == 200);
    CHECK(logout_principals(r) == std::vector<std::string>{"mina"});
}

TEST_CASE("sign-out: a cookie this server never admitted writes nothing, and is not sent to "
          "sign-in while the store is unreadable",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    auth::AuthManager other; // another server on the same store
    other.set_session_store(&st.sessions);
    const auto elsewhere = other.create_local_session_for_test("mina", auth::Role::user, false);
    REQUIRE_FALSE(elsewhere.empty());
    // With the record of admitted sessions full, a session minted here is not in it either.
    const bool record_full = GENERATE(false, true);
    std::string unrecorded;
    if (record_full) {
        r.auth_mgr.set_session_ledger_max_for_test(0);
        unrecorded = r.cookie_session("mina");
    }
    const std::string generation =
        "SELECT value FROM session_store.session_meta WHERE key = 'write_generation'";
    const std::string count = "SELECT count(*) FROM session_store.sessions";
    const auto rows = st.sql_value(count);
    st.drop_cache();
    const auto before = st.sql_value(generation);

    const bool store_down = GENERATE(false, true);
    const bool htmx = GENERATE(false, true);
    const auto origin = GENERATE(std::string{}, std::string{"http://evil.example"},
                                 std::string{"http://yuzu.test"});
    CAPTURE(record_full, store_down, htmx, origin);
    if (store_down)
        st.make_sessions_unreadable();

    // With the store down, a real session this server has no record of is no different from junk.
    std::vector<std::string> cookies{std::string(auth::kMaxSessionTokenLength, 'a')};
    if (store_down) {
        cookies.push_back(elsewhere);
        if (record_full)
            cookies.push_back(unrecorded);
    }
    for (const auto& cookie : cookies) {
        const auto res = route.post(cookie, origin, htmx);
        // The pre-routing answer: the handler is not reached.
        CHECK_FALSE(res->has_header("Set-Cookie"));
        if (store_down) {
            CHECK(res->status == 503);
            CHECK_FALSE(res->has_header("HX-Redirect"));
            CHECK_FALSE(res->has_header("Location"));
            CHECK(res->body.find("sign-out was not completed") != std::string::npos);
            CHECK(res->body.find("\"retry_after_ms\":5000") != std::string::npos);
        } else if (htmx) {
            CHECK(res->status == 401);
            CHECK(res->get_header_value("HX-Redirect") == "/home");
        } else {
            CHECK(res->status == 302);
        }
    }
    CHECK(r.audit("auth.logout").empty());
    CHECK(r.audit("csrf.denied").empty());
    CHECK(st.sql_value(generation) == before);
    if (store_down)
        st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");
    CHECK(st.sql_value(count) == rows);
}

TEST_CASE("sign-out: a server that never saw the session takes the sign-out while the store is "
          "unreadable, refuses the cookie afterwards, and a retry deletes the row",
          "[pg][events][stream_recheck][signout][unadmitted]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    auth::AuthManager other; // another server on the same store
    other.set_session_store(&st.sessions);
    const auto cookie = other.create_local_session_for_test("mina", auth::Role::user, false);
    REQUIRE_FALSE(cookie.empty());
    const std::string count = "SELECT count(*) FROM session_store.sessions";
    const auto rows = std::stoi(st.sql_value(count));
    st.make_sessions_unreadable();

    for (int attempt = 0; attempt < 2; ++attempt) {
        const auto res = route.post(cookie);
        CHECK(res->status == 503);
        CHECK_FALSE(res->has_header("Set-Cookie")); // kept for the retry
        CHECK(res->body.find("sign-out was not completed") != std::string::npos);
    }
    CHECK(r.audit("auth.logout").empty());

    st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");
    st.drop_cache();
    CHECK(std::stoi(st.sql_value(count)) == rows); // the row is still there
    CHECK_FALSE(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value());

    const auto retry = route.post(cookie);
    CHECK(retry->status == 200);
    CHECK(cleared_cookie(*retry));
    CHECK(std::stoi(st.sql_value(count)) == rows - 1);
    CHECK(logout_principals(r) == std::vector<std::string>{"mina"});
}

TEST_CASE("sign-out: an outage sign-out with a missing or foreign Origin records nothing",
          "[pg][events][stream_recheck][signout][unadmitted]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    auth::AuthManager other;
    other.set_session_store(&st.sessions);
    const auto cookie = other.create_local_session_for_test("mina", auth::Role::user, false);
    REQUIRE_FALSE(cookie.empty());
    const auto origin = GENERATE(std::string{}, std::string{"http://evil.example"});
    CAPTURE(origin);
    st.make_sessions_unreadable();
    CHECK(route.post(cookie, origin)->status == 503);
    st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");
    st.drop_cache();
    CHECK(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value()); // not refused
    CHECK(r.audit("csrf.denied").empty());
    CHECK(r.audit("auth.logout").empty());
}

TEST_CASE("sign-out: a full record of outage sign-outs keeps what it has and changes nothing for "
          "a further one",
          "[pg][events][stream_recheck][signout][unadmitted]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    auth::AuthManager other;
    other.set_session_store(&st.sessions);
    const auto first = other.create_local_session_for_test("mina", auth::Role::user, false);
    const auto second = other.create_local_session_for_test("mina", auth::Role::user, false);
    REQUIRE_FALSE(first.empty());
    REQUIRE_FALSE(second.empty());
    r.auth_mgr.set_unadmitted_sign_out_max_for_test(1);
    st.make_sessions_unreadable();
    CHECK(route.post(first)->status == 503);
    yuzu::test::LogCapture cap{spdlog::level::warn};
    CHECK(route.post(second)->status == 503);
    CHECK(route.post(second)->status == 503);
    cap.stop();
    const std::string full = "sessions not admitted here are held in memory, the limit";
    const auto at = cap.text().find(full);
    CHECK(at != std::string::npos);
    CHECK(cap.text().find(full, at + 1) == std::string::npos); // once, not per request

    st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");
    st.drop_cache();
    CHECK_FALSE(r.auth_mgr.validate_session(first, auth::SessionTouch::kSlide).has_value());
    CHECK(r.auth_mgr.validate_session(second, auth::SessionTouch::kSlide).has_value());

    // A completed retry frees the place.
    CHECK(route.post(first)->status == 200);
    const auto third = other.create_local_session_for_test("mina", auth::Role::user, false);
    st.make_sessions_unreadable();
    CHECK(route.post(third)->status == 503);
    st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");
    st.drop_cache();
    CHECK_FALSE(r.auth_mgr.validate_session(third, auth::SessionTouch::kSlide).has_value());
}

TEST_CASE("sign-out: an admitted session already deleted elsewhere is cleared and writes nothing",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    const std::string generation =
        "SELECT value FROM session_store.session_meta WHERE key = 'write_generation'";
    const auto cookie = r.cookie_session("mina");
    st.exec_sql("DELETE FROM session_store.sessions WHERE username = 'mina'");
    st.drop_cache();
    const auto before = st.sql_value(generation);
    const auto res = route.post(cookie);
    CHECK(res->status == 200);
    CHECK(cleared_cookie(*res));
    CHECK(st.sql_value(generation) == before); // no fleet-wide cache clear
    CHECK(r.audit("auth.logout").empty());
}

TEST_CASE("sign-out: no other way of ending a session refuses it once the store answers again",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    const auto cookie = r.cookie_session("mina");
    st.make_sessions_unreadable();
    const bool account_wide = GENERATE(true, false);
    CAPTURE(account_wide);
    if (account_wide)
        CHECK_FALSE(r.auth_mgr.invalidate_user_sessions("mina").db_persisted);
    else
        CHECK_FALSE(r.auth_mgr.invalidate_session(cookie)); // the undo of a refused sign-in
    st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");
    CHECK(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value());
}

TEST_CASE("stream credential: a revoke during a mint or a first admission leaves no grace on "
          "a later read",
          "[pg][events][stream_recheck][unreadable]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    const auto bystander = r.cookie_session("bob");
    auth::AuthManager other;
    other.set_session_store(&st.sessions);
    std::string cookie;
    SECTION("during the mint: the unguarded cache entry is then hit") {
        r.auth_mgr.set_mint_pre_cache_hook_for_test([&] {
            CHECK(r.auth_mgr.invalidate_user_sessions("mina").db_persisted);
            // Adopt the new generation now, so the next read is a cache hit.
            r.auth_mgr.expire_session_generation_poll_for_test();
            (void)r.auth_mgr.validate_session(bystander, auth::SessionTouch::kSlide);
        });
        cookie = r.cookie_session("mina");
        r.auth_mgr.set_mint_pre_cache_hook_for_test(nullptr);
        REQUIRE(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value()); // the cache hit
    }
    SECTION("during the first admission of a session minted elsewhere") {
        cookie = other.create_local_session_for_test("mina", auth::Role::user, false);
        r.auth_mgr.set_validate_pre_cache_hook_for_test(
            [&] { CHECK(r.auth_mgr.invalidate_user_sessions("mina").db_persisted); });
        REQUIRE(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value());
        r.auth_mgr.set_validate_pre_cache_hook_for_test(nullptr);
    }
    st.make_sessions_unreadable();
    st.drop_cache();
    bool unreadable = false;
    CHECK_FALSE(
        r.auth_mgr.validate_session(cookie, auth::SessionTouch::kNone, &unreadable).has_value());
    CHECK_FALSE(unreadable);
    // An untouched session keeps its grace.
    CHECK_FALSE(
        r.auth_mgr.validate_session(bystander, auth::SessionTouch::kNone, &unreadable).has_value());
    CHECK(unreadable);
}

TEST_CASE("stream credential: a session read as idle or gone gets no unreadable-store grace",
          "[pg][events][stream_recheck][idle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    using R = auth::CredentialCheck;
    const auto cookie = r.cookie_session("mina");
    REQUIRE(st.check(cookie) == R::kValid);
    const std::string gone = "DELETE FROM session_store.sessions WHERE username = 'mina'";
    const int how = GENERATE(0, 1, 2, 3, 4);
    CAPTURE(how);
    if (how == 0) { // the idle re-check of a cached copy finds no row
        r.auth_mgr.idle_session_for_test(cookie, std::chrono::seconds(700));
        st.exec_sql(gone);
        CHECK(st.check(cookie) == auth::CredentialCheck::kRevoked);
    } else if (how == 1) { // the row itself says idle
        st.age(std::chrono::seconds(700));
        CHECK(st.check(cookie) == auth::CredentialCheck::kRevoked);
        st.age_row(std::chrono::seconds(-700));
    } else if (how == 2) {
        st.exec_sql(gone);
        r.auth_mgr.drop_local_sessions_of_user("mina");
        REQUIRE(r.auth_mgr.revoke_elevation(cookie).has_value());
    } else if (how == 3) {
        st.exec_sql(gone);
        CHECK(r.auth_mgr.read_durable_mfa_proof(cookie, "mina").source ==
              auth::DurableMfaProof::Source::kAbsent);
    } else { // the proof stamp finds no row
        st.exec_sql(gone);
        CHECK(r.auth_mgr.stamp_session_mfa_proof(cookie, yuzu::server::LocalMfaProof{0, 1}) ==
              auth::AuthManager::MfaStampOutcome::kNoSession);
    }
    st.make_sessions_unreadable();
    st.drop_cache();
    CHECK(st.check(cookie) == auth::CredentialCheck::kRevoked);
}

TEST_CASE("stream credential: an elevation clear keeps the unreadable-store grace",
          "[pg][events][stream_recheck]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    const auto cookie = r.cookie_session("mina");
    REQUIRE(st.check(cookie) == auth::CredentialCheck::kValid);
    r.auth_mgr.drop_local_sessions_of_user("mina"); // the sessions survive this one
    st.make_sessions_unreadable();
    CHECK(st.check(cookie) == auth::CredentialCheck::kIndeterminate);
}

TEST_CASE("stream credential: a sign-out this replica has read is remembered when the store "
          "then fails",
          "[pg][events][stream_recheck]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    const auto cookie = r.cookie_session("mina");
    REQUIRE(st.check(cookie) == auth::CredentialCheck::kValid);
    // Another replica signs the session out: the row goes and the generation moves.
    st.exec_sql("DELETE FROM session_store.sessions WHERE username = 'mina'");
    st.drop_cache();
    CHECK(st.check(cookie) == auth::CredentialCheck::kRevoked);
    st.make_sessions_unreadable();
    CHECK(st.check(cookie) == auth::CredentialCheck::kRevoked);
}

TEST_CASE("stream credential: a session that does not fit the admitted-session record gets no "
          "unreadable-store grace",
          "[pg][events][stream_recheck]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    r.auth_mgr.set_session_ledger_max_for_test(0);
    const auto cookie = r.cookie_session("mina");
    REQUIRE(st.check(cookie) == auth::CredentialCheck::kValid); // a readable store serves it
    st.drop_cache();
    st.make_sessions_unreadable();
    CHECK(st.check(cookie) == auth::CredentialCheck::kRevoked);
}

TEST_CASE("stream credential: the check does not keep an idle session alive, and revokes it once "
          "it idles out",
          "[pg][events][stream_recheck][idle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    using R = auth::CredentialCheck;
    const auto cookie = r.cookie_session("mina");
    // Idle for 400 s of the 600 s window: still valid, and the checks are not activity.
    st.age(std::chrono::seconds(400));
    const auto before = st.durable_last_activity();
    for (int i = 0; i < 3; ++i)
        REQUIRE(st.check(cookie) == R::kValid);
    CHECK(st.durable_last_activity() == before);
    // 300 s more with no request: past the window.
    st.age(std::chrono::seconds(300));
    CHECK(st.check(cookie) == R::kRevoked);
    CHECK_FALSE(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value());
}

TEST_CASE("stream credential: only the stream check leaves a cookie session's idle "
          "window alone",
          "[pg][events][stream_recheck][idle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    using R = auth::CredentialCheck;
    httplib::Request req;
    req.headers.emplace("Cookie", "yuzu_session=" + r.cookie_session("mina"));
    st.age(std::chrono::seconds(400));
    const auto before = st.durable_last_activity();
    CHECK(st.check(req) == R::kValid);
    CHECK(st.durable_last_activity() == before);

    SECTION("an already-idle session is judged revoked, and stays revoked") {
        st.age(std::chrono::seconds(300));
        CHECK(st.check(req) == R::kRevoked);
        CHECK(st.check(req) == R::kRevoked);
    }
    SECTION("the MCP pump's read and the workflow step's still count as activity") {
        const auto mode =
            GENERATE(auth::CredentialReadMode::kCached, auth::CredentialReadMode::kAuthoritative);
        CHECK(r.auth->revalidate_stream(req, "mina", mode) == R::kValid);
        CHECK(st.durable_last_activity() != before);
    }
}

TEST_CASE("stream credential: what an unreadable session store answers, by read",
          "[pg][events][stream_recheck][unreadable]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    using R = auth::CredentialCheck;
    const auto cookie = r.cookie_session("mina");
    httplib::Request req;
    req.headers.emplace("Cookie", "yuzu_session=" + cookie);
    REQUIRE(st.check(req) == R::kValid); // warms the cache

    SECTION("a cached session is still served") {
        st.make_sessions_unreadable();
        CHECK(st.check(req) == R::kValid);
    }
    SECTION("an uncached one is unknown to a stream check, and refused to every other read") {
        st.drop_cache();
        st.make_sessions_unreadable();
        CHECK(st.check(req) == R::kIndeterminate);
        CHECK(r.auth->revalidate_stream(req, "mina", auth::CredentialReadMode::kCached) ==
              R::kRevoked);
        CHECK(r.auth->revalidate_stream(req, "mina", auth::CredentialReadMode::kAuthoritative) ==
              R::kRevoked);
        CHECK_FALSE(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value());
    }
    // An absent entry is not proof of a removed session: any session change anywhere clears the
    // whole cache, so a healthy one is often uncached when the store next fails.
    SECTION("a healthy session uncached by someone else's sign-in is unknown, not revoked") {
        (void)r.cookie_session("bob");
        r.auth_mgr.expire_session_generation_poll_for_test();
        st.make_sessions_unreadable();
        CHECK(st.check(req) == R::kIndeterminate);
    }
    SECTION("a cache entry that looks idle cannot be confirmed, so it is unknown") {
        r.auth_mgr.idle_session_for_test(cookie, std::chrono::seconds(700));
        st.make_sessions_unreadable();
        CHECK(st.check(req) == R::kIndeterminate);
    }
    SECTION("a session past its absolute lifetime is revoked all the same") {
        r.auth_mgr.expire_session_for_test(cookie, std::chrono::hours(9));
        // No generation poll and no trusted cache: the store is the only source left.
        st.exec_sql("ALTER TABLE session_store.session_meta RENAME TO meta_unreadable");
        r.auth_mgr.age_session_generation_refresh_for_test(std::chrono::seconds(31));
        r.auth_mgr.expire_session_generation_poll_for_test();
        st.make_sessions_unreadable();
        CHECK(st.check(req) == R::kRevoked);
    }
}

TEST_CASE("stream credential: a peek does not replace a cached session entry",
          "[pg][events][stream_recheck][idle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    using R = auth::CredentialCheck;
    const auto cookie = r.cookie_session("mina");
    httplib::Request req;
    req.headers.emplace("Cookie", "yuzu_session=" + cookie);
    REQUIRE(st.check(req) == R::kValid); // warms the cache

    // The cached anchor lags the row, as after activity on another replica: the row is re-read.
    r.auth_mgr.idle_session_for_test(cookie, std::chrono::seconds(700));
    REQUIRE(st.check(req) == R::kValid);
    // Were that fresh copy cached, this idle row would not be read again.
    st.age_row(std::chrono::seconds(700));
    CHECK(st.check(req) == R::kRevoked);
}

TEST_CASE("session activity: a request the page makes by itself does not extend an idle "
          "session",
          "[pg][events][session_activity][idle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    const auto page = cookie_request(r.cookie_session("mina"), "/fragments/scope-list");
    auto poll = page;
    poll.headers.emplace(kAutomaticRequestHeader, "1");

    st.age(std::chrono::seconds(400));
    const auto before = st.durable_last_activity();
    const auto polled = r.auth->resolve_session(poll);
    REQUIRE(polled); // the marker changes nothing about who the caller is
    CHECK(polled->username == "mina");
    CHECK(st.durable_last_activity() == before);

    st.age(std::chrono::seconds(300)); // 700 s since the operator did anything
    CHECK_FALSE(r.auth->resolve_session(poll).has_value());
    CHECK_FALSE(r.auth->resolve_session(page).has_value());
}

TEST_CASE("session activity: a request the page makes by itself gets a retryable 503, not a "
          "sign-out, when its session cannot be read",
          "[pg][events][session_activity][unreadable]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    const auto cookie = r.cookie_session("mina");
    const auto page = cookie_request(cookie, "/fragments/scope-list");
    auto poll = page;
    poll.headers.emplace(kAutomaticRequestHeader, "1");
    auto probe = cookie_request(cookie, "/api/me");
    probe.headers.emplace(kAutomaticRequestHeader, "1");
    const auto stream = cookie_request(cookie, "/events");
    st.drop_cache();
    st.make_sessions_unreadable();

    const auto* req = GENERATE_REF(&poll, &probe, &stream);
    CAPTURE(req->path);
    // What server.cpp's pre-routing handler does with no session, for an htmx request.
    REQUIRE_FALSE(r.auth->resolve_session(*req).has_value());
    REQUIRE(AuthRoutes::session_unreadable(*req));
    httplib::Response routed;
    respond_unauthenticated(
        unauthenticated_answer(req->path, true, AuthRoutes::session_unreadable(*req)), *req,
        routed);
    // And what a route's own gate does.
    httplib::Response gated;
    REQUIRE_FALSE(r.auth->require_auth(*req, gated).has_value());
    for (const auto* res : {&routed, &gated}) {
        CHECK(res->status == 503);
        CHECK(res->body.find(R"("retry_after_ms":5000)") != std::string::npos);
        CHECK_FALSE(res->has_header("HX-Redirect"));
        CHECK_FALSE(res->has_header("Location"));
    }

    // The operator's own request is answered as before.
    httplib::Response own;
    REQUIRE_FALSE(r.auth->require_auth(page, own).has_value());
    CHECK(own.status == 401);
    CHECK_FALSE(AuthRoutes::session_unreadable(page));
}

TEST_CASE("session activity: a request the page makes by itself is still signed out by a "
          "session that has ended",
          "[pg][events][session_activity]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    const auto cookie = r.cookie_session("mina");
    auto poll = cookie_request(cookie, "/fragments/scope-list");
    poll.headers.emplace(kAutomaticRequestHeader, "1");
    SECTION("revoked") {
        REQUIRE(r.auth_mgr.invalidate_session(cookie));
    }
    SECTION("idled out") {
        st.age(std::chrono::seconds(700));
    }
    SECTION("past its absolute lifetime, with the store unreadable") {
        r.auth_mgr.expire_session_for_test(cookie, std::chrono::hours(9));
        st.exec_sql("ALTER TABLE session_store.session_meta RENAME TO meta_unreadable");
        r.auth_mgr.age_session_generation_refresh_for_test(std::chrono::seconds(31));
        r.auth_mgr.expire_session_generation_poll_for_test();
        st.make_sessions_unreadable();
    }
    httplib::Response res;
    CHECK_FALSE(r.auth->require_auth(poll, res).has_value());
    CHECK(res.status == 401);
    CHECK_FALSE(AuthRoutes::session_unreadable(poll));
}

TEST_CASE("session activity: an operator's request still extends the session",
          "[pg][events][session_activity][idle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    const auto page = cookie_request(r.cookie_session("mina"), "/fragments/scope-list");
    st.age(std::chrono::seconds(400));
    const auto before = st.durable_last_activity();
    REQUIRE(r.auth->resolve_session(page).has_value());
    CHECK(st.durable_last_activity() != before);
    st.age(std::chrono::seconds(300));
    CHECK(r.auth->resolve_session(page).has_value());
}

TEST_CASE("session activity: a request to an event-stream path does not extend the session",
          "[pg][events][session_activity][idle]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    const auto cookie = r.cookie_session("mina");
    st.age(std::chrono::seconds(400));
    const auto before = st.durable_last_activity();
    for (const char* path : {"/events", "/api/v1/events", "/sse/executions/run"}) {
        // EventSource sends no marker: the path decides.
        REQUIRE(r.auth->resolve_session(cookie_request(cookie, path)).has_value());
        CHECK(st.durable_last_activity() == before);
    }
}

TEST_CASE("stream credential: without a session store a peek does not slide the idle window",
          "[events][stream_recheck][idle]") {
    auth::AuthManager mgr;
    REQUIRE(mgr.upsert_user("mina", "correct-horse-battery-staple", auth::Role::user));
    mgr.set_session_inactivity(kIdleWindow);
    const auto token = mgr.create_local_session_for_test("mina", auth::Role::user, false);
    REQUIRE_FALSE(token.empty());
    mgr.idle_session_for_test(token, std::chrono::seconds(400));

    const auto first = mgr.validate_session(token, auth::SessionTouch::kNone);
    const auto second = mgr.validate_session(token, auth::SessionTouch::kNone);
    REQUIRE(first);
    REQUIRE(second);
    CHECK(second->last_activity_at == first->last_activity_at);
    const auto request = mgr.validate_session(token, auth::SessionTouch::kSlide); // a request does slide it
    REQUIRE(request);
    CHECK(request->last_activity_at > first->last_activity_at);

    mgr.idle_session_for_test(token, std::chrono::seconds(700));
    CHECK_FALSE(mgr.validate_session(token, auth::SessionTouch::kNone).has_value());
}

// ── what the sign-out paths leave behind, and who holds the unreadable-store grace ────────────

namespace {

/// Reads work, every session delete fails: the shape of a store that is up but refuses writes.
void refuse_session_deletes(Streams& st) {
    st.exec_sql("CREATE FUNCTION session_store.refuse_delete() RETURNS trigger LANGUAGE plpgsql "
                "AS 'BEGIN RAISE EXCEPTION ''no delete''; END'");
    st.exec_sql("CREATE TRIGGER refuse_delete BEFORE DELETE ON session_store.sessions FOR EACH "
                "ROW EXECUTE FUNCTION session_store.refuse_delete()");
}

} // namespace

TEST_CASE("stream credential: a session recorded before the admitted-session record fills keeps "
          "its unreadable-store grace, and one that did not fit has none",
          "[pg][events][stream_recheck]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    using R = auth::CredentialCheck;
    auth::AuthManager other; // another server on the same store
    other.set_session_store(&st.sessions);
    const auto kept = r.cookie_session("mina");
    REQUIRE(st.check(kept) == R::kValid);
    REQUIRE(r.auth_mgr.session_admitted_here(kept));
    // The record holds exactly `kept` and is now full.
    r.auth_mgr.set_session_ledger_max_for_test(1);
    const auto overflow = r.cookie_session("mina");
    REQUIRE(st.check(overflow) == R::kValid); // a readable store still serves it
    REQUIRE_FALSE(r.auth_mgr.session_admitted_here(overflow));
    const auto unseen = other.create_local_session_for_test("mina", auth::Role::user, false);
    REQUIRE_FALSE(unseen.empty());

    st.drop_cache();
    st.make_sessions_unreadable();
    CHECK(st.check(kept) == R::kIndeterminate);
    CHECK(st.check(overflow) == R::kRevoked);
    // While a session is unrecorded, a key with no record at all gets none either.
    CHECK(st.check(unseen) == R::kRevoked);
}

TEST_CASE("stream credential: ending paths that run while the store answers leave no "
          "unreadable-store grace",
          "[pg][events][stream_recheck][marks]") {
    struct Fx {
        yuzu::test::AuthDbPg db{0, false, &yuzu::test::auth_db_rbac_pg_template};
        RbacStore rbac{db.pool()};
        SessionStore sessions{db.pool()};
        AuditStore audit{db.pool()};
        CredentialChangeOwner cred_owner{db.pool(), &audit};
        MfaDisableOwner mfa_owner{db.pool(), &audit};
        auth::AuthManager mgr;

        Fx() {
            REQUIRE(rbac.is_open());
            REQUIRE(sessions.is_open());
            REQUIRE(audit.is_open());
            mgr.set_auth_db(db.get());
            mgr.set_session_store(&sessions);
            mgr.set_rbac_store(&rbac);
            mgr.set_credential_change_owner(&cred_owner);
            mgr.set_mfa_disable_owner(&mfa_owner);
        }
        ~Fx() {
            mgr.set_mfa_disable_owner(nullptr);
            mgr.set_credential_change_owner(nullptr);
            mgr.set_rbac_store(nullptr);
            mgr.set_session_store(nullptr);
            mgr.set_auth_db(nullptr);
        }
        Fx(const Fx&) = delete;
        Fx& operator=(const Fx&) = delete;

        std::string sql_value(const std::string& sql) {
            yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
            REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
            yuzu::server::pg::PgResult res{PQexec(conn.get(), sql.c_str())};
            REQUIRE(res.status() == PGRES_TUPLES_OK);
            REQUIRE(PQntuples(res.get()) == 1);
            return PQgetvalue(res.get(), 0, 0);
        }
        void exec_sql(const std::string& sql) {
            yuzu::server::pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
            REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
            yuzu::server::pg::PgResult res{PQexec(conn.get(), sql.c_str())};
            REQUIRE(res.status() == PGRES_COMMAND_OK);
        }
        void drop_cache() {
            (void)sql_value("UPDATE session_store.session_meta SET value = (value::bigint + 1)::text "
                            "WHERE key = 'write_generation' RETURNING value");
            mgr.expire_session_generation_poll_for_test();
        }
    };
    enum class End {
        kNone, // the control: nothing ends the session, so it keeps its grace
        kAccountInactive,
        kPasswordReset,
        kMfaDisable,
        kReactivate,
        kIndeterminateWrite,
        kMfaStampRace,
    };
    const auto op = GENERATE(End::kNone, End::kAccountInactive, End::kPasswordReset,
                             End::kMfaDisable, End::kReactivate, End::kIndeterminateWrite,
                             End::kMfaStampRace);
    CAPTURE(static_cast<int>(op));
    Fx f;
    REQUIRE(f.mgr.upsert_user("mina", "correct-horse-battery-staple", auth::Role::user));
    const auto cookie = f.mgr.create_local_session_for_test("mina", auth::Role::user, false);
    REQUIRE_FALSE(cookie.empty());
    // The mint recorded the session as admitted, clean; this read confirms it resolves.
    REQUIRE(f.mgr.validate_session(cookie, auth::SessionTouch::kNone).has_value());

    switch (op) {
    case End::kNone:
        break;
    case End::kAccountInactive:
        // The account goes inactive behind the cache; the next read of the row refuses it.
        f.exec_sql("UPDATE auth.users SET is_active = FALSE WHERE username = 'mina'");
        f.drop_cache();
        CHECK_FALSE(f.mgr.validate_session(cookie, auth::SessionTouch::kNone).has_value());
        break;
    case End::kPasswordReset: {
        CredentialChangeRequest rq;
        rq.kind = CredentialChangeRequest::Kind::kAdminReset;
        rq.username = "mina";
        const auto salt = auth::AuthManager::random_bytes(16);
        rq.new_salt_hex = auth::AuthManager::bytes_to_hex(salt);
        rq.new_hash_hex = auth::AuthManager::pbkdf2_sha256(
            "another-long-passphrase-1", salt, auth::AuthManager::kPbkdf2Iterations);
        rq.audit_template.principal = "root";
        rq.audit_template.principal_role = "admin";
        rq.audit_template.target_type = "User";
        rq.audit_template.target_id = "mina";
        REQUIRE(f.mgr.commit_password_change(rq).result == CredentialChangeResult::kOk);
        break;
    }
    case End::kMfaDisable: {
        MfaDisableRequest rq;
        rq.username = "mina";
        rq.audit_template.principal = "mina";
        rq.audit_template.principal_role = "user";
        rq.audit_template.action = "mfa.disabled";
        rq.audit_template.result = "ok";
        rq.audit_template.target_type = "User";
        rq.audit_template.target_id = "mina";
        REQUIRE(f.mgr.commit_mfa_disable(rq).result == MfaDisableResult::kOk);
        break;
    }
    case End::kReactivate:
        (void)f.mgr.reactivate_user("mina");
        break;
    case End::kIndeterminateWrite:
        // The guarded deactivation cannot run: the answer is "store failure", the row may or may
        // not have changed, and the target's sessions are evicted.
        f.exec_sql("ALTER TABLE auth.users RENAME TO users_unreadable");
        CHECK(f.mgr.remove_user_checked("mina") == auth::RemoveUserOutcome::StoreFailure);
        break;
    case End::kMfaStampRace: {
        // The session row is deleted by the statement that stamps it: the stamp then cannot name
        // the session's account from the store and reads it as gone.
        f.mgr.drop_local_sessions_of_user("mina"); // cold cache, record kept
        f.exec_sql("CREATE FUNCTION session_store.drop_after_update() RETURNS trigger LANGUAGE "
                   "plpgsql AS 'BEGIN DELETE FROM session_store.sessions WHERE token_hash = "
                   "NEW.token_hash; RETURN NULL; END'");
        f.exec_sql("CREATE TRIGGER drop_after_update AFTER UPDATE ON session_store.sessions FOR "
                   "EACH ROW EXECUTE FUNCTION session_store.drop_after_update()");
        const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
        CHECK(f.mgr.stamp_session_mfa_proof(cookie, LocalMfaProof{1, now_ms - 5000}) ==
              auth::AuthManager::MfaStampOutcome::kStoreError);
        CHECK(f.sql_value("SELECT count(*) FROM session_store.sessions") == "0");
        break;
    }
    }

    f.drop_cache();
    f.exec_sql("ALTER TABLE session_store.sessions RENAME TO sessions_unreadable");
    bool unreadable = false;
    CHECK_FALSE(f.mgr.validate_session(cookie, auth::SessionTouch::kNone, &unreadable).has_value());
    CHECK(unreadable == (op == End::kNone));
}

TEST_CASE("sign-out: a retry that completes after a failed delete still names the account",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    const auto cookie = r.cookie_session("mina");
    refuse_session_deletes(st);
    CHECK(route.post(cookie)->status == 503); // this server now refuses the session
    CHECK_FALSE(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value());
    st.exec_sql("DROP TRIGGER refuse_delete ON session_store.sessions");
    CHECK(route.post(cookie)->status == 200);
    // Nothing resolves on the retry; both rows still name the account.
    CHECK(logout_principals(r) == std::vector<std::string>{"mina", "mina"});
}

TEST_CASE("sign-out: a failed delete for a session this server holds no record of is refused to "
          "the caller and not refused on this server",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    // The record of admitted sessions is full, so this session is read and served but not kept.
    r.auth_mgr.set_session_ledger_max_for_test(0);
    const auto cookie = r.cookie_session("mina");
    REQUIRE_FALSE(r.auth_mgr.session_admitted_here(cookie));
    refuse_session_deletes(st);

    const auto res = route.post(cookie);
    CHECK(res->status == 503);
    CHECK_FALSE(res->has_header("Set-Cookie")); // kept for the retry
    CHECK(res->body.find("you are still signed in") != std::string::npos);
    CHECK(res->body.find("has signed the session out") == std::string::npos);
    CHECK(r.audit("auth.logout") == std::vector<std::string>{"partial|db_error=true"});
    CHECK(r.auth_mgr.sign_out_session(cookie, /*store_unreadable_this_request=*/false) ==
          auth::AuthManager::SignOut::kNotDone);
    // Nothing marks it on this server: the stored row still serves the session.
    st.drop_cache();
    CHECK(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value());
}

TEST_CASE("sign-out: an outage sign-out is refused by ordinary reads, answers as signed out here "
          "when its retry's delete fails, and the next retry completes",
          "[pg][events][stream_recheck][signout][unadmitted]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    auth::AuthManager other; // another server on the same store
    other.set_session_store(&st.sessions);
    // The retry's session cannot be kept in the admitted-session record: only the record of
    // outage sign-outs can tell this server it was signed out.
    r.auth_mgr.set_session_ledger_max_for_test(0);
    const auto cookie = other.create_local_session_for_test("mina", auth::Role::user, false);
    REQUIRE_FALSE(cookie.empty());

    st.make_sessions_unreadable();
    CHECK(route.post(cookie)->status == 503); // recorded
    st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");
    st.drop_cache();
    refuse_session_deletes(st);
    // Any read but the sign-out's own is refused from the record.
    CHECK_FALSE(r.auth_mgr.validate_session(cookie, auth::SessionTouch::kSlide).has_value());

    const auto failed = route.post(cookie);
    CHECK(failed->status == 503);
    CHECK_FALSE(failed->has_header("Set-Cookie"));
    CHECK(failed->body.find("has signed the session out") != std::string::npos);
    CHECK(r.audit("auth.logout") == std::vector<std::string>{"partial|db_error=true"});

    st.exec_sql("DROP TRIGGER refuse_delete ON session_store.sessions");
    const auto retry = route.post(cookie);
    CHECK(retry->status == 200);
    CHECK(cleared_cookie(*retry));
    CHECK(st.sql_value("SELECT count(*) FROM session_store.sessions WHERE username = 'mina'") ==
          "0");
}

TEST_CASE("sign-out: a sign-out taken while the store answers records nothing for an unadmitted "
          "session",
          "[pg][events][stream_recheck][signout][unadmitted]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    SignOutRoute route{st};
    auth::AuthManager other;
    other.set_session_store(&st.sessions);
    const auto first = other.create_local_session_for_test("mina", auth::Role::user, false);
    const auto second = other.create_local_session_for_test("mina", auth::Role::user, false);
    REQUIRE_FALSE(first.empty());
    REQUIRE_FALSE(second.empty());
    const auto ended = r.cookie_session("mina");
    r.sign_out(ended);
    // The record takes ONE entry. If a sign-out with a readable store were recorded, `first`
    // would find it full.
    r.auth_mgr.set_unadmitted_sign_out_max_for_test(1);
    const std::string full = "sessions not admitted here are held in memory, the limit";

    for (const auto& cookie : {std::string(auth::kMaxSessionTokenLength, 'a'), ended}) {
        const auto res = route.post(cookie);
        CHECK(res->status != 503); // refused as an ordinary read, not as an outage
    }
    st.make_sessions_unreadable();
    {
        yuzu::test::LogCapture cap{spdlog::level::warn};
        CHECK(route.post(first)->status == 503);
        cap.stop();
        CHECK(cap.text().find(full) == std::string::npos);
    }
    {
        yuzu::test::LogCapture cap{spdlog::level::warn};
        CHECK(route.post(second)->status == 503);
        cap.stop();
        CHECK(cap.text().find(full) != std::string::npos); // now it is full
    }
    st.exec_sql("ALTER TABLE session_store.sessions_unreadable RENAME TO sessions");
}

TEST_CASE("sign-out: the analytics event names the account that was signed out, whether or not "
          "the delete persisted",
          "[pg][events][stream_recheck][signout]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    Streams st{r};
    yuzu::test::AnalyticsEventStorePg analytics;
    std::unique_ptr<oidc::OidcProvider> no_oidc;
    AuthRoutes auth{r.cfg,         r.auth_mgr,      &r.rbac, r.api_tokens.get(),
                    &r.audit_store, &r.mgmt,        &r.tags, analytics.get(),
                    r.oidc_mu,     no_oidc};
    LogoutCapture routes;
    auth.register_routes(routes);
    REQUIRE(routes.logout);
    const auto cookie = r.cookie_session("mina");
    const bool delete_fails = GENERATE(false, true);
    CAPTURE(delete_fails);
    if (delete_fails)
        refuse_session_deletes(st);
    httplib::Request req;
    req.method = "POST";
    req.path = "/logout";
    req.headers.emplace("Cookie", "yuzu_session=" + cookie);

    httplib::Response res;
    routes.logout(req, res);
    if (delete_fails)
        CHECK(res.status == 503);
    else
        CHECK(cleared_cookie(res));
    const auto events = analytics->query_recent(50);
    REQUIRE(events.has_value());
    int logout_events = 0;
    for (const auto& e : *events) {
        if (e.event_type != "auth.logout")
            continue;
        ++logout_events;
        // The session is gone (or refused) by now: only the one read before the sign-out names it.
        CHECK(e.principal == "mina");
        CHECK(e.principal_role == "user");
        CHECK_FALSE(e.session_id.empty());
        CHECK(e.session_id != cookie); // a digest, never the credential
    }
    CHECK(logout_events == 1);
}
