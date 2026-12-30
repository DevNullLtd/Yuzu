/**
 * test_approval_human_root_routes.cpp - four-eyes P3: every same-human decision resolves through
 * the account-to-person mapping, exercised through the REAL approve and reject routes
 * (approval::register_approval_routes) over a real ApprovalManager whose resolver is a real
 * AccountPersonStore, on one Postgres database (zero skips when YUZU_TEST_POSTGRES_DSN is set).
 *
 * Stubbed: the permission gate (allow), the session (set per case), the generic step-up and the
 * approver MFA gate (both pass: their own suites pin them; this file pins who is the same human).
 * The approver class check (approver_assurance.hpp) is real, so a token or engine session is
 * refused by class before the store is asked.
 */

#include "account_person_store.hpp"
#include "approval_manager.hpp"
#include "approval_routes.hpp"
#include "audit_store.hpp"
#include "human_root.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "test_approval_manager_pg_helper.hpp"
#include "test_route_sink.hpp"

#include "yuzu/server/scim_store.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <yuzu/metrics.hpp>

#include <memory>
#include <optional>
#include <string>
#include <vector>

using namespace yuzu::server;

namespace {

const char* const kRequest =
    R"({"definition":{"name":"Block RDP","hash":"abc123"},"params":{"port":3389},"targets":["host-1"]})";

auth::Session session_of(const std::string& username, const char* auth_source,
                         const char* principal_kind = "human") {
    auth::Session s;
    s.username = username;
    s.role = auth::Role::admin;
    s.auth_source = auth_source;
    s.principal_kind = principal_kind;
    return s;
}

AuditEvent admin_template() {
    AuditEvent ev;
    ev.principal = "admin";
    return ev;
}

void exec(pg::PgPool& pool, const std::string& sql) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto r = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
    INFO(sql << " -> " << PQerrorMessage(lease.get()));
    REQUIRE(r.ok());
}

struct Fx {
    yuzu::test::ApprovalManagerPg mgr;
    std::optional<ScimStore> scim;
    std::optional<AuditStore> audit;
    std::optional<AccountPersonStore> people;
    yuzu::server::test::TestRouteSink sink;
    std::optional<auth::Session> session;
    std::vector<std::string> audit_results;
    std::vector<std::string> audit_details;

    Fx() {
        scim.emplace(mgr.pool());
        REQUIRE(scim->is_open());
        audit.emplace(mgr.pool());
        REQUIRE(audit->is_open());
        people.emplace(mgr.pool(), &*audit);
        INFO(people->open_error());
        REQUIRE(people->is_open());
        mgr->set_human_root_resolver(&*people);

        approval::Deps deps;
        deps.approval_manager = mgr.get();
        deps.perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                          const std::string&) { return true; };
        deps.resolve_session_fn = [this](const httplib::Request&) { return session; };
        deps.audit_fn = [this](const httplib::Request&, const std::string&, const std::string& r,
                               const std::string&, const std::string&, const std::string& detail) {
            audit_results.push_back(r);
            audit_details.push_back(detail);
            return true;
        };
        deps.emit_event_fn = [](const std::string&, const httplib::Request&, const nlohmann::json&,
                                const nlohmann::json&) {};
        deps.step_up_fn = [](const httplib::Request&, httplib::Response&, const auth::Session&,
                             const std::string&) { return true; };
        deps.approver_mfa_fn = [](const httplib::Request&, httplib::Response&,
                                  const auth::Session&, const std::string&) {
            ApproverMfaOutcome o;
            o.kind = ApproverMfaOutcome::Kind::kPass;
            return o;
        };
        sink.default_headers = {{"Host", "yuzu.test"}, {"Origin", "https://yuzu.test"}};
        approval::register_approval_routes(sink, deps);
    }
    Fx(const Fx&) = delete;
    Fx& operator=(const Fx&) = delete;

    std::string submit(const std::string& submitter, std::vector<std::string> excluded = {}) {
        static int n = 0;
        if (excluded.empty()) {
            auto id = mgr->submit("def-hr-" + std::to_string(++n), submitter, "group:x", "",
                                  ApprovalOrigin::kInstruction);
            REQUIRE(id.has_value());
            return *id;
        }
        auto id = mgr->submit_bound("guardian.hr." + std::to_string(++n), submitter, "scope",
                                    ApprovalOrigin::kGuardianDeploy,
                                    BoundRequest{kRequest, std::move(excluded)});
        REQUIRE(id.has_value());
        return *id;
    }
    void map(const std::string& principal, const std::string& person) {
        REQUIRE(people->set_person(principal, person, admin_template()).has_value());
    }
    std::string scim_id(const std::string& user) {
        auto r = scim->create_resource(user);
        REQUIRE(r.has_value());
        return r->scim_id;
    }
    std::unique_ptr<httplib::Response> decide(const std::string& verb, const std::string& ticket,
                                              const auth::Session& as) {
        session = as;
        return sink.Post("/api/approvals/" + ticket + "/" + verb, "{}");
    }
    std::string status_of(const std::string& ticket) {
        auto row = mgr->get(ticket);
        REQUIRE(row.has_value());
        return row->status;
    }
};

std::string error_of(const std::unique_ptr<httplib::Response>& r) {
    const auto j = nlohmann::json::parse(r->body, nullptr, false);
    if (j.is_object() && j.contains("error")) {
        if (j["error"].is_string())
            return j["error"].get<std::string>();
        if (j["error"].is_object() && j["error"].contains("message"))
            return j["error"]["message"].get<std::string>();
    }
    return r->body;
}

constexpr const char* kSelfMessage = "reviewer cannot be the same as the submitter";

} // namespace

TEST_CASE("human root routes: a second LOCAL account of the submitter's person cannot approve "
          "or reject; an unmapped account can",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    fx.map("alice", "p-alice");
    fx.map("alice-admin", "p-alice");
    const auto id = fx.submit("alice");
    for (const char* verb : {"approve", "reject"}) {
        INFO(verb);
        auto r = fx.decide(verb, id, session_of("alice-admin", "local"));
        REQUIRE(r);
        CHECK(r->status == 400);
        CHECK(error_of(r) == kSelfMessage);
    }
    CHECK(fx.status_of(id) == "pending");
    // The same name stays refused whatever the mapping says.
    auto self = fx.decide("approve", id, session_of("alice", "local"));
    REQUIRE(self);
    CHECK(error_of(self) == kSelfMessage);
    // Another person approves.
    auto ok = fx.decide("approve", id, session_of("bob", "local"));
    REQUIRE(ok);
    CHECK(ok->status == 200);
    CHECK(fx.status_of(id) == "approved");
}

TEST_CASE("human root routes: an OIDC account LINKED by SCIM to the submitter's person cannot "
          "approve",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    const auto carol = fx.scim_id("carol");
    REQUIRE(fx.scim->upsert_link("https://idp.example", "carol-sub", carol));
    // The local account is hand-mapped to the SCIM person id the link yields.
    fx.map("carol", scim_person_id(carol));
    const auto id = fx.submit("carol");
    auto r = fx.decide("approve", id, session_of("oidc:https://idp.example#carol-sub", "oidc"));
    REQUIRE(r);
    CHECK(r->status == 400);
    CHECK(error_of(r) == kSelfMessage);
    CHECK(fx.status_of(id) == "pending");

    // Relinking the identity to another person lifts the refusal.
    const auto dave = fx.scim_id("dave");
    REQUIRE(fx.scim->upsert_link("https://idp.example", "carol-sub", dave));
    auto ok = fx.decide("approve", id, session_of("oidc:https://idp.example#carol-sub", "oidc"));
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

TEST_CASE("human root routes: a HAND-MAPPED OIDC account of the submitter's person cannot approve",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    fx.map("erin", "p-erin");
    fx.map("oidc:https://idp.example#erin", "p-erin");
    const auto id = fx.submit("oidc:https://idp.example#erin");
    auto r = fx.decide("approve", id, session_of("erin", "local"));
    REQUIRE(r);
    CHECK(r->status == 400);
    CHECK(error_of(r) == kSelfMessage);
    CHECK(fx.status_of(id) == "pending");
}

TEST_CASE("human root routes: a SAML account linked to the submitter's person cannot approve",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    const auto frank = fx.scim_id("frank");
    REQUIRE(fx.scim->upsert_saml_link("urn:idp:x", "frank@example.com", frank));
    fx.map("frank", scim_person_id(frank));
    const auto id = fx.submit("frank");
    // The production approver MFA gate refuses a SAML session by class (saml_mfa_unsupported);
    // stubbed here, so the store's own person check is what refuses.
    auto r = fx.decide("approve", id, session_of("saml:urn:idp:x#frank@example.com", "saml"));
    REQUIRE(r);
    CHECK(r->status == 400);
    CHECK(error_of(r) == kSelfMessage);
    CHECK(fx.status_of(id) == "pending");
}

TEST_CASE("human root routes: a token or engine session is refused by class before the store",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    fx.map("gina", "p-gina");
    const auto id = fx.submit("gina");
    // A token session carries its owning account's name; refused as non-interactive.
    for (const char* source : {"api_token", "mcp_token"}) {
        INFO(source);
        auto r = fx.decide("approve", id, session_of("gina", source));
        REQUIRE(r);
        CHECK(r->status == 403);
    }
    auto e = fx.decide("approve", id, session_of("engine:planner", "engine_token", "engine"));
    REQUIRE(e);
    CHECK(e->status == 403);
    CHECK(fx.status_of(id) == "pending");
}

TEST_CASE("human root routes: an excluded root's second account cannot approve, and may reject",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    fx.map("hana", "p-hana");
    fx.map("oidc:https://idp#hana", "p-hana");
    const auto id = fx.submit("ivan", {"hana"});
    auto r = fx.decide("approve", id, session_of("oidc:https://idp#hana", "oidc"));
    REQUIRE(r);
    CHECK(r->status == 400);
    CHECK(error_of(r) == kExcludedReviewerMessage);
    CHECK(fx.status_of(id) == "pending");
    auto rej = fx.decide("reject", id, session_of("oidc:https://idp#hana", "oidc"));
    REQUIRE(rej);
    CHECK(rej->status == 200);
    CHECK(fx.status_of(id) == "rejected");
}

TEST_CASE("human root routes: an unreadable mapping refuses the review with a retryable 503",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    const auto id = fx.submit("judy");
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    for (const char* verb : {"approve", "reject"}) {
        INFO(verb);
        auto r = fx.decide(verb, id, session_of("kim", "local"));
        REQUIRE(r);
        CHECK(r->status == 503);
        CHECK(error_of(r) == kPersonMappingUnreadableMessage);
    }
    CHECK(fx.status_of(id) == "pending");
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.pv_gone RENAME TO principal_version");
    auto ok = fx.decide("approve", id, session_of("kim", "local"));
    REQUIRE(ok);
    CHECK(ok->status == 200);
}

TEST_CASE("human root routes: redemption re-checks the mapping on both read paths",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    const auto id = fx.submit("leo");
    auto ok = fx.decide("approve", id, session_of("mia", "local"));
    REQUIRE(ok);
    REQUIRE(ok->status == 200);
    // After approval, an administrator maps the reviewer and the submitter to one person: the
    // ticket is no longer the work of two people and must not redeem.
    fx.map("leo", "p-one");
    fx.map("mia", "p-one");

    auto pooled = fx.mgr->consume_ticket(id, "leo", ApprovalOrigin::kInstruction, {});
    REQUIRE_FALSE(pooled.has_value());
    CHECK(pooled.error().kind == ConsumeFailure::kForeignOrigin);

    // The held path on a SIZE-1 pool: the mapping must be read on the caller's connection (a
    // second lease would time out and read as unresolved, a store error, not this refusal).
    pg::PgPool one{{.conninfo = fx.mgr.dsn(), .size = 1}};
    ApprovalManager m1{one};
    REQUIRE(m1.is_open());
    AccountPersonStore p1{one, &*fx.audit};
    REQUIRE(p1.is_open());
    m1.set_human_root_resolver(&p1);
    std::optional<ConsumeError> held_error;
    (void)one.with_txn_for(std::chrono::seconds(5), [&](PGconn* c) {
        auto r = m1.consume_ticket(c, id, "leo", ApprovalOrigin::kInstruction, {});
        if (!r)
            held_error = r.error();
        return false;
    });
    REQUIRE(held_error.has_value());
    CHECK(held_error->kind == ConsumeFailure::kForeignOrigin);

    // Clearing the mapping restores the ticket.
    REQUIRE(fx.people->clear_person("mia", admin_template()).has_value());
    CHECK(fx.mgr->consume_ticket(id, "leo", ApprovalOrigin::kInstruction, {}).has_value());
}

// ── Permanent versus transient (four-eyes P3, owner ruling Q2) ─────────────────────────────────

namespace {

/// Two OIDC links whose spellings collide: (iss "a", sub "b#c") and (iss "a#b", sub "c") are both
/// the principal oidc:a#b#c, naming two different SCIM people. That principal can never be
/// resolved, however often it is asked.
constexpr const char* kAmbiguousPrincipal = "oidc:a#b#c";

void make_ambiguous(Fx& fx) {
    const auto one = fx.scim_id("amb-one");
    const auto two = fx.scim_id("amb-two");
    REQUIRE(fx.scim->upsert_link("a", "b#c", one));
    REQUIRE(fx.scim->upsert_link("a#b", "c", two));
}

} // namespace

TEST_CASE("human root routes: an approve against a permanently undecidable submitter is refused "
          "for good, a reject goes ahead and says so",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    make_ambiguous(fx);
    const auto id = fx.submit(kAmbiguousPrincipal);

    auto a = fx.decide("approve", id, session_of("kim", "local"));
    REQUIRE(a);
    CHECK(a->status == 409);
    CHECK(error_of(a) == kPersonMappingUndecidableMessage);
    const auto body = nlohmann::json::parse(a->body, nullptr, false);
    REQUIRE(body.is_object());
    // No retry hint: nothing a client waits for can change this, so a null retry_after_ms.
    REQUIRE(body.contains("error"));
    CHECK(body["error"]["retry_after_ms"].is_null());
    const auto remediation = body["error"]["remediation"].get<std::string>();
    CHECK(remediation.find("NOT clear on retry") != std::string::npos);
    // An ambiguous link has no supported repair in this release.
    CHECK(remediation.find("which has no supported repair in this release") != std::string::npos);
    CHECK(remediation.find("Reject the request;") != std::string::npos);
    CHECK(fx.status_of(id) == "pending");
    CHECK(fx.audit_results.back() == "denied");
    CHECK(fx.audit_details.back() == "person_mapping_undecidable");

    // The reject proceeds, and its audit row records that the comparison was undecidable and why.
    fx.audit_results.clear();
    fx.audit_details.clear();
    auto r = fx.decide("reject", id, session_of("kim", "local"));
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(fx.status_of(id) == "rejected");
    REQUIRE_FALSE(fx.audit_details.empty());
    CHECK(fx.audit_results.back() == "success");
    CHECK(fx.audit_details.back().find("person_mapping_undecidable=ambiguous_link") !=
          std::string::npos);
}

TEST_CASE("human root routes: a reject on a decided mapping records no undecidable note",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    const auto id = fx.submit("nan");
    auto r = fx.decide("reject", id, session_of("kim", "local"));
    REQUIRE(r);
    CHECK(r->status == 200);
    REQUIRE_FALSE(fx.audit_details.empty());
    CHECK(fx.audit_details.back().find("person_mapping_undecidable") == std::string::npos);
}

TEST_CASE("human root routes: an undecidable reviewer on a ticket with excluded roots is refused "
          "the approve and let through the reject",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    make_ambiguous(fx);
    // The reviewer is the ambiguous principal; the excluded root is another account.
    const auto id = fx.submit("ivan", {"zoe"});
    auto a = fx.decide("approve", id, session_of(kAmbiguousPrincipal, "oidc"));
    REQUIRE(a);
    CHECK(a->status == 409);
    // Only the REVIEWER is undecidable here (submitter and excluded root are clean).
    CHECK(error_of(a) == kReviewerPersonUndecidableMessage);
    CHECK(fx.status_of(id) == "pending");
    // The submitter comparison is undecidable too, so a reject carries the note.
    auto r = fx.decide("reject", id, session_of(kAmbiguousPrincipal, "oidc"));
    REQUIRE(r);
    CHECK(r->status == 200);
}

TEST_CASE("human root routes: an undecidable REVIEWER is told so, and another reviewer can "
          "approve",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    make_ambiguous(fx);
    const auto id = fx.submit("ivan");
    auto a = fx.decide("approve", id, session_of(kAmbiguousPrincipal, "oidc"));
    REQUIRE(a);
    CHECK(a->status == 409);
    CHECK(error_of(a) == kReviewerPersonUndecidableMessage);
    const auto body = nlohmann::json::parse(a->body, nullptr, false);
    REQUIRE(body.is_object());
    CHECK(body["error"]["retry_after_ms"].is_null());
    const auto remediation = body["error"]["remediation"].get<std::string>();
    CHECK(remediation.find("another reviewer whose account resolves may approve") !=
          std::string::npos);
    CHECK(remediation.find("rejecting is also possible") != std::string::npos);
    CHECK(remediation.find("has no supported repair in this release") != std::string::npos);
    CHECK(remediation.find("An ambiguous account link") != std::string::npos);
    CHECK(remediation.find("Reject the request") == std::string::npos);
    CHECK(fx.status_of(id) == "pending");
    CHECK(fx.audit_details.back() == "person_mapping_undecidable");
    auto second = fx.decide("approve", id, session_of("kim", "local"));
    REQUIRE(second);
    CHECK(second->status == 200);
    CHECK(fx.status_of(id) == "approved");
}

TEST_CASE("human root routes: an unreadable mapping stays retryable for both verbs, and a "
          "permanent name fault wins over it",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    const auto id = fx.submit("judy");
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    for (const char* verb : {"approve", "reject"}) {
        INFO(verb);
        auto r = fx.decide(verb, id, session_of("kim", "local"));
        REQUIRE(r);
        CHECK(r->status == 503);
        CHECK(error_of(r) == kPersonMappingUnreadableMessage);
    }
    // A submitter name no mapping can ever hold (past the byte bound) is permanent whether or not
    // the database is readable: the name alone proves it.
    const std::string huge = "oidc:" + std::string(3000, 'q') + "#s";
    const auto id2 = fx.submit(huge);
    auto a = fx.decide("approve", id2, session_of("kim", "local"));
    REQUIRE(a);
    CHECK(a->status == 409);
    CHECK(error_of(a) == kPersonMappingUndecidableMessage);
    // A name is the cause: no link edit can fix it, so the remediation must not send anyone to one.
    const auto name_body = nlohmann::json::parse(a->body, nullptr, false);
    const auto name_remediation = name_body["error"]["remediation"].get<std::string>();
    CHECK(name_remediation.find("no account link edit changes that") != std::string::npos);
    CHECK(name_remediation.find("no supported repair") == std::string::npos);
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.pv_gone RENAME TO principal_version");
    CHECK(fx.status_of(id) == "pending");
}

TEST_CASE("human root routes: an undecidable reviewer is promised no other reviewer when the "
          "request is not otherwise approvable, and a name cause gets no link advice",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    const std::string huge = "oidc:" + std::string(3000, 'q') + "#s";
    const auto remediation_of = [](const std::unique_ptr<httplib::Response>& r) {
        const auto body = nlohmann::json::parse(r->body, nullptr, false);
        REQUIRE(body.is_object());
        return body["error"]["remediation"].get<std::string>();
    };

    // A name cause on the reviewer side, the request approvable: another reviewer, no link advice.
    const auto id = fx.submit("ivan");
    auto a = fx.decide("approve", id, session_of(huge, "oidc"));
    REQUIRE(a);
    CHECK(a->status == 409);
    CHECK(error_of(a) == kReviewerPersonUndecidableMessage);
    CHECK(remediation_of(a).find("another reviewer") != std::string::npos);
    CHECK(remediation_of(a).find("no supported repair") == std::string::npos);

    // The frozen request no longer matches its digest: nobody can approve it.
    const auto broken = fx.submit("ivan", {"zoe"});
    exec(fx.mgr.pool(), "UPDATE approval_manager.approvals SET request_digest = 'x' WHERE id = '" +
                            broken + "'");
    auto b = fx.decide("approve", broken, session_of(huge, "oidc"));
    REQUIRE(b);
    CHECK(b->status == 409);
    CHECK(error_of(b) == kBlockedReviewerPersonUndecidableMessage);
    CHECK(remediation_of(b).find("another reviewer") == std::string::npos);
}

TEST_CASE("human root routes: a reject records the same undecidable cause an approve reports",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    make_ambiguous(fx);
    // Submitter: an ambiguous link. Excluded root: a name no link edit can fix, which wins.
    std::string many = "oidc:";
    for (int i = 0; i < 40; ++i)
        many += "x#";
    many += "y";
    const auto id = fx.submit(kAmbiguousPrincipal, {many});
    auto a = fx.decide("approve", id, session_of("kim", "local"));
    REQUIRE(a);
    CHECK(a->status == 409);
    CHECK(nlohmann::json::parse(a->body)["error"]["remediation"].get<std::string>().find(
              "no account link edit changes that") != std::string::npos);
    auto r = fx.decide("reject", id, session_of("kim", "local"));
    REQUIRE(r);
    CHECK(r->status == 200);
    CHECK(fx.audit_details.back().find("person_mapping_undecidable=too_many_splits") !=
          std::string::npos);
}

TEST_CASE("human root routes: redemption refuses a ticket whose mapping became permanently "
          "undecidable, without retry and without consuming it",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    const auto id = fx.submit(kAmbiguousPrincipal);
    // A second ticket whose APPROVER becomes the undecidable account.
    const auto by_reviewer = fx.submit("leo9");
    REQUIRE(fx.decide("approve", by_reviewer, session_of(kAmbiguousPrincipal, "oidc"))->status ==
            200);
    // Approved while the principal was still unambiguous.
    auto ok = fx.decide("approve", id, session_of("mia", "local"));
    REQUIRE(ok);
    REQUIRE(ok->status == 200);
    make_ambiguous(fx);

    auto pooled = fx.mgr->consume_ticket(id, kAmbiguousPrincipal, ApprovalOrigin::kInstruction, {});
    REQUIRE_FALSE(pooled.has_value());
    CHECK(pooled.error().kind == ConsumeFailure::kMappingUndecidable);
    CHECK(std::string(consume_denial_reason(pooled.error().kind)) == "mapping_undecidable");
    CHECK_FALSE(pooled.error().binding_check_unevaluated);
    // The submitter side: an approved ticket cannot be rejected, so the text does not offer it.
    CHECK(pooled.error().message ==
          "the person mapping behind this approval can never be decided, so this approval "
          "cannot be redeemed; leave it to lapse");
    auto reviewed = fx.mgr->consume_ticket(by_reviewer, "leo9", ApprovalOrigin::kInstruction, {});
    REQUIRE_FALSE(reviewed.has_value());
    CHECK(reviewed.error().kind == ConsumeFailure::kMappingUndecidable);
    CHECK(reviewed.error().mapping_side == UndecidableSide::kReviewer);
    CHECK(reviewed.error().message ==
          "the approving reviewer's account cannot be resolved to a person, so this approval "
          "cannot be redeemed; request a new approval");

    // The held path on a SIZE-1 pool answers the same.
    pg::PgPool one{{.conninfo = fx.mgr.dsn(), .size = 1}};
    ApprovalManager m1{one};
    REQUIRE(m1.is_open());
    AccountPersonStore p1{one, &*fx.audit};
    REQUIRE(p1.is_open());
    m1.set_human_root_resolver(&p1);
    std::optional<ConsumeError> held_error;
    (void)one.with_txn_for(std::chrono::seconds(5), [&](PGconn* c) {
        auto r = m1.consume_ticket(c, id, kAmbiguousPrincipal, ApprovalOrigin::kInstruction, {});
        if (!r)
            held_error = r.error();
        return false;
    });
    REQUIRE(held_error.has_value());
    CHECK(held_error->kind == ConsumeFailure::kMappingUndecidable);

    // The ticket is untouched: still approved and unconsumed.
    CHECK(fx.status_of(id) == "approved");
    // A transient read failure is still the retryable store error with the unevaluated flag.
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    const auto id2 = fx.submit("leo2");
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.pv_gone RENAME TO principal_version");
    REQUIRE(fx.decide("approve", id2, session_of("mia2", "local"))->status == 200);
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    auto transient = fx.mgr->consume_ticket(id2, "leo2", ApprovalOrigin::kInstruction, {});
    REQUIRE_FALSE(transient.has_value());
    CHECK(transient.error().kind == ConsumeFailure::kStoreError);
    CHECK(transient.error().binding_check_unevaluated);
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.pv_gone RENAME TO principal_version");
}

// ── Redemption on an unreadable mapping, the continuation cover, and the refusal counters ─────────

namespace {
double refused(yuzu::MetricsRegistry& m, const char* op, const char* reason) {
    return m.counter(ApprovalManager::kPersonMappingRefusedMetric, {{"op", op}, {"reason", reason}})
        .value();
}
} // namespace

TEST_CASE("human root routes: redemption with an unreadable mapping refuses on both read paths and "
          "keeps the ticket",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    yuzu::MetricsRegistry metrics;
    fx.mgr->set_metrics(&metrics);
    const auto id = fx.submit("leo3");
    REQUIRE(fx.decide("approve", id, session_of("mia3", "local"))->status == 200);

    // The held-path manager and its resolver are built while the mapping is still readable.
    pg::PgPool one{{.conninfo = fx.mgr.dsn(), .size = 1}};
    ApprovalManager m1{one};
    REQUIRE(m1.is_open());
    m1.set_metrics(&metrics);
    AccountPersonStore p1{one, &*fx.audit};
    REQUIRE(p1.is_open());
    m1.set_human_root_resolver(&p1);

    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    // Pooled read path.
    auto pooled = fx.mgr->consume_ticket(id, "leo3", ApprovalOrigin::kInstruction, {});
    REQUIRE_FALSE(pooled.has_value());
    CHECK(pooled.error().kind == ConsumeFailure::kStoreError);
    CHECK(pooled.error().binding_check_unevaluated);
    // Held path on a size-1 pool: the same refusal, never a redemption.
    std::optional<ConsumeError> held_error;
    (void)one.with_txn_for(std::chrono::seconds(5), [&](PGconn* c) {
        auto r = m1.consume_ticket(c, id, "leo3", ApprovalOrigin::kInstruction, {});
        if (!r)
            held_error = r.error();
        return false;
    });
    REQUIRE(held_error.has_value());
    CHECK(held_error->kind == ConsumeFailure::kStoreError);
    CHECK(refused(metrics, "redeem", "unreadable") == 2.0);
    CHECK(refused(metrics, "redeem", "undecidable") == 0.0);

    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.pv_gone RENAME TO principal_version");
    CHECK(fx.status_of(id) == "approved"); // nothing was consumed by the refusals
    CHECK(fx.mgr->consume_ticket(id, "leo3", ApprovalOrigin::kInstruction, {}).has_value());
}

TEST_CASE("human root routes: the review and redemption refusals are counted by op and reason",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    yuzu::MetricsRegistry metrics;
    fx.mgr->set_metrics(&metrics);
    const auto id = fx.submit("judy4");
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    CHECK(fx.decide("approve", id, session_of("kim4", "local"))->status == 503);
    CHECK(fx.decide("reject", id, session_of("kim4", "local"))->status == 503);
    CHECK(refused(metrics, "approve", "unreadable") == 1.0);
    CHECK(refused(metrics, "reject", "unreadable") == 1.0);
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.pv_gone RENAME TO principal_version");

    // A permanently undecidable submitter: approve is refused and counted, reject proceeds and is
    // not a refusal.
    const std::string huge = "oidc:" + std::string(3000, 'q') + "#s";
    const auto id2 = fx.submit(huge);
    CHECK(fx.decide("approve", id2, session_of("kim4", "local"))->status == 409);
    CHECK(refused(metrics, "approve", "undecidable") == 1.0);
    const auto id3 = fx.submit(huge);
    CHECK(fx.decide("reject", id3, session_of("kim4", "local"))->status == 200);
    CHECK(refused(metrics, "reject", "unreadable") == 1.0); // unchanged by the proceeding reject
    CHECK(refused(metrics, "redeem", "undecidable") == 0.0);
}

namespace {
constexpr const char* kCoverDef = "mcp.execute_instruction";
constexpr const char* kCoverScp = "continuation=cursor window_s=86400\n{\"action\":\"search\"}";

/// An approved, SPENT, unbound MCP ticket: submitted and consumed by `principal`, reviewed by `reviewer`.
std::string spent_ticket(Fx& fx, const std::string& principal, const std::string& reviewer) {
    auto id = fx.mgr->submit(kCoverDef, principal, kCoverScp, "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(fx.mgr->approve(*id, reviewer, "ok").has_value());
    REQUIRE(fx.mgr->consume_ticket(*id, principal, ApprovalOrigin::kMcp, {}).has_value());
    return *id;
}
} // namespace

TEST_CASE("human root routes: the continuation cover asks the person mapping, not only the names",
          "[server][routes][approval_routes][pg][account_person]") {
    Fx fx;
    yuzu::MetricsRegistry metrics;
    fx.mgr->set_metrics(&metrics);
    const auto id = spent_ticket(fx, "alice5", "reviewer5");
    const auto covers = [&] {
        return fx.mgr->covers_continuation(id, "alice5", ApprovalOrigin::kMcp, kCoverDef, kCoverScp);
    };

    // Two different accounts nobody mapped: covered, exactly as before P3.
    auto before = covers();
    REQUIRE(before.has_value());
    CHECK(*before);

    // An administrator later places both accounts on one person: the ticket was never the work of
    // two people, so the cover ends even though the stored names differ.
    fx.map("alice5", "p-five");
    fx.map("reviewer5", "p-five");
    auto same = covers();
    REQUIRE(same.has_value());
    CHECK_FALSE(*same);

    // Clearing the mapping restores the cover.
    REQUIRE(fx.people->clear_person("reviewer5", admin_template()).has_value());
    auto restored = covers();
    REQUIRE(restored.has_value());
    CHECK(*restored);

    // An unreadable mapping is a store fault the caller answers closed, never a cover.
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    auto fault = covers();
    REQUIRE_FALSE(fault.has_value());
    CHECK(refused(metrics, "cover", "unreadable") == 1.0);
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.pv_gone RENAME TO principal_version");

    // A reviewer name no mapping can ever hold (written straight into the row, since approve()
    // would refuse it) decides nothing either: a plain refusal, not a fault and not a cover.
    const std::string huge = "oidc:" + std::string(3000, 'q') + "#s";
    exec(fx.mgr.pool(), "UPDATE approval_manager.approvals SET reviewed_by = '" + huge +
                            "' WHERE id = '" + id + "'");
    std::string cause;
    auto perm = fx.mgr->covers_continuation(id, "alice5", ApprovalOrigin::kMcp, kCoverDef,
                                            kCoverScp, &cause);
    REQUIRE(perm.has_value());
    CHECK_FALSE(*perm);
    // A plain refusal to the caller, but counted and named for the server-side audit row.
    CHECK(cause == "name_invalid");
    CHECK(refused(metrics, "cover", "undecidable") == 1.0);
    CHECK(refused(metrics, "cover", "unreadable") == 1.0);
}

TEST_CASE("human root routes: the continuation cover runs on a size-1 pool",
          "[server][routes][approval_routes][pg][account_person]") {
    // The cover reads the ticket row on one lease and the person mapping afterwards: holding the
    // first lease across the second read would deadlock a pool of one.
    Fx fx;
    const auto id = spent_ticket(fx, "alice6", "reviewer6");
    pg::PgPool one{{.conninfo = fx.mgr.dsn(), .size = 1}};
    ApprovalManager m1{one};
    REQUIRE(m1.is_open());
    AccountPersonStore p1{one, &*fx.audit};
    REQUIRE(p1.is_open());
    m1.set_human_root_resolver(&p1);
    auto r = m1.covers_continuation(id, "alice6", ApprovalOrigin::kMcp, kCoverDef, kCoverScp);
    REQUIRE(r.has_value());
    CHECK(*r);
}

TEST_CASE("human root: schedule_redemption_check answers sound, same person, undecidable and "
          "unreadable",
          "[server][approval_manager][pg][account_person]") {
    Fx fx;
    yuzu::MetricsRegistry metrics;
    fx.mgr->set_metrics(&metrics);
    const auto approved = [&](const std::string& submitter) {
        const auto id = fx.submit(submitter);
        REQUIRE(fx.decide("approve", id, session_of("mia", "local"))->status == 200);
        const auto row = fx.mgr->get(id);
        REQUIRE(row.has_value());
        return *row;
    };
    const auto plain = approved("leo");
    const auto ambiguous = approved(kAmbiguousPrincipal);

    auto sound = fx.mgr->schedule_redemption_check(plain);
    REQUIRE(sound.has_value());
    CHECK_FALSE(sound->refusal.has_value());

    make_ambiguous(fx);
    auto undecidable = fx.mgr->schedule_redemption_check(ambiguous);
    REQUIRE(undecidable.has_value());
    REQUIRE(undecidable->refusal == RedemptionRefusal::kUndecidable);
    CHECK(undecidable->cause == "ambiguous_link");
    CHECK(undecidable->mapping_side == UndecidableSide::kSubmitter);
    CHECK(refused(metrics, "redeem", "undecidable") == 1.0);

    fx.map("leo", "p-one");
    fx.map("mia", "p-one");
    auto same = fx.mgr->schedule_redemption_check(plain);
    REQUIRE(same.has_value());
    CHECK(same->refusal == RedemptionRefusal::kSamePerson);

    Approval unreviewed = plain;
    unreviewed.reviewed_by.clear();
    auto integrity = fx.mgr->schedule_redemption_check(unreviewed);
    REQUIRE(integrity.has_value());
    CHECK(integrity->refusal == RedemptionRefusal::kIntegrity);

    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    CHECK_FALSE(fx.mgr->schedule_redemption_check(plain).has_value());
    CHECK(refused(metrics, "redeem", "unreadable") == 1.0);
    exec(fx.mgr.pool(), "ALTER TABLE account_person_store.pv_gone RENAME TO principal_version");
}
