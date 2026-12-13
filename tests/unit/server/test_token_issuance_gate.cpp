/**
 * test_token_issuance_gate.cpp - the pre-lock principal-state gate for API-token issuance and the
 * IssuanceCaller mapping.
 *
 * Pure cases (no database): IssuanceCaller::from_session_fields, verdict_for_link_state.
 * [pg][scim] cases: ScimStore::linked_resource_active_for_principal against the real link tables
 * (the SQL concatenation is pinned against the oidc_principal_id / saml_principal_id builders),
 * decide_issuance's verdict table, and the gate wired into a real ApiTokenStore.
 */

#include "api_token_store.hpp"
#include "oidc_principal.hpp"
#include "saml_principal.hpp"
#include "token_issuance_caller.hpp"
#include "token_issuance_gate.hpp"

#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"

#include "../test_helpers.hpp"
#include "test_token_issuance_pg_helper.hpp"

#include <catch2/catch_test_macros.hpp>

#include <libpq-fe.h>

#include <chrono>
#include <string>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgPool;
using yuzu::server::pg::PgResult;

// ── IssuanceCaller ────────────────────────────────────────────────────────

TEST_CASE("IssuanceCaller::from_session_fields maps every auth_source", "[token][issuance][caller]") {
    for (const char* src : {"api_token", "mcp_token", "engine_token"}) {
        auto c = IssuanceCaller::from_session_fields(src, "tok-1");
        CHECK(c.kind() == IssuanceCaller::Kind::kBearer);
        CHECK(c.token_id() == "tok-1");
    }
    for (const char* src : {"local", "oidc", "saml"}) {
        auto c = IssuanceCaller::from_session_fields(src, "ignored");
        CHECK(c.kind() == IssuanceCaller::Kind::kInteractive);
        CHECK(c.token_id().empty()); // a cookie session never carries a token id
    }
    for (const char* src : {"", "none", "other", "scim", "Local", "api_token "}) {
        CHECK(IssuanceCaller::from_session_fields(src, "tok-1").kind() ==
              IssuanceCaller::Kind::kUnrecognised);
    }
    // A token source with a lost id is still a bearer (the store refuses the empty id).
    auto lost = IssuanceCaller::from_session_fields("api_token", "");
    CHECK(lost.kind() == IssuanceCaller::Kind::kBearer);
    CHECK(lost.token_id().empty());
}

// ── verdict_for_link_state ────────────────────────────────────────────────

TEST_CASE("verdict_for_link_state: the full table", "[token][issuance][gate]") {
    using S = std::optional<LinkedResourceState>;
    CHECK(verdict_for_link_state(std::nullopt) == IssuanceVerdict::kUnavailable);
    CHECK(verdict_for_link_state(S{LinkedResourceState{}}) == IssuanceVerdict::kAdmit); // no link
    CHECK(verdict_for_link_state(S{LinkedResourceState{"s1", true}}) == IssuanceVerdict::kAdmit);
    CHECK(verdict_for_link_state(S{LinkedResourceState{"s1", false}}) == IssuanceVerdict::kRefused);
    CHECK(verdict_for_link_state(S{LinkedResourceState{"s1", std::nullopt}}) ==
          IssuanceVerdict::kRefused); // orphaned link
}

TEST_CASE("decide_issuance: a non-SSO principal and an absent SCIM store admit without a read",
          "[token][issuance][gate]") {
    CHECK(decide_issuance(nullptr, "alice") == IssuanceVerdict::kAdmit);
    CHECK(decide_issuance(nullptr, "oidc:https://idp#sub") == IssuanceVerdict::kAdmit);
    CHECK(decide_issuance(nullptr, "saml:https://idp#name") == IssuanceVerdict::kAdmit);
    CHECK(decide_issuance(nullptr, "engine:svc") == IssuanceVerdict::kAdmit);
    CHECK(decide_issuance(nullptr, "") == IssuanceVerdict::kAdmit);
}

// ── Against the real link tables ──────────────────────────────────────────

TEST_CASE("linked_resource_active_for_principal + decide_issuance: OIDC verdict table",
          "[pg][scim][token][issuance][gate]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    ScimStore scim{pool};
    REQUIRE(scim.is_open());

    const std::string iss = "https://idp.example.com/";
    // The principal is built by the SAME function the login site uses: the SQL concatenation is
    // pinned against it, so a format drift on either side fails here.
    auto principal = [&](const std::string& sub) { return oidc::oidc_principal_id(iss, sub); };

    SECTION("active link admits") {
        auto r = scim.create_resource("u-active", "ext-a");
        REQUIRE(r);
        REQUIRE(scim.upsert_link(iss, "sub-a", r->scim_id));
        auto st = scim.linked_resource_active_for_principal(principal("sub-a"));
        REQUIRE(st.has_value());
        CHECK(st->scim_id == r->scim_id);
        CHECK(st->active == true);
        CHECK(decide_issuance(&scim, principal("sub-a")) == IssuanceVerdict::kAdmit);
    }
    SECTION("deactivated resource refuses") {
        auto r = scim.create_resource("u-off", "ext-o");
        REQUIRE(r);
        REQUIRE(scim.upsert_link(iss, "sub-o", r->scim_id));
        REQUIRE(scim.set_active(r->scim_id, false));
        CHECK(decide_issuance(&scim, principal("sub-o")) == IssuanceVerdict::kRefused);
        // reactivation admits again
        REQUIRE(scim.set_active(r->scim_id, true));
        CHECK(decide_issuance(&scim, principal("sub-o")) == IssuanceVerdict::kAdmit);
    }
    SECTION("orphaned link (resource hard-deleted) refuses") {
        auto r = scim.create_resource("u-gone", "ext-g");
        REQUIRE(r);
        REQUIRE(scim.upsert_link(iss, "sub-g", r->scim_id));
        REQUIRE(scim.delete_by_scim_id(r->scim_id).value_or(false));
        auto st = scim.linked_resource_active_for_principal(principal("sub-g"));
        REQUIRE(st.has_value());
        CHECK(st->scim_id.has_value());
        CHECK_FALSE(st->active.has_value());
        CHECK(decide_issuance(&scim, principal("sub-g")) == IssuanceVerdict::kRefused);
    }
    SECTION("no link admits") {
        CHECK(decide_issuance(&scim, principal("never-linked")) == IssuanceVerdict::kAdmit);
    }
    SECTION("an issuer containing '#' still resolves (the match is on the concatenation)") {
        const std::string odd_iss = "https://idp.example.com/tenant#1";
        auto r = scim.create_resource("u-odd", "ext-odd");
        REQUIRE(r);
        REQUIRE(scim.upsert_link(odd_iss, "sub-odd", r->scim_id));
        REQUIRE(scim.set_active(r->scim_id, false));
        CHECK(decide_issuance(&scim, oidc::oidc_principal_id(odd_iss, "sub-odd")) ==
              IssuanceVerdict::kRefused);
    }
    SECTION("two pairs that concatenate identically: the refusing one wins") {
        auto good = scim.create_resource("u-good", "ext-good");
        auto bad = scim.create_resource("u-bad", "ext-bad");
        REQUIRE(good);
        REQUIRE(bad);
        // iss "a#b" + sub "c"  and  iss "a" + sub "b#c" both build "oidc:a#b#c".
        REQUIRE(scim.upsert_link("a#b", "c", good->scim_id));
        REQUIRE(scim.upsert_link("a", "b#c", bad->scim_id));
        REQUIRE(scim.set_active(bad->scim_id, false));
        CHECK(decide_issuance(&scim, "oidc:a#b#c") == IssuanceVerdict::kRefused);
    }
    SECTION("the D1 carve-out: a SCIM slug principal is not an SSO principal and is admitted") {
        // ADR-2001 D1: a SCIM-provisioned local-style account elevated outside SCIM. Even with a
        // deactivated SCIM resource of that username, the gate never reads it.
        auto r = scim.create_resource("d1-slug", "ext-d1");
        REQUIRE(r);
        REQUIRE(scim.set_active(r->scim_id, false));
        CHECK(decide_issuance(&scim, "d1-slug") == IssuanceVerdict::kAdmit);
    }
    SECTION("an unreadable link table is unavailable, never admit") {
        auto lease = pool.acquire();
        REQUIRE(lease);
        PgResult drop{PQexec(lease.get(), "DROP TABLE scim_store.identity_links")};
        REQUIRE(drop.ok());
        auto st = scim.linked_resource_active_for_principal(principal("sub-x"));
        CHECK_FALSE(st.has_value());
        CHECK(decide_issuance(&scim, principal("sub-x")) == IssuanceVerdict::kUnavailable);
    }
    SECTION("an unreadable resource table is unavailable too, for a linked and an unlinked "
            "principal (CH-4)") {
        auto r = scim.create_resource("u-renamed", "ext-r");
        REQUIRE(r);
        REQUIRE(scim.upsert_link(iss, "sub-r", r->scim_id));
        REQUIRE(decide_issuance(&scim, principal("sub-r")) == IssuanceVerdict::kAdmit);
        auto lease = pool.acquire();
        REQUIRE(lease);
        PgResult rename{PQexec(lease.get(),
                               "ALTER TABLE scim_store.scim_resources RENAME TO scim_resources_x")};
        REQUIRE(rename.ok());
        CHECK(decide_issuance(&scim, principal("sub-r")) == IssuanceVerdict::kUnavailable);
        CHECK(decide_issuance(&scim, principal("never-linked")) == IssuanceVerdict::kUnavailable);
        // A principal that is not an SSO principal never reads the table, so it is unaffected.
        CHECK(decide_issuance(&scim, "local-user") == IssuanceVerdict::kAdmit);
    }
}

TEST_CASE("linked_resource_active_for_principal + decide_issuance: SAML verdict table",
          "[pg][scim][token][issuance][gate]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScimStore scim{pool};
    REQUIRE(scim.is_open());

    const std::string entity = "https://sp.example.com/saml";
    auto principal = [&](const std::string& name) { return saml::saml_principal_id(entity, name); };

    auto r = scim.create_resource("s-user", "ext-s");
    REQUIRE(r);
    REQUIRE(scim.upsert_saml_link(entity, "n1", r->scim_id));
    CHECK(decide_issuance(&scim, principal("n1")) == IssuanceVerdict::kAdmit);
    REQUIRE(scim.set_active(r->scim_id, false));
    CHECK(decide_issuance(&scim, principal("n1")) == IssuanceVerdict::kRefused);
    REQUIRE(scim.delete_by_scim_id(r->scim_id).value_or(false));
    CHECK(decide_issuance(&scim, principal("n1")) == IssuanceVerdict::kRefused); // orphan
    CHECK(decide_issuance(&scim, principal("unlinked")) == IssuanceVerdict::kAdmit);
}

TEST_CASE("SAML gate: two links that build one principal string are refused, whatever their state",
          "[pg][scim][token][issuance][gate]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScimStore scim{pool};
    REQUIRE(scim.is_open());

    // An entity id may contain '#', so ("https://idp/a#b", "c") and ("https://idp/a", "b#c") are
    // two identities with ONE principal string, "saml:https://idp/a#b#c".
    const std::string e1 = "https://idp/a#b";
    const std::string n1 = "c";
    const std::string e2 = "https://idp/a";
    const std::string n2 = "b#c";
    const std::string principal = saml::saml_principal_id(e1, n1);
    REQUIRE(principal == saml::saml_principal_id(e2, n2));

    auto r1 = scim.create_resource("alias-one", "ext-alias-1");
    auto r2 = scim.create_resource("alias-two", "ext-alias-2");
    REQUIRE(r1);
    REQUIRE(r2);
    REQUIRE(scim.upsert_saml_link(e1, n1, r1->scim_id));

    // One link: the string names one identity and admits while it is active.
    CHECK(decide_issuance(&scim, principal) == IssuanceVerdict::kAdmit);

    // Two active links: ambiguous, so refused. The first-row rule alone would have admitted.
    REQUIRE(scim.upsert_saml_link(e2, n2, r2->scim_id));
    CHECK(decide_issuance(&scim, principal) == IssuanceVerdict::kRefused);

    // One of the two inactive: refused (the inactive row is read first), however the active one
    // is named.
    REQUIRE(scim.set_active(r2->scim_id, false));
    CHECK(decide_issuance(&scim, principal) == IssuanceVerdict::kRefused);
    REQUIRE(scim.set_active(r2->scim_id, true));
    REQUIRE(scim.set_active(r1->scim_id, false));
    CHECK(decide_issuance(&scim, principal) == IssuanceVerdict::kRefused);
    REQUIRE(scim.set_active(r1->scim_id, true));

    // Once the second link is gone the string names one identity again.
    auto lease = pool.acquire();
    REQUIRE(lease);
    PgResult del = pg::exec_params(
        lease.get(),
        "DELETE FROM scim_store.saml_identity_links WHERE entity_id = $1 AND name_id = $2",
        std::vector<std::string>{e2, n2});
    REQUIRE(del.ok());
    CHECK(decide_issuance(&scim, principal) == IssuanceVerdict::kAdmit);
}

// ── Wired into a real ApiTokenStore ───────────────────────────────────────

TEST_CASE("the production gate refuses issuance for a deprovisioned SSO principal and admits again "
          "after reactivation",
          "[pg][scim][token][issuance][gate]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ScimStore scim{pool};
    ApiTokenStore tokens{pool};
    REQUIRE(scim.is_open());
    REQUIRE(tokens.is_open());
    tokens.set_issuance_gate(
        [&](const std::string& p) { return decide_issuance(&scim, p); });

    const std::string iss = "https://idp.example.com/";
    const std::string principal = oidc::oidc_principal_id(iss, "sub-wired");
    auto r = scim.create_resource("wired-user", "ext-w");
    REQUIRE(r);
    REQUIRE(scim.upsert_link(iss, "sub-wired", r->scim_id));

    const int64_t exp = std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count() +
                        86400;
    CHECK(tokens.create_token_for(IssuanceCaller::interactive(), "t", principal, exp).has_value());

    REQUIRE(scim.set_active(r->scim_id, false));
    auto refused = tokens.create_token_for(IssuanceCaller::interactive(), "t2", principal, exp);
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error() == kIssuanceRefusedMsg);
    CHECK(tokens.issuance_gate_refused() == 1);
    CHECK(tokens.issuance_gate_unavailable() == 0);
    // A local account is unaffected by the SSO gate.
    CHECK(tokens.create_token_for(IssuanceCaller::interactive(), "t3", "local-user", exp).has_value());

    REQUIRE(scim.set_active(r->scim_id, true));
    CHECK(tokens.create_token_for(IssuanceCaller::interactive(), "t4", principal, exp).has_value());
}

TEST_CASE("the production gate with SCIM disabled (a null store) admits a principal whose SCIM "
          "resource is deactivated; a degraded SCIM store refuses retryably, never admits",
          "[pg][scim][token][issuance][gate]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::token_issuance_pg_template);
    PgPool pool{{.conninfo = db.dsn(), .size = 6}};
    ScimStore scim{pool};
    ApiTokenStore tokens{pool};
    REQUIRE(scim.is_open());
    REQUIRE(tokens.is_open());

    const std::string iss = "https://idp.example.com/";
    const std::string principal = oidc::oidc_principal_id(iss, "sub-disabled");
    auto r = scim.create_resource("disabled-user", "ext-d");
    REQUIRE(r);
    REQUIRE(scim.upsert_link(iss, "sub-disabled", r->scim_id));
    REQUIRE(scim.set_active(r->scim_id, false));
    const int64_t exp = std::chrono::duration_cast<std::chrono::seconds>(
                            std::chrono::system_clock::now().time_since_epoch())
                            .count() +
                        86400;

    // The shape server.cpp wires: `cfg_.scim_enable ? scim_store_.get() : nullptr`.
    bool scim_enabled = false;
    tokens.set_issuance_gate([&](const std::string& p) {
        return decide_issuance(scim_enabled ? &scim : nullptr, p);
    });

    SECTION("SCIM disabled: admitted, nothing counted") {
        CHECK(tokens.create_token_for(IssuanceCaller::interactive(), "t", principal, exp)
                  .has_value());
        CHECK(tokens.issuance_gate_refused() == 0);
        CHECK(tokens.issuance_gate_unavailable() == 0);
    }
    SECTION("SCIM enabled: the same principal is refused") {
        scim_enabled = true;
        auto refused = tokens.create_token_for(IssuanceCaller::interactive(), "t", principal, exp);
        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error() == kIssuanceRefusedMsg);
        CHECK(tokens.issuance_gate_refused() == 1);
    }
    SECTION("SCIM enabled and its tables unreadable: retryable, counted once, nothing minted") {
        scim_enabled = true;
        auto lease = pool.acquire();
        REQUIRE(lease);
        PgResult rename{PQexec(lease.get(),
                               "ALTER TABLE scim_store.scim_resources RENAME TO scim_resources_x")};
        REQUIRE(rename.ok());
        auto unavailable =
            tokens.create_token_for(IssuanceCaller::interactive(), "t", principal, exp);
        REQUIRE_FALSE(unavailable.has_value());
        CHECK(unavailable.error() == kIssuanceGateUnavailableMsg);
        CHECK(tokens.issuance_gate_unavailable() == 1);
        CHECK(tokens.issuance_gate_refused() == 0);
        auto rows = tokens.list_tokens(principal);
        REQUIRE(rows.has_value());
        CHECK(rows->empty());
    }
}
