/**
 * test_account_person_store.cpp - four-eyes P3 (ruling D4 A, ruling (d)): the governed
 * account-to-person mapping, its versions and the resolver (account_person_store.hpp,
 * human_root.hpp).
 *
 * Pure: principal classes, the precedence rule, the comparison, person-id validation.
 * Postgres (real database, zero skips when YUZU_TEST_POSTGRES_DSN is set): versions strictly
 * increase across every link and remap sequence of the plan, the link triggers and the boot
 * refusal when one is missing, the degraded read, and the connection-taking read's locks.
 */

#include "account_person_store.hpp"
#include "audit_store.hpp"
#include "human_root.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "../test_helpers.hpp"

#include "yuzu/server/scim_store.hpp"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server;
using namespace std::chrono_literals;

namespace {

// ── Pure ────────────────────────────────────────────────────────────────────

HumanRoot person(std::string principal, std::string person_id) {
    HumanRoot r;
    r.principal = std::move(principal);
    r.kind = HumanRootKind::kPerson;
    r.source = PersonSource::kHandSet;
    r.person_id = std::move(person_id);
    return r;
}

HumanRoot of_kind(std::string principal, HumanRootKind k) {
    HumanRoot r;
    r.principal = std::move(principal);
    r.kind = k;
    return r;
}

} // namespace

TEST_CASE("human_root: principal class is exhaustive and exact", "[account_person]") {
    CHECK(classify_principal("alice") == PrincipalClass::kLocal);
    CHECK(classify_principal("oidc:https://idp#sub") == PrincipalClass::kOidc);
    CHECK(classify_principal("saml:urn:idp#name") == PrincipalClass::kSaml);
    CHECK(classify_principal("engine:planner") == PrincipalClass::kEngine);
    CHECK(classify_principal("system:four-eyes") == PrincipalClass::kOther);
    CHECK(classify_principal("ad:CORP\\alice") == PrincipalClass::kOther);
    // Case variants are not the SSO classes: no builder writes them.
    CHECK(classify_principal("OIDC:x#y") == PrincipalClass::kOther);
    CHECK(class_can_have_person(PrincipalClass::kLocal));
    CHECK(class_can_have_person(PrincipalClass::kOidc));
    CHECK(class_can_have_person(PrincipalClass::kSaml));
    CHECK_FALSE(class_can_have_person(PrincipalClass::kEngine));
    CHECK_FALSE(class_can_have_person(PrincipalClass::kOther));
}

TEST_CASE("human_root: one precedence rule, a live link wins over a hand-set row",
          "[account_person]") {
    PersonSources s;
    s.hand_set_present = true;
    s.hand_set_person = "dave";
    auto r = pick_person("oidc:i#s", PrincipalClass::kOidc, s);
    CHECK(r.kind == HumanRootKind::kPerson);
    CHECK(r.source == PersonSource::kHandSet);
    CHECK(r.person_id == "dave");

    s.link_present = true;
    s.link_scim_id = "abc";
    r = pick_person("oidc:i#s", PrincipalClass::kOidc, s);
    CHECK(r.source == PersonSource::kOidcLink);
    CHECK(r.person_id == "scim:abc");
    r = pick_person("saml:e#n", PrincipalClass::kSaml, s);
    CHECK(r.source == PersonSource::kSamlLink);

    // An ambiguous link never falls back to the hand-set row.
    s.link_ambiguous = true;
    r = pick_person("oidc:i#s", PrincipalClass::kOidc, s);
    CHECK(r.kind == HumanRootKind::kUnresolved);

    PersonSources none;
    CHECK(pick_person("alice", PrincipalClass::kLocal, none).kind == HumanRootKind::kUnmapped);
}

TEST_CASE("human_root: the comparison", "[account_person]") {
    // The same name is always the same human, whatever the mapping says.
    CHECK(compare_human_roots(of_kind("a", HumanRootKind::kUnresolved),
                              of_kind("a", HumanRootKind::kUnresolved)) == RootMatch::kSame);
    // Two accounts of one person.
    CHECK(compare_human_roots(person("alice", "p1"), person("oidc:i#a", "p1")) ==
          RootMatch::kSame);
    CHECK(compare_human_roots(person("alice", "p1"), person("bob", "p2")) ==
          RootMatch::kDifferent);
    // Unmapped keeps the raw-name comparison.
    CHECK(compare_human_roots(of_kind("alice", HumanRootKind::kUnmapped), person("bob", "p1")) ==
          RootMatch::kDifferent);
    CHECK(compare_human_roots(of_kind("alice", HumanRootKind::kUnmapped),
                              of_kind("bob", HumanRootKind::kUnmapped)) == RootMatch::kDifferent);
    // A degraded read is never "itself" and never "different".
    CHECK(compare_human_roots(of_kind("alice", HumanRootKind::kUnresolved), person("bob", "p")) ==
          RootMatch::kUnknown);
    CHECK(compare_human_roots(person("bob", "p"), of_kind("alice", HumanRootKind::kUnresolved)) ==
          RootMatch::kUnknown);
}

TEST_CASE("human_root: the raw-name resolver keeps the pre-P3 rule", "[account_person]") {
    RawNameHumanRootResolver raw;
    CHECK(same_human_root(raw, "carol", "carol") == RootMatch::kSame);
    CHECK(same_human_root(raw, "carol", "Carol") == RootMatch::kDifferent);
    CHECK(match_any_human_root(raw, "carol", {"dave", "carol"}) == RootMatch::kSame);
    CHECK(match_any_human_root(raw, "carol", {"dave"}) == RootMatch::kDifferent);
    CHECK(match_any_human_root(raw, "carol", {}) == RootMatch::kDifferent);
    const std::string names[] = {"engine:x", "alice"};
    const auto roots = raw.resolve(names);
    REQUIRE(roots.size() == 2);
    CHECK(roots[0].kind == HumanRootKind::kNoPerson);
    CHECK(roots[1].kind == HumanRootKind::kUnmapped);
}

TEST_CASE("account_person: person ids and mappable principals", "[account_person]") {
    CHECK(is_valid_person_id("dave.rae"));
    CHECK(is_valid_person_id("scim:0123abcd"));
    CHECK(is_valid_person_id("d+r@example.com"));
    CHECK_FALSE(is_valid_person_id(""));
    CHECK_FALSE(is_valid_person_id(std::string(kMaxPersonIdBytes + 1, 'a')));
    CHECK(is_valid_person_id(std::string(kMaxPersonIdBytes, 'a')));
    CHECK_FALSE(is_valid_person_id("dave rae"));
    CHECK_FALSE(is_valid_person_id("dave;rae"));
    CHECK_FALSE(is_valid_person_id("dave\nrae"));

    CHECK(is_mappable_principal("alice"));
    CHECK(is_mappable_principal("oidc:https://idp#sub"));
    CHECK(is_mappable_principal("saml:urn:idp#name"));
    CHECK_FALSE(is_mappable_principal("engine:planner"));
    CHECK_FALSE(is_mappable_principal("ad:alice"));
    CHECK_FALSE(is_mappable_principal("OIDC:x#y"));
    CHECK_FALSE(is_mappable_principal(""));
}

// ── Postgres ────────────────────────────────────────────────────────────────

namespace {

std::string scalar(pg::PgPool& pool, const std::string& sql) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto r = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
    INFO(sql << " -> " << PQerrorMessage(lease.get()));
    REQUIRE(r.ok());
    if (PQntuples(r.get()) == 0)
        return "<none>";
    return PQgetvalue(r.get(), 0, 0);
}

void exec(pg::PgPool& pool, const std::string& sql) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto r = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{});
    INFO(sql << " -> " << PQerrorMessage(lease.get()));
    REQUIRE(r.ok());
}

int audit_rows(pg::PgPool& pool, const std::string& action) {
    return std::stoi(scalar(
        pool, "SELECT count(*) FROM audit_store.audit_events WHERE action = '" + action + "'"));
}

AuditEvent admin_template() {
    AuditEvent ev;
    ev.principal = "admin";
    ev.principal_role = "admin";
    return ev;
}

/// One database with the SCIM link tables, the audit schema and the mapping store, in that
/// order (the mapping store's migration attaches triggers to the SCIM tables).
struct Fx {
    pg::PgPool pool;
    ScimStore scim;
    AuditStore audit;
    std::optional<AccountPersonStore> store;
    explicit Fx(const std::string& dsn, std::size_t size = 6)
        : pool{{.conninfo = dsn, .size = size}}, scim{pool}, audit{pool} {
        REQUIRE(scim.is_open());
        REQUIRE(audit.is_open());
        store.emplace(pool, &audit);
        INFO(store->open_error());
        REQUIRE(store->is_open());
    }
    HumanRoot root(const std::string& p) const {
        const std::string names[] = {p};
        auto r = store->resolve(names);
        REQUIRE(r.size() == 1);
        return r[0];
    }
    std::string scim_id(const std::string& user) {
        auto r = scim.create_resource(user);
        REQUIRE(r.has_value());
        return r->scim_id;
    }
};

} // namespace

TEST_CASE("account_person: hand-set versions strictly increase; a no-op writes nothing",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    CHECK(fx.root("alice").kind == HumanRootKind::kUnmapped);
    CHECK(fx.root("alice").version == 0);

    auto a = fx.store->set_person("alice", "p-alice", admin_template());
    REQUIRE(a.has_value());
    CHECK(a->changed);
    const auto v1 = fx.root("alice");
    CHECK(v1.kind == HumanRootKind::kPerson);
    CHECK(v1.source == PersonSource::kHandSet);
    CHECK(v1.person_id == "p-alice");
    CHECK(v1.version > 0);
    CHECK(v1.version == a->manual_version);

    // Setting the same person again: no version, no audit row.
    auto same = fx.store->set_person("alice", "p-alice", admin_template());
    REQUIRE(same.has_value());
    CHECK_FALSE(same->changed);
    CHECK(fx.root("alice").version == v1.version);
    CHECK(audit_rows(fx.pool, "account_person.set") == 1);

    // Remap: a higher version.
    REQUIRE(fx.store->set_person("alice", "p-other", admin_template()).has_value());
    const auto v2 = fx.root("alice");
    CHECK(v2.person_id == "p-other");
    CHECK(v2.version > v1.version);

    // Clear: higher again, and the root is unmapped (the high-water row stays).
    auto cleared = fx.store->clear_person("alice", admin_template());
    REQUIRE(cleared.has_value());
    CHECK(cleared->changed);
    CHECK(cleared->previous_person == "p-other");
    const auto v3 = fx.root("alice");
    CHECK(v3.kind == HumanRootKind::kUnmapped);
    CHECK(v3.version > v2.version);
    CHECK(audit_rows(fx.pool, "account_person.cleared") == 1);
    CHECK(scalar(fx.pool, "SELECT count(*) FROM account_person_store.principal_version "
                          "WHERE principal = 'alice'") == "1");

    // Clearing an absent mapping is a no-op.
    auto again = fx.store->clear_person("alice", admin_template());
    REQUIRE(again.has_value());
    CHECK_FALSE(again->changed);
    CHECK(fx.root("alice").version == v3.version);

    // Map back to the first person: still higher (a version is never reused).
    REQUIRE(fx.store->set_person("alice", "p-alice", admin_template()).has_value());
    CHECK(fx.root("alice").version > v3.version);
}

TEST_CASE("account_person: write refusals", "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    auto bad_person = fx.store->set_person("alice", "has space", admin_template());
    REQUIRE_FALSE(bad_person.has_value());
    CHECK(bad_person.error() == MappingWriteError::kInvalidPerson);
    auto engine = fx.store->set_person("engine:planner", "p", admin_template());
    REQUIRE_FALSE(engine.has_value());
    CHECK(engine.error() == MappingWriteError::kInvalidPrincipal);
    auto other = fx.store->clear_person("ad:alice", admin_template());
    REQUIRE_FALSE(other.has_value());
    CHECK(other.error() == MappingWriteError::kInvalidPrincipal);

    // No audit store: every change refused, nothing written.
    AccountPersonStore no_audit(fx.pool, nullptr);
    REQUIRE(no_audit.is_open());
    auto r = no_audit.set_person("bob", "p-bob", admin_template());
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error() == MappingWriteError::kAuditFailed);
    CHECK(fx.root("bob").kind == HumanRootKind::kUnmapped);
}

TEST_CASE("account_person: link triggers version every link change, a re-login is not one",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string carol = fx.scim_id("carol");
    const std::string dave = fx.scim_id("dave");
    const std::string p = "oidc:https://idp.example#sub-c";

    REQUIRE(fx.scim.upsert_link("https://idp.example", "sub-c", carol));
    const auto l1 = fx.root(p);
    CHECK(l1.kind == HumanRootKind::kPerson);
    CHECK(l1.source == PersonSource::kOidcLink);
    CHECK(l1.person_id == scim_person_id(carol));
    CHECK(l1.version > 0);

    // The login path re-runs the upsert with the same resource: not a change.
    REQUIRE(fx.scim.upsert_link("https://idp.example", "sub-c", carol));
    CHECK(fx.root(p).version == l1.version);

    // Relink to another resource: higher.
    REQUIRE(fx.scim.upsert_link("https://idp.example", "sub-c", dave));
    const auto l2 = fx.root(p);
    CHECK(l2.person_id == scim_person_id(dave));
    CHECK(l2.version > l1.version);

    // A hand-set row under a live link: the link still wins, and the version moves.
    REQUIRE(fx.store->set_person(p, "p-hand", admin_template()).has_value());
    const auto l3 = fx.root(p);
    CHECK(l3.source == PersonSource::kOidcLink);
    CHECK(l3.person_id == scim_person_id(dave));
    CHECK(l3.version > l2.version);

    // The link row goes: the hand-set row takes over, higher again.
    exec(fx.pool, "DELETE FROM scim_store.identity_links WHERE sub = 'sub-c'");
    const auto l4 = fx.root(p);
    CHECK(l4.source == PersonSource::kHandSet);
    CHECK(l4.person_id == "p-hand");
    CHECK(l4.version > l3.version);

    // An identity change of a row (an UPDATE of sub) bumps both the old and the new identity.
    REQUIRE(fx.scim.upsert_link("https://idp.example", "sub-x", carol));
    const std::string px = "oidc:https://idp.example#sub-x";
    const std::string py = "oidc:https://idp.example#sub-y";
    const auto x1 = fx.root(px);
    exec(fx.pool, "UPDATE scim_store.identity_links SET sub = 'sub-y' WHERE sub = 'sub-x'");
    CHECK(fx.root(px).version > x1.version);
    CHECK(fx.root(px).kind == HumanRootKind::kUnmapped);
    CHECK(fx.root(py).person_id == scim_person_id(carol));

    // TRUNCATE bumps every principal that ever had a link of that kind.
    const auto y1 = fx.root(py);
    const auto pv = fx.root(p);
    exec(fx.pool, "TRUNCATE scim_store.identity_links");
    CHECK(fx.root(py).version > y1.version);
    CHECK(fx.root(py).kind == HumanRootKind::kUnmapped);
    CHECK(fx.root(p).version > pv.version);
}

TEST_CASE("account_person: SAML links resolve and version the same way", "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string erin = fx.scim_id("erin");
    REQUIRE(fx.scim.upsert_saml_link("urn:idp:x", "erin@example.com", erin));
    const std::string p = "saml:urn:idp:x#erin@example.com";
    const auto s1 = fx.root(p);
    CHECK(s1.kind == HumanRootKind::kPerson);
    CHECK(s1.source == PersonSource::kSamlLink);
    CHECK(s1.person_id == scim_person_id(erin));
    exec(fx.pool, "DELETE FROM scim_store.saml_identity_links");
    CHECK(fx.root(p).version > s1.version);
    CHECK(fx.root(p).kind == HumanRootKind::kUnmapped);
}

TEST_CASE("account_person: two links naming one principal with different people is unresolved",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string a = fx.scim_id("amb-a");
    const std::string b = fx.scim_id("amb-b");
    // iss "i#j" + sub "k" and iss "i" + sub "j#k" both spell oidc:i#j#k.
    REQUIRE(fx.scim.upsert_link("i#j", "k", a));
    REQUIRE(fx.scim.upsert_link("i", "j#k", b));
    CHECK(fx.root("oidc:i#j#k").kind == HumanRootKind::kUnresolved);
    // Same person through both: resolved.
    REQUIRE(fx.scim.upsert_link("i", "j#k", a));
    CHECK(fx.root("oidc:i#j#k").person_id == scim_person_id(a));
}

TEST_CASE("account_person: a degraded read is unresolved, never unmapped",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    REQUIRE(fx.store->set_person("alice", "p1", admin_template()).has_value());
    exec(fx.pool, "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    const std::string names[] = {"alice", "bob", "engine:x"};
    const auto roots = fx.store->resolve(names);
    REQUIRE(roots.size() == 3);
    CHECK(roots[0].kind == HumanRootKind::kUnresolved);
    CHECK(roots[1].kind == HumanRootKind::kUnresolved);
    CHECK(roots[2].kind == HumanRootKind::kNoPerson);
    CHECK(same_human_root(*fx.store, "alice", "bob") == RootMatch::kUnknown);
    // The same name is still itself.
    CHECK(same_human_root(*fx.store, "alice", "alice") == RootMatch::kSame);
    CHECK_FALSE(fx.store->list(10).has_value());
    auto w = fx.store->set_person("bob", "p2", admin_template());
    REQUIRE_FALSE(w.has_value());
    CHECK(w.error() == MappingWriteError::kStoreUnavailable);
}

TEST_CASE("account_person: a missing or disabled link trigger refuses construction",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScimStore scim{pool};
    AuditStore audit{pool};
    REQUIRE(scim.is_open());
    {
        AccountPersonStore first(pool, &audit);
        REQUIRE(first.is_open());
    }
    SECTION("dropped") {
        exec(pool, "DROP TRIGGER account_person_link_version ON scim_store.saml_identity_links");
        AccountPersonStore s(pool, &audit);
        CHECK_FALSE(s.is_open());
        CHECK(s.open_error().find("saml_identity_links account_person_link_version") !=
              std::string::npos);
        const std::string names[] = {"alice"};
        CHECK(s.resolve(names)[0].kind == HumanRootKind::kUnresolved);
    }
    SECTION("disabled") {
        exec(pool, "ALTER TABLE scim_store.identity_links DISABLE TRIGGER account_person_link_truncate");
        AccountPersonStore s(pool, &audit);
        CHECK_FALSE(s.is_open());
        CHECK(s.open_error().find("identity_links account_person_link_truncate") !=
              std::string::npos);
    }
    SECTION("re-pointed at another function") {
        exec(pool, "CREATE FUNCTION public.noop_trg() RETURNS trigger LANGUAGE plpgsql AS "
                   "$$ BEGIN RETURN NULL; END $$");
        exec(pool, "DROP TRIGGER account_person_link_version ON scim_store.identity_links");
        exec(pool, "CREATE TRIGGER account_person_link_version AFTER INSERT OR UPDATE OR DELETE "
                   "ON scim_store.identity_links FOR EACH ROW EXECUTE FUNCTION public.noop_trg()");
        AccountPersonStore s(pool, &audit);
        CHECK_FALSE(s.is_open());
    }
}

TEST_CASE("account_person: without the SCIM tables the store does not open",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    AuditStore audit{pool};
    AccountPersonStore s(pool, &audit);
    CHECK_FALSE(s.is_open());
}

TEST_CASE("account_person: the connection-taking read runs on a size-1 pool and holds a writer",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn(), 1);
    REQUIRE(fx.store->set_person("alice", "p1", admin_template()).has_value());
    const std::string names[] = {"zed", "alice", "engine:e"};
    std::vector<HumanRoot> roots;
    std::atomic<bool> released{false};
    std::atomic<bool> writer_done{false};
    std::atomic<bool> writer_before_release{false};

    // A second pool so the writer has a connection while the reader holds the only one of the
    // first.
    pg::PgPool other{{.conninfo = db.dsn(), .size = 2}};
    AccountPersonStore writer_store(other, &fx.audit);
    REQUIRE(writer_store.is_open());

    std::thread writer;
    const bool ok = fx.pool.with_txn_for(5s, [&](PGconn* c) {
        auto r = fx.store->read_versions_in_txn(c, names);
        REQUIRE(r.has_value());
        roots = *r;
        writer = std::thread([&] {
            auto w = writer_store.set_person("alice", "p2", admin_template());
            writer_before_release = !released.load();
            writer_done = w.has_value();
        });
        std::this_thread::sleep_for(400ms);
        released = true;
        return true;
    });
    writer.join();
    REQUIRE(ok);
    REQUIRE(roots.size() == 3);
    CHECK(roots[0].principal == "zed");
    CHECK(roots[0].kind == HumanRootKind::kUnmapped);
    CHECK(roots[1].person_id == "p1");
    CHECK(roots[2].kind == HumanRootKind::kNoPerson);
    CHECK(writer_done);
    CHECK_FALSE(writer_before_release);
    CHECK(fx.root("alice").person_id == "p2");
    // The placeholder row for an absent name stays as a high-water row at version 0.
    CHECK(scalar(fx.pool, "SELECT manual_version FROM account_person_store.principal_version "
                          "WHERE principal = 'zed'") == "0");
}

TEST_CASE("account_person: the list shows hand-set rows and links", "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    REQUIRE(fx.store->set_person("alice", "p-a", admin_template()).has_value());
    REQUIRE(fx.store->set_person("oidc:https://idp#alice", "p-a", admin_template()).has_value());
    const std::string s = fx.scim_id("bob");
    REQUIRE(fx.scim.upsert_link("https://idp", "bob", s));
    auto l = fx.store->list(kAccountPersonListDefaultLimit);
    REQUIRE(l.has_value());
    CHECK_FALSE(l->truncated);
    REQUIRE(l->entries.size() == 3);
    CHECK(l->entries[0].root.principal == "alice");
    CHECK(l->entries[0].hand_set_by == "admin");
    CHECK(l->entries[1].root.principal == "oidc:https://idp#alice");
    CHECK(l->entries[2].root.principal == "oidc:https://idp#bob");
    CHECK(l->entries[2].root.source == PersonSource::kOidcLink);
    CHECK(same_human_root(*fx.store, "alice", "oidc:https://idp#alice") == RootMatch::kSame);
    auto one = fx.store->list(1);
    REQUIRE(one.has_value());
    CHECK(one->truncated);
    CHECK(one->entries.size() == 1);
}
