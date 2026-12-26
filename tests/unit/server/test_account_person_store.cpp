/**
 * test_account_person_store.cpp - four-eyes P3 (ruling D4 A, ruling (d)): the governed
 * account-to-person mapping, its versions and the resolver (account_person_store.hpp,
 * human_root.hpp).
 *
 * Pure: principal classes, the precedence rule, the person-set comparison, the permanent versus
 * transient answer, person-id validation.
 * Postgres (real database, zero skips when YUZU_TEST_POSTGRES_DSN is set): versions strictly
 * increase across every link and remap sequence of the plan, the link triggers and the boot
 * refusal when one is missing or not ENABLE ALWAYS, the link change history, the relink
 * scenarios, the degraded read, and the connection-taking read's locks.
 */

#include "account_person_store.hpp"
#include "account_person_types.hpp"
#include "audit_store.hpp"
#include "human_root.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "../test_helpers.hpp"
#include "test_joining_thread.hpp"

#include "yuzu/server/scim_store.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

#include <yuzu/metrics.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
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

namespace {

HumanRoot linked_and_hand_set(std::string principal, std::string link_person,
                              std::string hand_set_person) {
    PersonSources s;
    s.link_present = !link_person.empty();
    s.link_scim_id = std::move(link_person);
    s.hand_set_present = !hand_set_person.empty();
    s.hand_set_person = std::move(hand_set_person);
    return pick_person(principal, PrincipalClass::kOidc, s);
}

HumanRoot unresolved_with(std::string principal, UnresolvedCause cause) {
    HumanRoot r = of_kind(std::move(principal), HumanRootKind::kUnresolved);
    r.cause = cause;
    return r;
}

} // namespace

TEST_CASE("human_root: two accounts are one human when ANY person id of either side matches",
          "[account_person]") {
    // L is hand-set to the SCIM person X; O is linked to X: the same human.
    HumanRoot l = person("alice", "scim:X");
    HumanRoot o = linked_and_hand_set("oidc:i#o", "X", "");
    CHECK(o.person_id == "scim:X");
    CHECK(compare_human_roots(l, o) == RootMatch::kSame);
    CHECK(compare_human_roots(o, l) == RootMatch::kSame);

    // The link wins for display, and the hand-set person is kept and still counts.
    HumanRoot both = linked_and_hand_set("oidc:i#o", "Y", "alice");
    CHECK(both.person_id == "scim:Y");
    CHECK(both.source == PersonSource::kOidcLink);
    CHECK(both.link_person_id == "scim:Y");
    CHECK(both.hand_set_person_id == "alice");
    // L hand-set "alice"; O hand-set "alice" and then linked to X: still the same human.
    CHECK(compare_human_roots(person("local", "alice"), both) == RootMatch::kSame);
    CHECK(compare_human_roots(both, person("local", "alice")) == RootMatch::kSame);
    // Two accounts whose link people differ but whose hand-set people agree.
    HumanRoot both2 = linked_and_hand_set("oidc:i#p", "Z", "alice");
    CHECK(compare_human_roots(both, both2) == RootMatch::kSame);

    // Disjoint sets are different people.
    CHECK(compare_human_roots(person("local", "bob"), both) == RootMatch::kDifferent);
    CHECK(compare_human_roots(linked_and_hand_set("oidc:i#a", "A", "p1"),
                              linked_and_hand_set("oidc:i#b", "B", "p2")) ==
          RootMatch::kDifferent);
}

TEST_CASE("human_root: a permanently undecidable root is not a transient unknown",
          "[account_person]") {
    const auto p = person("bob", "p");
    for (const auto cause : {UnresolvedCause::kAmbiguousLink, UnresolvedCause::kTooManySplits,
                             UnresolvedCause::kNameInvalid}) {
        INFO(unresolved_cause_name(cause));
        CHECK(unresolved_cause_is_permanent(cause));
        const auto u = unresolved_with("amb", cause);
        CHECK(compare_human_roots(u, p) == RootMatch::kUndecidable);
        CHECK(compare_human_roots(p, u) == RootMatch::kUndecidable);
    }
    for (const auto cause : {UnresolvedCause::kNone, UnresolvedCause::kReadFailed}) {
        CHECK_FALSE(unresolved_cause_is_permanent(cause));
        CHECK(compare_human_roots(unresolved_with("amb", cause), p) == RootMatch::kUnknown);
    }
    // The same name is the same human whatever the mapping says, undecidable included.
    CHECK(compare_human_roots(unresolved_with("amb", UnresolvedCause::kAmbiguousLink),
                              unresolved_with("amb", UnresolvedCause::kAmbiguousLink)) ==
          RootMatch::kSame);
    // A permanent cause on either side wins over a transient one on the other.
    CHECK(compare_human_roots(unresolved_with("a", UnresolvedCause::kReadFailed),
                              unresolved_with("b", UnresolvedCause::kAmbiguousLink)) ==
          RootMatch::kUndecidable);

    // Precedence over several roots: same, then undecidable, then unknown, then different.
    CHECK(fold_root_match(RootMatch::kDifferent, RootMatch::kUnknown) == RootMatch::kUnknown);
    CHECK(fold_root_match(RootMatch::kUnknown, RootMatch::kUndecidable) == RootMatch::kUndecidable);
    CHECK(fold_root_match(RootMatch::kUndecidable, RootMatch::kUnknown) == RootMatch::kUndecidable);
    CHECK(fold_root_match(RootMatch::kUndecidable, RootMatch::kDifferent) ==
          RootMatch::kUndecidable);
    CHECK(fold_root_match(RootMatch::kUndecidable, RootMatch::kSame) == RootMatch::kSame);
    CHECK(fold_root_match(RootMatch::kSame, RootMatch::kUndecidable) == RootMatch::kSame);
}

TEST_CASE("human_root: match_review_roots carries the undecidable answer and its cause",
          "[account_person]") {
    const auto reviewer = person("kim", "pk");
    const auto submitter_bad = unresolved_with("sub", UnresolvedCause::kAmbiguousLink);
    const auto excluded_bad = unresolved_with("exc", UnresolvedCause::kTooManySplits);
    const auto excluded_unread = unresolved_with("exu", UnresolvedCause::kReadFailed);
    const auto other = person("zed", "pz");

    auto m = match_review_roots({reviewer, submitter_bad, other}, 3);
    CHECK(m.submitter == RootMatch::kUndecidable);
    CHECK(m.excluded == RootMatch::kDifferent);
    CHECK(m.undecidable_side == UndecidableSide::kSubmitter);
    CHECK(m.side_cause == UnresolvedCause::kAmbiguousLink);

    m = match_review_roots({reviewer, other, excluded_unread, excluded_bad}, 4);
    CHECK(m.submitter == RootMatch::kDifferent);
    CHECK(m.excluded == RootMatch::kUndecidable);
    CHECK(m.undecidable_side == UndecidableSide::kExcluded);
    CHECK(m.side_cause == UnresolvedCause::kTooManySplits);

    // The reviewer side only when the reviewer is the ONLY permanently unresolved root, and
    // "another reviewer may approve" only when the request side was read.
    const auto bad_reviewer = unresolved_with("kim", UnresolvedCause::kAmbiguousLink);
    m = match_review_roots({bad_reviewer, other, person("exo", "pe")}, 3);
    CHECK(m.undecidable_side == UndecidableSide::kReviewer);
    CHECK(m.side_cause == UnresolvedCause::kAmbiguousLink);
    m = match_review_roots({bad_reviewer, other, excluded_unread}, 3);
    CHECK(m.undecidable_side == UndecidableSide::kReviewerBlocked);
    CHECK(m.side_cause == UnresolvedCause::kAmbiguousLink);
    m = match_review_roots(
        {bad_reviewer, unresolved_with("sub", UnresolvedCause::kReadFailed)}, 2);
    CHECK(m.undecidable_side == UndecidableSide::kReviewerBlocked);
    // An excluded root that is the reviewer's own account is a request-side fault.
    m = match_review_roots({bad_reviewer, other, bad_reviewer}, 3);
    CHECK(m.excluded == RootMatch::kSame);
    CHECK(m.undecidable_side == UndecidableSide::kExcluded);
    CHECK(m.side_cause == UnresolvedCause::kAmbiguousLink);
    // Both sides: the request side wins, with its own cause.
    m = match_review_roots({bad_reviewer, excluded_bad, other}, 3);
    CHECK(m.undecidable_side == UndecidableSide::kSubmitter);
    CHECK(m.side_cause == UnresolvedCause::kTooManySplits);
    // Within the request side a name no link edit can fix wins over an ambiguous link.
    m = match_review_roots({reviewer, submitter_bad, excluded_bad}, 3);
    CHECK(m.undecidable_side == UndecidableSide::kExcluded);
    CHECK(m.side_cause == UnresolvedCause::kTooManySplits);

    // A transient excluded root alone stays a transient unknown.
    m = match_review_roots({reviewer, other, excluded_unread}, 3);
    CHECK(m.excluded == RootMatch::kUnknown);
    CHECK(m.undecidable_side == UndecidableSide::kNone);

    // A match on one excluded root decides it whatever the others say.
    m = match_review_roots({reviewer, other, excluded_bad, person("kim2", "pk")}, 4);
    CHECK(m.excluded == RootMatch::kSame);
    CHECK(m.side_cause == UnresolvedCause::kNone);

    // match_any_human_root folds the same way.
    CHECK(match_any_human_root(RawNameHumanRootResolver{}, "a", {"b"}) == RootMatch::kDifferent);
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
    // The statement failed before any COMMIT was asked for: certain, nothing was changed.
    CHECK(w.error() == MappingWriteError::kStoreUnavailableNoChange);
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

    // Declared after everything the writer captures, so it is destroyed (joined) before them. A
    // failed assertion inside the transaction unwinds through with_txn_for first, which rolls
    // the transaction back and frees the row lock the writer waits on; the wait is also bounded
    // by the pool's lock_timeout.
    yuzu::test::JoiningThread writer;
    bool writer_was_waiting = false;
    const bool ok = fx.pool.with_txn_for(5s, [&](PGconn* c) {
        auto r = fx.store->read_versions_in_txn(c, names);
        REQUIRE(r.has_value());
        roots = *r;
        writer = yuzu::test::JoiningThread([&] {
            auto w = writer_store.set_person("alice", "p2", admin_template());
            writer_before_release = !released.load();
            writer_done = w.has_value();
        });
        // Wait until the database itself reports a backend blocked on a lock (the writer, waiting
        // on the reader's FOR SHARE row lock), not for a guessed time: the check below then
        // proves the writer was held back BY THE LOCK. Bounded at 10 s so a regression fails
        // instead of hanging.
        const auto deadline = std::chrono::steady_clock::now() + 10s;
        while (std::chrono::steady_clock::now() < deadline) {
            if (scalar(other, "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = "
                              "'Lock' AND datname = current_database()") != "0") {
                writer_was_waiting = true;
                break;
            }
            std::this_thread::sleep_for(10ms);
        }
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
    CHECK(writer_was_waiting);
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

namespace {

/// The history rows of one principal as "op:old>new;..." in id order (empty ids shown as "-").
std::string history_of(pg::PgPool& pool, const std::string& principal) {
    return scalar(pool,
                  "SELECT COALESCE(string_agg(op || ':' || COALESCE(old_scim_id, '-') || '>' || "
                  "COALESCE(new_scim_id, '-'), ';' ORDER BY id), '<empty>') "
                  "FROM account_person_store.link_change_history WHERE principal = '" +
                      principal + "'");
}

std::string history_version_of(pg::PgPool& pool, const std::string& principal, const char* nth) {
    return scalar(pool, "SELECT version FROM account_person_store.link_change_history "
                        "WHERE principal = '" +
                            principal + "' ORDER BY id OFFSET " + nth + " LIMIT 1");
}

} // namespace

TEST_CASE("account_person: every link change writes one history row, a re-login writes none",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string carol = fx.scim_id("carol");
    const std::string dave = fx.scim_id("dave");
    const std::string p = "oidc:https://idp.example#sub-c";

    // insert
    REQUIRE(fx.scim.upsert_link("https://idp.example", "sub-c", carol));
    CHECK(history_of(fx.pool, p) == "insert:-" + std::string(">") + carol);
    CHECK(history_version_of(fx.pool, p, "0") == std::to_string(fx.root(p).version));

    // a re-login (same resource): no row, no new version
    REQUIRE(fx.scim.upsert_link("https://idp.example", "sub-c", carol));
    CHECK(history_of(fx.pool, p) == "insert:-" + std::string(">") + carol);

    // relink: one row carrying both ids, at the new version
    REQUIRE(fx.scim.upsert_link("https://idp.example", "sub-c", dave));
    CHECK(history_of(fx.pool, p) ==
          "insert:-" + std::string(">") + carol + ";update:" + carol + ">" + dave);
    CHECK(history_version_of(fx.pool, p, "1") == std::to_string(fx.root(p).version));

    // delete: old id kept, no new id
    exec(fx.pool, "DELETE FROM scim_store.identity_links WHERE sub = 'sub-c'");
    CHECK(history_of(fx.pool, p) == "insert:-" + std::string(">") + carol + ";update:" + carol +
                                        ">" + dave + ";delete:" + dave + ">-");
    CHECK(history_version_of(fx.pool, p, "2") == std::to_string(fx.root(p).version));

    // a row moved to another identity: the old identity gets (old, -), the new one (-, new)
    REQUIRE(fx.scim.upsert_link("https://idp.example", "sub-x", carol));
    exec(fx.pool, "UPDATE scim_store.identity_links SET sub = 'sub-y' WHERE sub = 'sub-x'");
    CHECK(history_of(fx.pool, "oidc:https://idp.example#sub-x") ==
          "insert:-" + std::string(">") + carol + ";update:" + carol + ">-");
    CHECK(history_of(fx.pool, "oidc:https://idp.example#sub-y") == "update:-" + std::string(">") + carol);

    // SAML links are recorded the same way
    const std::string erin = fx.scim_id("erin");
    REQUIRE(fx.scim.upsert_saml_link("urn:idp:x", "erin@example.com", erin));
    CHECK(history_of(fx.pool, "saml:urn:idp:x#erin@example.com") == "insert:-" + std::string(">") + erin);
}

TEST_CASE("account_person: a TRUNCATE writes one history row per affected principal",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string a = fx.scim_id("t-a");
    REQUIRE(fx.scim.upsert_link("https://idp", "s1", a));
    REQUIRE(fx.scim.upsert_link("https://idp", "s2", a));
    REQUIRE(fx.scim.upsert_link("https://idp", "s3", a));
    REQUIRE(fx.scim.upsert_saml_link("urn:idp:x", "t@example.com", a));
    exec(fx.pool, "TRUNCATE scim_store.identity_links");
    CHECK(scalar(fx.pool, "SELECT count(*) FROM account_person_store.link_change_history "
                          "WHERE op = 'truncate'") == "3");
    // Each principal draws its own version (under its row lock), and the principals are the
    // oidc ones only.
    CHECK(scalar(fx.pool, "SELECT count(DISTINCT version) FROM "
                          "account_person_store.link_change_history WHERE op = 'truncate'") == "3");
    CHECK(scalar(fx.pool, "SELECT count(*) FROM account_person_store.link_change_history "
                          "WHERE op = 'truncate' AND principal NOT LIKE 'oidc:%'") == "0");
    CHECK(history_of(fx.pool, "oidc:https://idp#s2") == "insert:-" + std::string(">") + a + ";truncate:->-");
    CHECK(history_version_of(fx.pool, "oidc:https://idp#s2", "1") ==
          std::to_string(fx.root("oidc:https://idp#s2").version));
    // The SAML principal is untouched by an oidc truncate.
    CHECK(history_of(fx.pool, "saml:urn:idp:x#t@example.com") == "insert:-" + std::string(">") + a);
    // A second truncate appends again: every principal still holds a link high-water above zero,
    // and the history is only ever appended to.
    exec(fx.pool, "TRUNCATE scim_store.identity_links");
    CHECK(scalar(fx.pool, "SELECT count(*) FROM account_person_store.link_change_history "
                          "WHERE op = 'truncate'") == "6");
}

TEST_CASE("account_person: a link already present when the store first opens is in the history",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScimStore scim{pool};
    AuditStore audit{pool};
    REQUIRE(scim.is_open());
    auto r = scim.create_resource("early");
    REQUIRE(r.has_value());
    REQUIRE(scim.upsert_link("https://idp", "early-sub", r->scim_id));
    AccountPersonStore store(pool, &audit);
    REQUIRE(store.is_open());
    CHECK(history_of(pool, "oidc:https://idp#early-sub") == "insert:-" + std::string(">") + r->scim_id);
}

TEST_CASE("account_person: relink X to Y, which same-human pairs survive and which are only recorded",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string x = fx.scim_id("ch-x");
    const std::string y = fx.scim_id("ch-y");
    const std::string o = "oidc:https://idp.example#ch";

    SECTION("variant A: L hand-set to scim:X, O never hand-set: the split is RECORDED, not closed") {
        REQUIRE(fx.store->set_person("local-a", scim_person_id(x), admin_template()).has_value());
        REQUIRE(fx.scim.upsert_link("https://idp.example", "ch", x));
        CHECK(same_human_root(*fx.store, "local-a", o) == RootMatch::kSame);
        REQUIRE(fx.scim.upsert_link("https://idp.example", "ch", y));
        // O's only person is now scim:Y and L's is scim:X: no shared id.
        CHECK(same_human_root(*fx.store, "local-a", o) == RootMatch::kDifferent);
        // The change is in the history with both ids, so an operator can find the pair.
        CHECK(history_of(fx.pool, o) ==
              "insert:-" + std::string(">") + x + ";update:" + x + ">" + y);
    }
    SECTION("variant B: O also hand-set to scim:X before the link moves: the pair is CLOSED") {
        REQUIRE(fx.store->set_person("local-b", scim_person_id(x), admin_template()).has_value());
        REQUIRE(fx.store->set_person(o, scim_person_id(x), admin_template()).has_value());
        REQUIRE(fx.scim.upsert_link("https://idp.example", "ch", x));
        CHECK(same_human_root(*fx.store, "local-b", o) == RootMatch::kSame);
        REQUIRE(fx.scim.upsert_link("https://idp.example", "ch", y));
        const auto root = fx.root(o);
        CHECK(root.person_id == scim_person_id(y));
        CHECK(root.hand_set_person_id == scim_person_id(x));
        CHECK(same_human_root(*fx.store, "local-b", o) == RootMatch::kSame);
    }
    SECTION("variant C: both hand-set to one name, O then linked and relinked: CLOSED") {
        REQUIRE(fx.store->set_person("local-c", "alice", admin_template()).has_value());
        REQUIRE(fx.store->set_person(o, "alice", admin_template()).has_value());
        REQUIRE(fx.scim.upsert_link("https://idp.example", "ch", x));
        CHECK(same_human_root(*fx.store, "local-c", o) == RootMatch::kSame);
        REQUIRE(fx.scim.upsert_link("https://idp.example", "ch", y));
        CHECK(same_human_root(*fx.store, "local-c", o) == RootMatch::kSame);
    }
    SECTION("variant D: L hand-set to scim:Y, O hand-set to scim:X: relinking O to Y joins them") {
        REQUIRE(fx.store->set_person("local-d", scim_person_id(y), admin_template()).has_value());
        REQUIRE(fx.scim.upsert_link("https://idp.example", "ch", x));
        CHECK(same_human_root(*fx.store, "local-d", o) == RootMatch::kDifferent);
        REQUIRE(fx.scim.upsert_link("https://idp.example", "ch", y));
        CHECK(same_human_root(*fx.store, "local-d", o) == RootMatch::kSame);
    }
}

TEST_CASE("account_person: the list marks a hand-set person a live link shadows",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string x = fx.scim_id("sh-x");
    const std::string y = fx.scim_id("sh-y");
    REQUIRE(fx.scim.upsert_link("https://idp", "same", x));
    REQUIRE(fx.scim.upsert_link("https://idp", "diff", x));
    REQUIRE(fx.scim.upsert_link("https://idp", "nohand", y));
    // Hand-set equal to the link person: nothing is shadowed.
    REQUIRE(fx.store->set_person("oidc:https://idp#same", scim_person_id(x), admin_template())
                .has_value());
    // Hand-set different from the link person: shadowed.
    REQUIRE(fx.store->set_person("oidc:https://idp#diff", "someone-else", admin_template())
                .has_value());
    // Hand-set with no link: not shadowed.
    REQUIRE(fx.store->set_person("plain", "p", admin_template()).has_value());
    auto l = fx.store->list(kAccountPersonListDefaultLimit);
    REQUIRE(l.has_value());
    std::map<std::string, bool> shadowed;
    for (const auto& e : l->entries)
        shadowed[e.root.principal] = e.shadowed();
    CHECK(shadowed.at("oidc:https://idp#same") == false);
    CHECK(shadowed.at("oidc:https://idp#diff") == true);
    CHECK(shadowed.at("oidc:https://idp#nohand") == false);
    CHECK(shadowed.at("plain") == false);
    const auto json = nlohmann::json::parse(account_person_list_json(*l).dump());
    bool saw = false;
    for (const auto& item : json.at("accounts")) {
        REQUIRE(item.at("shadowed").is_boolean());
        if (item.at("principal") == "oidc:https://idp#diff") {
            saw = true;
            CHECK(item.at("shadowed").get<bool>());
        }
    }
    CHECK(saw);
}

TEST_CASE("account_person: the boot check refuses a link trigger that is not ENABLE ALWAYS "
          "and any missing machinery",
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
    // The shipped state: every trigger is 'A'.
    CHECK(scalar(pool, "SELECT string_agg(DISTINCT tgenabled::text, ',') FROM pg_trigger "
                       "WHERE tgname LIKE 'account_person_link_%'") == "A");
    SECTION("DISABLE TRIGGER") {
        exec(pool, "ALTER TABLE scim_store.identity_links DISABLE TRIGGER account_person_link_version");
        AccountPersonStore s(pool, &audit);
        CHECK_FALSE(s.is_open());
    }
    SECTION("ENABLE REPLICA TRIGGER") {
        exec(pool, "ALTER TABLE scim_store.saml_identity_links "
                   "ENABLE REPLICA TRIGGER account_person_link_truncate");
        AccountPersonStore s(pool, &audit);
        CHECK_FALSE(s.is_open());
        CHECK(s.open_error().find("saml_identity_links account_person_link_truncate") !=
              std::string::npos);
    }
    SECTION("plain ENABLE TRIGGER (origin only)") {
        exec(pool, "ALTER TABLE scim_store.identity_links ENABLE TRIGGER account_person_link_version");
        AccountPersonStore s(pool, &audit);
        CHECK_FALSE(s.is_open());
    }
    SECTION("link_change_history missing") {
        exec(pool, "DROP TABLE account_person_store.link_change_history");
        AccountPersonStore s(pool, &audit);
        CHECK_FALSE(s.is_open());
        CHECK(s.open_error().find("link_change_history") != std::string::npos);
    }
    SECTION("principal_version missing") {
        exec(pool, "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
        AccountPersonStore s(pool, &audit);
        CHECK_FALSE(s.is_open());
        CHECK(s.open_error().find("principal_version") != std::string::npos);
    }
    SECTION("mapping_version_seq missing") {
        exec(pool, "ALTER SEQUENCE account_person_store.mapping_version_seq "
                   "RENAME TO seq_gone");
        AccountPersonStore s(pool, &audit);
        CHECK_FALSE(s.is_open());
        CHECK(s.open_error().find("mapping_version_seq") != std::string::npos);
    }
    SECTION("a trigger function missing") {
        exec(pool, "ALTER FUNCTION account_person_store.bump_truncated_links() RENAME TO gone_fn");
        AccountPersonStore s(pool, &audit);
        CHECK_FALSE(s.is_open());
    }
}

TEST_CASE("account_person: the documented repair SQL clears an ambiguous link and is recorded",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string a = fx.scim_id("fix-a");
    const std::string b = fx.scim_id("fix-b");
    REQUIRE(fx.scim.upsert_saml_link("a", "b#c", a));
    REQUIRE(fx.scim.upsert_saml_link("a#b", "c", b));
    const auto before = fx.root("saml:a#b#c");
    REQUIRE(before.cause == UnresolvedCause::kAmbiguousLink);
    // The two statements of docs/user-manual/server-admin.md, "Repairing an ambiguous account
    // link".
    const std::string find =
        "SELECT l.entity_id, l.name_id, l.scim_id, r.active AS scim_user_active, "
        "to_timestamp(l.linked_at) AS linked "
        "FROM scim_store.saml_identity_links l "
        "LEFT JOIN scim_store.scim_resources r ON r.scim_id = l.scim_id "
        "WHERE 'saml:' || l.entity_id || '#' || l.name_id = 'saml:a#b#c'";
    CHECK(scalar(fx.pool, "SELECT count(*) FROM (" + find + ") q") == "2");
    exec(fx.pool,
         "DELETE FROM scim_store.saml_identity_links WHERE entity_id = 'a#b' AND name_id = 'c'");
    const auto after = fx.root("saml:a#b#c");
    CHECK(after.kind == HumanRootKind::kPerson);
    CHECK(after.person_id == scim_person_id(a));
    CHECK(after.version > before.version);
    CHECK(scalar(fx.pool, "SELECT op FROM account_person_store.link_change_history "
                          "WHERE principal = 'saml:a#b#c' ORDER BY id DESC LIMIT 1") == "delete");
}

// The same section sends an `oidc:` name (a row the server did not write) to identity_links.
TEST_CASE("account_person: the documented repair SQL works on the OIDC link table too",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string a = fx.scim_id("ofix-a");
    const std::string b = fx.scim_id("ofix-b");
    REQUIRE(fx.scim.upsert_link("a", "b#c", a));
    REQUIRE(fx.scim.upsert_link("a#b", "c", b));
    CHECK(scalar(fx.pool, "SELECT count(*) FROM scim_store.identity_links l "
                          "LEFT JOIN scim_store.scim_resources r ON r.scim_id = l.scim_id "
                          "WHERE 'oidc:' || l.iss || '#' || l.sub = 'oidc:a#b#c'") == "2");
    exec(fx.pool, "DELETE FROM scim_store.identity_links WHERE iss = 'a#b' AND sub = 'c'");
    CHECK(fx.root("oidc:a#b#c").person_id == scim_person_id(a));
    CHECK(scalar(fx.pool, "SELECT op FROM account_person_store.link_change_history "
                          "WHERE principal = 'oidc:a#b#c' ORDER BY id DESC LIMIT 1") == "delete");
}

TEST_CASE("account_person: an ambiguous name or an invalid name is permanent, a failed read is not",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string a = fx.scim_id("pm-a");
    const std::string b = fx.scim_id("pm-b");
    // (iss "a", sub "b#c") and (iss "a#b", sub "c") both spell oidc:a#b#c.
    REQUIRE(fx.scim.upsert_link("a", "b#c", a));
    REQUIRE(fx.scim.upsert_link("a#b", "c", b));
    const auto amb = fx.root("oidc:a#b#c");
    CHECK(amb.kind == HumanRootKind::kUnresolved);
    CHECK(amb.cause == UnresolvedCause::kAmbiguousLink);
    CHECK(same_human_root(*fx.store, "kim", "oidc:a#b#c") == RootMatch::kUndecidable);
    CHECK(same_human_root(*fx.store, "oidc:a#b#c", "kim") == RootMatch::kUndecidable);
    CHECK(same_human_root(*fx.store, "oidc:a#b#c", "oidc:a#b#c") == RootMatch::kSame);

    // A hand-set person on the ambiguous principal does not rescue it.
    REQUIRE(fx.store->set_person("oidc:a#b#c", "p", admin_template()).has_value());
    CHECK(fx.root("oidc:a#b#c").cause == UnresolvedCause::kAmbiguousLink);

    // Too many '#' splits.
    std::string many = "oidc:";
    for (int i = 0; i < 40; ++i)
        many += "x#";
    many += "y";
    const auto ts = fx.root(many);
    CHECK(ts.kind == HumanRootKind::kUnresolved);
    CHECK(ts.cause == UnresolvedCause::kTooManySplits);

    // A name past the byte bound.
    const std::string huge = "oidc:" + std::string(3000, 'q') + "#s";
    const auto big = fx.root(huge);
    CHECK(big.kind == HumanRootKind::kUnresolved);
    CHECK(big.cause == UnresolvedCause::kNameInvalid);

    // A failed read: transient, EXCEPT where the name alone proves a permanent cause.
    exec(fx.pool, "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    const std::string names[] = {"kim", "oidc:a#b#c", huge, many};
    const auto roots = fx.store->resolve(names);
    REQUIRE(roots.size() == 4);
    CHECK(roots[0].cause == UnresolvedCause::kReadFailed);
    CHECK(roots[1].cause == UnresolvedCause::kReadFailed);
    CHECK(roots[2].cause == UnresolvedCause::kNameInvalid);
    CHECK(roots[3].cause == UnresolvedCause::kTooManySplits);
    CHECK(same_human_root(*fx.store, "kim", "oidc:a#b#c") == RootMatch::kUnknown);
    CHECK(same_human_root(*fx.store, "kim", huge) == RootMatch::kUndecidable);
}

// ── Four-eyes P3 fix round 2 ────────────────────────────────────────────────

TEST_CASE("account_person: a refused audit row rolls the mapping change back (set and clear)",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    yuzu::MetricsRegistry metrics;
    fx.store->set_metrics(&metrics);
    REQUIRE(fx.store->set_person("alice", "p-old", admin_template()).has_value());
    const auto before = fx.root("alice");
    REQUIRE(before.person_id == "p-old");
    const std::string seq_before =
        scalar(fx.pool, "SELECT last_value FROM account_person_store.mapping_version_seq");
    REQUIRE(audit_rows(fx.pool, "account_person.set") == 1);

    // The audit table is gone for the duration: the in-transaction audit INSERT fails, so the
    // whole write must roll back (the mapping row, the version row and the history).
    exec(fx.pool, "ALTER TABLE audit_store.audit_events RENAME TO audit_events_gone");
    auto set = fx.store->set_person("alice", "p-new", admin_template());
    auto cleared = fx.store->clear_person("alice", admin_template());
    auto fresh = fx.store->set_person("bob", "p-bob", admin_template());
    exec(fx.pool, "ALTER TABLE audit_store.audit_events_gone RENAME TO audit_events");

    REQUIRE_FALSE(set.has_value());
    CHECK(set.error() == MappingWriteError::kAuditFailed);
    REQUIRE_FALSE(cleared.has_value());
    CHECK(cleared.error() == MappingWriteError::kAuditFailed);
    REQUIRE_FALSE(fresh.has_value());
    CHECK(fresh.error() == MappingWriteError::kAuditFailed);

    const auto after = fx.root("alice");
    CHECK(after.person_id == "p-old");
    CHECK(after.version == before.version);
    CHECK(fx.root("bob").kind == HumanRootKind::kUnmapped);
    CHECK(fx.root("bob").version == 0);
    CHECK(audit_rows(fx.pool, "account_person.set") == 1);
    CHECK(audit_rows(fx.pool, "account_person.cleared") == 0);
    // A rolled-back write leaves no placeholder row for a principal it never mapped.
    CHECK(scalar(fx.pool, "SELECT count(*) FROM account_person_store.principal_version "
                          "WHERE principal = 'bob'") == "0");
    // (A sequence value drawn by a rolled-back transaction is never returned, so it is not
    // asserted: only the rows are.)
    (void)seq_before;

    CHECK(metrics.counter(AccountPersonStore::kWriteMetric,
                          {{"op", "set"}, {"result", "audit_failed"}}).value() == 2.0);
    CHECK(metrics.counter(AccountPersonStore::kWriteMetric,
                          {{"op", "clear"}, {"result", "audit_failed"}}).value() == 1.0);

    // And the store is not stuck: the same write goes through once the audit table is back.
    auto ok = fx.store->set_person("alice", "p-new", admin_template());
    REQUIRE(ok.has_value());
    CHECK(ok->changed);
    CHECK(fx.root("alice").person_id == "p-new");
}

// ── The version is drawn under the row lock (never before the lock wait) ─────────────────────────

namespace {

/// The pre-fix trigger bodies, kept ONLY so the tests below can prove they detect the defect: the
/// version was drawn BEFORE the write waited for the row lock, then written from EXCLUDED.
constexpr const char* kOldRowTrigger = R"SQL(
CREATE OR REPLACE FUNCTION account_person_store.bump_link_version() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE p text; v bigint;
BEGIN
  p := 'oidc:' || NEW.iss || '#' || NEW.sub;
  v := nextval('account_person_store.mapping_version_seq');
  INSERT INTO account_person_store.principal_version (principal, link_version, link_changed_at)
    VALUES (p, v, now())
    ON CONFLICT (principal) DO UPDATE
      SET link_version = EXCLUDED.link_version, link_changed_at = EXCLUDED.link_changed_at;
  INSERT INTO account_person_store.link_change_history (principal, op, old_scim_id, new_scim_id, version)
    VALUES (p, lower(TG_OP), NULL, NEW.scim_id, v);
  RETURN NULL;
END $fn$;)SQL";

constexpr const char* kOldTruncateTrigger = R"SQL(
CREATE OR REPLACE FUNCTION account_person_store.bump_truncated_links() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE v bigint;
BEGIN
  v := nextval('account_person_store.mapping_version_seq');
  WITH bumped AS (
    UPDATE account_person_store.principal_version SET link_version = v, link_changed_at = now()
     WHERE link_version > 0 AND principal LIKE
       (CASE WHEN TG_TABLE_NAME = 'identity_links' THEN 'oidc:%' ELSE 'saml:%' END)
    RETURNING principal)
  INSERT INTO account_person_store.link_change_history (principal, op, version)
    SELECT principal, 'truncate', v FROM bumped ORDER BY principal;
  RETURN NULL;
END $fn$;)SQL";

struct RaceResult {
    std::int64_t other_writer_version{0}; ///< the version the lock holder committed
    std::int64_t effective_after{0};      ///< the principal's effective version once both finished
    std::string history_version;          ///< the version the link change's history row carries
    bool link_write_ok{false};
};

/// Writer X holds the principal's row lock and has not yet changed anything. The link writer B
/// starts and blocks on that lock (the test waits until Postgres reports it waiting). X then
/// commits a hand-set style change, drawing its version AFTER B started. B resumes last. If B drew
/// its version before it waited, it holds a number LOWER than X's committed one and writes it
/// over the row: an effective change that does not raise the effective version.
RaceResult race_with_lock_holder(Fx& fx, const std::string& principal,
                                 const std::function<bool()>& blocked_writer) {
    RaceResult out;
    // Declared before the holder lease: on a failed assertion the lease is destroyed first (the
    // pool rolls the transaction back, freeing the lock), then the writer is joined. The
    // writer's lock wait is also bounded by the pool's lock_timeout.
    yuzu::test::JoiningThread writer;
    auto holder = fx.pool.acquire();
    REQUIRE(holder);
    const auto sql = [&](const std::string& s) {
        auto r = pg::exec_params(holder.get(), s.c_str(), std::vector<std::string>{});
        INFO(s << " -> " << PQerrorMessage(holder.get()));
        REQUIRE(r.ok());
        return r;
    };
    sql("BEGIN");
    sql("SELECT 1 FROM account_person_store.principal_version WHERE principal = '" + principal +
        "' FOR UPDATE");
    writer = yuzu::test::JoiningThread([&] { out.link_write_ok = blocked_writer(); });
    bool waiting = false;
    for (int i = 0; i < 100 && !waiting; ++i) {
        waiting = std::stoi(scalar(fx.pool,
                                   "SELECT count(*) FROM pg_stat_activity WHERE datname = "
                                   "current_database() AND wait_event_type = 'Lock'")) >= 1;
        if (!waiting)
            std::this_thread::sleep_for(50ms);
    }
    REQUIRE(waiting);
    auto drawn = sql("UPDATE account_person_store.principal_version SET manual_version = "
                     "nextval('account_person_store.mapping_version_seq'), manual_changed_at = now() "
                     "WHERE principal = '" + principal + "' RETURNING manual_version");
    out.other_writer_version = std::stoll(PQgetvalue(drawn.get(), 0, 0));
    sql("COMMIT");
    holder = {};
    writer.join();
    out.effective_after = fx.root(principal).version;
    return out;
}

} // namespace

TEST_CASE("account_person: a link write that waits for the row lock draws its version after it, so "
          "the version never moves backwards",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string a = fx.scim_id("race-a");
    const std::string b = fx.scim_id("race-b");
    const std::string principal = "oidc:i#j";
    REQUIRE(fx.scim.upsert_link("i", "j", a));
    const auto before = fx.root(principal).version;

    const auto run = [&] {
        return race_with_lock_holder(fx, principal, [&] {
            return static_cast<bool>(fx.scim.upsert_link("i", "j", b));
        });
    };
    const auto r = run();
    REQUIRE(r.link_write_ok);
    CHECK(r.other_writer_version > before);
    // The relink committed AFTER the other writer, so the effective version is above its version.
    CHECK(r.effective_after > r.other_writer_version);
    CHECK(fx.root(principal).person_id == scim_person_id(b));
    // The history row carries the version the link row was given, which is that one.
    CHECK(std::stoll(history_version_of(fx.pool, principal, "1")) == r.effective_after);

    // Control: with the pre-fix trigger text the same race ends BELOW the other writer's version,
    // so the effective version does not move: the test above fails on the old trigger.
    exec(fx.pool, kOldRowTrigger);
    const std::string c = fx.scim_id("race-c");
    const auto old = race_with_lock_holder(fx, principal, [&] {
        return static_cast<bool>(fx.scim.upsert_link("i", "j", c));
    });
    REQUIRE(old.link_write_ok);
    CHECK(old.effective_after == old.other_writer_version);
}

TEST_CASE("account_person: a TRUNCATE of the link table draws each version under that row's lock",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string a = fx.scim_id("trunc-a");
    const std::string principal = "oidc:i#j";
    REQUIRE(fx.scim.upsert_link("i", "j", a));

    const auto truncate = [&] {
        auto lease = fx.pool.acquire();
        if (!lease)
            return false;
        return pg::exec_params(lease.get(), "TRUNCATE scim_store.identity_links",
                               std::vector<std::string>{})
            .ok();
    };
    const auto r = race_with_lock_holder(fx, principal, truncate);
    REQUIRE(r.link_write_ok);
    CHECK(r.effective_after > r.other_writer_version);
    CHECK(history_of(fx.pool, principal) == "insert:->" + a + ";truncate:->-");
    CHECK(std::stoll(history_version_of(fx.pool, principal, "1")) == r.effective_after);

    // Control: the pre-fix statement trigger drew one number before the UPDATE waited.
    exec(fx.pool, kOldTruncateTrigger);
    const std::string b = fx.scim_id("trunc-b");
    REQUIRE(fx.scim.upsert_link("i", "j", b));
    const auto old = race_with_lock_holder(fx, principal, truncate);
    REQUIRE(old.link_write_ok);
    CHECK(old.effective_after == old.other_writer_version);
}

TEST_CASE("account_person: a repeat of a write that already landed changes nothing",
          "[account_person][pg]") {
    // The recovery a caller is told to follow after an unknown outcome (a lost COMMIT answer):
    // read, then repeat. The repeat of a write that did land is a no-op with no second audit row.
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    auto first = fx.store->set_person("alice", "p1", admin_template());
    REQUIRE(first.has_value());
    CHECK(first->changed);
    auto repeat = fx.store->set_person("alice", "p1", admin_template());
    REQUIRE(repeat.has_value());
    CHECK_FALSE(repeat->changed);
    CHECK(repeat->manual_version == first->manual_version);
    CHECK(audit_rows(fx.pool, "account_person.set") == 1);
    auto clear_first = fx.store->clear_person("alice", admin_template());
    REQUIRE(clear_first.has_value());
    auto clear_repeat = fx.store->clear_person("alice", admin_template());
    REQUIRE(clear_repeat.has_value());
    CHECK_FALSE(clear_repeat->changed);
    CHECK(audit_rows(fx.pool, "account_person.cleared") == 1);
    // A statement that failed before any COMMIT was asked for is certain: nothing was changed. It
    // is a store fault, never an audit fault.
    exec(fx.pool, "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    auto down = fx.store->set_person("bob", "p2", admin_template());
    REQUIRE_FALSE(down.has_value());
    CHECK(down.error() == MappingWriteError::kStoreUnavailableNoChange);
    CHECK(mapping_write_refusal_detail(down.error()) ==
          "refused: store_unavailable outcome_unknown=false");
    CHECK(mapping_write_refusal_detail(MappingWriteError::kAuditFailed) ==
          "refused: audit_failed");
    exec(fx.pool, "ALTER TABLE account_person_store.pv_gone RENAME TO principal_version");

    // A COMMIT that fails after every statement succeeded cannot say whether it took effect, so
    // the outcome is unknown. A deferred constraint trigger that raises makes COMMIT itself fail.
    exec(fx.pool,
         "CREATE FUNCTION account_person_store.fail_at_commit() RETURNS trigger LANGUAGE plpgsql "
         "AS $f$ BEGIN RAISE EXCEPTION 'injected: the COMMIT is refused'; END $f$");
    exec(fx.pool,
         "CREATE CONSTRAINT TRIGGER fail_at_commit AFTER INSERT OR UPDATE ON "
         "account_person_store.principal_version DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
         "EXECUTE FUNCTION account_person_store.fail_at_commit()");
    auto lost = fx.store->set_person("bob", "p2", admin_template());
    REQUIRE_FALSE(lost.has_value());
    CHECK(lost.error() == MappingWriteError::kStoreUnavailable);
    CHECK(mapping_write_refusal_detail(lost.error()) ==
          "refused: store_unavailable outcome_unknown=true");
    exec(fx.pool, "DROP TRIGGER fail_at_commit ON account_person_store.principal_version");
    // (Here the COMMIT really did not land; the unknown outcome is about what the store can tell.)
    CHECK(fx.root("bob").kind == HumanRootKind::kUnmapped);
}

TEST_CASE("account_person: the audit detail of a set and a clear row has one grammar",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    REQUIRE(fx.store->set_person("alice", "p1", admin_template()).has_value());
    REQUIRE(fx.store->set_person("alice", "p2", admin_template()).has_value());
    REQUIRE(fx.store->clear_person("alice", admin_template()).has_value());
    const auto detail = [&](const char* action, const char* nth) {
        return scalar(fx.pool, std::string("SELECT detail FROM audit_store.audit_events WHERE "
                                           "action = '") + action +
                                   "' ORDER BY id OFFSET " + nth + " LIMIT 1");
    };
    // Tokens: person previous manual_version effective_person effective_source effective_version,
    // single-space separated, in that order.
    const auto shape = [](const std::string& d) {
        std::vector<std::string> keys;
        std::size_t pos = 0;
        while (pos < d.size()) {
            const auto sp = d.find(' ', pos);
            const auto tok = d.substr(pos, sp == std::string::npos ? sp : sp - pos);
            keys.push_back(tok.substr(0, tok.find('=')));
            if (sp == std::string::npos)
                break;
            pos = sp + 1;
        }
        return keys;
    };
    const std::vector<std::string> keys{"person",           "previous",
                                        "manual_version",   "effective_person",
                                        "effective_source", "effective_version"};
    const auto d1 = detail("account_person.set", "0");
    const auto d2 = detail("account_person.set", "1");
    const auto d3 = detail("account_person.cleared", "0");
    CHECK(shape(d1) == keys);
    CHECK(shape(d2) == keys);
    CHECK(shape(d3) == keys);
    CHECK(d1.starts_with("person=p1 previous="));
    CHECK(d2.starts_with("person=p2 previous=p1 manual_version="));
    CHECK(d2.find(" effective_person=p2 effective_source=hand_set effective_version=") !=
          std::string::npos);
    CHECK(d3.find("previous=p2 ") != std::string::npos);
    CHECK(d3.find(" effective_source=none ") != std::string::npos);
    CHECK(scalar(fx.pool, "SELECT target_type || '|' || target_id FROM audit_store.audit_events "
                          "WHERE action = 'account_person.set' ORDER BY id LIMIT 1") ==
          "AccountPerson|alice");
}

TEST_CASE("account_person: refusal and degrade counters", "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    yuzu::MetricsRegistry metrics;
    fx.store->set_metrics(&metrics);
    const auto unresolved = [&](const char* reason) {
        return metrics.counter(AccountPersonStore::kUnresolvedMetric, {{"reason", reason}})
            .value();
    };
    const auto writes = [&](const char* op, const char* result) {
        return metrics.counter(AccountPersonStore::kWriteMetric,
                               {{"op", op}, {"result", result}})
            .value();
    };
    // Every pre-seeded series is PRESENT in the rendered exposition at 0 before anything happened.
    // The exposition is read (not metrics.counter(), which would create a missing series on demand
    // and read 0 whether or not set_metrics seeded it), so removing the pre-seed fails this.
    const std::string exposition = metrics.serialize();
    const auto series = [&](const std::string& name, const std::string& labels) {
        return exposition.find(name + "{" + labels + "} 0\n") != std::string::npos;
    };
    for (const char* reason : {"read_failed", "ambiguous_link", "too_many_splits", "name_invalid"})
        CHECK(series(AccountPersonStore::kUnresolvedMetric, std::string("reason=\"") + reason + "\""));
    for (const char* op : {"set", "clear"})
        for (const char* result : {"changed", "unchanged", "invalid_principal", "invalid_person",
                                   "store_unavailable", "audit_failed"})
            CHECK(series(AccountPersonStore::kWriteMetric,
                         std::string("op=\"") + op + "\",result=\"" + result + "\""));

    CHECK(fx.store->set_person("alice", "p1", admin_template()).has_value());
    CHECK(fx.store->set_person("alice", "p1", admin_template()).has_value());
    CHECK(fx.store->clear_person("alice", admin_template()).has_value());
    CHECK_FALSE(fx.store->set_person("alice", "bad id", admin_template()).has_value());
    CHECK_FALSE(fx.store->clear_person("engine:e", admin_template()).has_value());
    CHECK(writes("set", "changed") == 1.0);
    CHECK(writes("set", "unchanged") == 1.0);
    CHECK(writes("clear", "changed") == 1.0);
    CHECK(writes("set", "invalid_person") == 1.0);
    CHECK(writes("clear", "invalid_principal") == 1.0);

    const std::string a = fx.scim_id("amb-a");
    const std::string b = fx.scim_id("amb-b");
    REQUIRE(fx.scim.upsert_link("i#j", "k", a));
    REQUIRE(fx.scim.upsert_link("i", "j#k", b));
    CHECK(fx.root("oidc:i#j#k").kind == HumanRootKind::kUnresolved);
    CHECK(unresolved("ambiguous_link") == 1.0);
    CHECK(unresolved("read_failed") == 0.0);

    exec(fx.pool, "ALTER TABLE account_person_store.principal_version RENAME TO pv_gone");
    CHECK(fx.root("kim").kind == HumanRootKind::kUnresolved);
    CHECK(unresolved("read_failed") == 1.0);
    auto down = fx.store->set_person("kim", "p", admin_template());
    REQUIRE_FALSE(down.has_value());
    CHECK(writes("set", "store_unavailable") == 1.0);
    // A held-connection read counts the same way.
    const std::string names[] = {"kim", "lee"};
    auto lease = fx.pool.acquire();
    REQUIRE(lease);
    const auto roots = fx.store->resolve_on(lease.get(), names);
    CHECK(roots.size() == 2);
    // One for the root("kim") read above and one for each of the two names read here.
    CHECK(unresolved("read_failed") == 3.0);
}

TEST_CASE("account_person: SAML links version, record history and survive a re-login",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string erin = fx.scim_id("saml-erin");
    const std::string fay = fx.scim_id("saml-fay");
    const std::string p = "saml:urn:idp:x#erin@example.com";
    const auto gt = std::string(">");

    // insert
    REQUIRE(fx.scim.upsert_saml_link("urn:idp:x", "erin@example.com", erin));
    CHECK(history_of(fx.pool, p) == "insert:-" + gt + erin);
    const auto v_insert = fx.root(p).version;
    CHECK(v_insert > 0);
    // a re-login (same resource): no row, no version
    REQUIRE(fx.scim.upsert_saml_link("urn:idp:x", "erin@example.com", erin));
    CHECK(history_of(fx.pool, p) == "insert:-" + gt + erin);
    CHECK(fx.root(p).version == v_insert);
    // relink to another resource: one row with both ids at a higher version
    REQUIRE(fx.scim.upsert_saml_link("urn:idp:x", "erin@example.com", fay));
    CHECK(history_of(fx.pool, p) == "insert:-" + gt + erin + ";update:" + erin + gt + fay);
    CHECK(fx.root(p).version > v_insert);
    CHECK(fx.root(p).person_id == scim_person_id(fay));
    // a row moved to another identity: old (id, -), new (-, id)
    exec(fx.pool, "UPDATE scim_store.saml_identity_links SET name_id = 'fay@example.com' "
                  "WHERE name_id = 'erin@example.com'");
    CHECK(history_of(fx.pool, p) ==
          "insert:-" + gt + erin + ";update:" + erin + gt + fay + ";update:" + fay + gt + "-");
    CHECK(history_of(fx.pool, "saml:urn:idp:x#fay@example.com") == "update:-" + gt + fay);
    // delete
    exec(fx.pool, "DELETE FROM scim_store.saml_identity_links");
    CHECK(history_of(fx.pool, "saml:urn:idp:x#fay@example.com") ==
          "update:-" + gt + fay + ";delete:" + fay + gt + "-");
    CHECK(fx.root("saml:urn:idp:x#fay@example.com").kind == HumanRootKind::kUnmapped);
    // The OIDC principal space is untouched by every SAML change.
    CHECK(scalar(fx.pool, "SELECT count(*) FROM account_person_store.link_change_history WHERE "
                          "principal LIKE 'oidc:%'") == "0");
}

TEST_CASE("account_person: a SAML TRUNCATE writes one history row per SAML principal only",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string a = fx.scim_id("st-a");
    REQUIRE(fx.scim.upsert_saml_link("urn:idp:x", "one@example.com", a));
    REQUIRE(fx.scim.upsert_saml_link("urn:idp:x", "two@example.com", a));
    REQUIRE(fx.scim.upsert_link("https://idp", "o1", a));
    exec(fx.pool, "TRUNCATE scim_store.saml_identity_links");
    CHECK(scalar(fx.pool, "SELECT count(*) FROM account_person_store.link_change_history "
                          "WHERE op = 'truncate'") == "2");
    CHECK(scalar(fx.pool, "SELECT count(*) FROM account_person_store.link_change_history "
                          "WHERE op = 'truncate' AND principal NOT LIKE 'saml:%'") == "0");
    CHECK(scalar(fx.pool, "SELECT count(DISTINCT version) FROM "
                          "account_person_store.link_change_history WHERE op = 'truncate'") == "2");
    CHECK(history_of(fx.pool, "saml:urn:idp:x#one@example.com") ==
          "insert:-" + std::string(">") + a + ";truncate:->-");
    CHECK(history_of(fx.pool, "oidc:https://idp#o1") == "insert:-" + std::string(">") + a);
    CHECK(fx.root("saml:urn:idp:x#one@example.com").kind == HumanRootKind::kUnmapped);
}

TEST_CASE("account_person: a SAML link present when the store first opens is in the history",
          "[account_person][pg]") {
    YUZU_REQUIRE_PG_DB(db);
    pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    ScimStore scim{pool};
    AuditStore audit{pool};
    REQUIRE(scim.is_open());
    auto r = scim.create_resource("early-saml");
    REQUIRE(r.has_value());
    REQUIRE(scim.upsert_saml_link("urn:idp:early", "early@example.com", r->scim_id));
    AccountPersonStore store(pool, &audit);
    REQUIRE(store.is_open());
    CHECK(history_of(pool, "saml:urn:idp:early#early@example.com") ==
          "insert:-" + std::string(">") + r->scim_id);
    const std::string names[] = {"saml:urn:idp:early#early@example.com"};
    const auto roots = store.resolve(names);
    REQUIRE(roots.size() == 1);
    CHECK(roots[0].source == PersonSource::kSamlLink);
    CHECK(roots[0].version > 0);
}

TEST_CASE("account_person: a replica-role session still fires the link triggers",
          "[account_person][pg]") {
    // ENABLE ALWAYS: a restore or a logical apply (session_replication_role = replica) must
    // not skip the version bump.
    YUZU_REQUIRE_PG_DB(db);
    Fx fx(db.dsn());
    const std::string a = fx.scim_id("rep-a");
    {
        auto lease = fx.pool.acquire();
        REQUIRE(lease);
        auto set_role = pg::exec_params(lease.get(), "SET session_replication_role = replica",
                                        std::vector<std::string>{});
        REQUIRE(set_role.ok());
        auto ins = pg::exec_params(
            lease.get(),
            "INSERT INTO scim_store.identity_links (iss, sub, scim_id, linked_at) VALUES "
            "('https://idp', 'rep', $1, 1)",
            std::vector<std::string>{a});
        REQUIRE(ins.ok());
        // The lease goes back to the pool: reset the role so no other test sees a replica session.
        auto reset = pg::exec_params(lease.get(), "SET session_replication_role = origin",
                                     std::vector<std::string>{});
        REQUIRE(reset.ok());
    }
    CHECK(history_of(fx.pool, "oidc:https://idp#rep") == "insert:-" + std::string(">") + a);
}
