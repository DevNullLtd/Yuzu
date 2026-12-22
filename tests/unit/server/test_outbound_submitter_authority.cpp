/**
 * test_outbound_submitter_authority.cpp -- PR 1.8 (outbound REST engine): the send-time check of
 * the submitter (outbound_submitter_authority.hpp). A pure decision over wired reads, so every
 * case drives it with fakes. No Postgres, no server.
 */
#include "outbound_submitter_authority.hpp"

#include <catch2/catch_test_macros.hpp>

#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::server::outbound;
using V = AuthorityVerdict;
using R = RbacEnforcement;

namespace {

struct Reads {
    R mode = R::Enforced;
    std::optional<bool> execute = true;
    std::optional<bool> local_admin = false;
    std::optional<bool> active = true;
    mutable std::vector<std::string> calls;

    SubmitterAuthorityReads wire() const {
        SubmitterAuthorityReads reads;
        reads.enforcement = [this] {
            calls.emplace_back("enforcement");
            return mode;
        };
        reads.holds_execute = [this](const std::string& who) {
            calls.push_back("execute:" + who);
            return execute;
        };
        reads.holds_local_admin_role = [this](const std::string& who) {
            calls.push_back("local_admin:" + who);
            return local_admin;
        };
        reads.account_active = [this](const std::string& who) {
            calls.push_back("active:" + who);
            return active;
        };
        return reads;
    }
    V verdict(std::string_view who) const { return OutboundSubmitterAuthority{wire()}.check(who); }
};

} // namespace

TEST_CASE("submitter authority: enforced RBAC permits a holder of Execute on an active account",
          "[outbound_submit][outbound_authority]") {
    Reads r;
    CHECK(r.verdict("alice") == V::Permitted);
    // The grant is the securable pair, read for this user, and the account state is checked too.
    REQUIRE(r.calls.size() == 3);
    CHECK(r.calls[0] == "enforcement");
    CHECK(r.calls[1] == "execute:alice");
    CHECK(r.calls[2] == "active:alice");
}

TEST_CASE("submitter authority: a grant that was removed ends the request",
          "[outbound_submit][outbound_authority]") {
    Reads r;
    r.execute = false;
    CHECK(r.verdict("alice") == V::Denied);
    // Nothing further is read once the answer is no.
    CHECK(r.calls.size() == 2);
}

TEST_CASE("submitter authority: a grant read that could not be made is a hold, never a send",
          "[outbound_submit][outbound_authority]") {
    Reads r;
    r.execute = std::nullopt;
    CHECK(r.verdict("alice") == V::Unknown);
    Reads off;
    off.mode = R::Off;
    off.local_admin = std::nullopt;
    CHECK(off.verdict("alice") == V::Unknown);
}

TEST_CASE("submitter authority: a deactivated or removed local account is denied",
          "[outbound_submit][outbound_authority]") {
    Reads r;
    r.active = false;
    CHECK(r.verdict("alice") == V::Denied);
    Reads off;
    off.mode = R::Off;
    off.local_admin = true;
    off.active = false;
    CHECK(off.verdict("alice") == V::Denied);
}

TEST_CASE("submitter authority: an account store that cannot answer is a hold",
          "[outbound_submit][outbound_authority]") {
    Reads r;
    r.active = std::nullopt;
    CHECK(r.verdict("alice") == V::Unknown);
}

TEST_CASE("submitter authority: a grant alone does not answer for a deactivated account",
          "[outbound_submit][outbound_authority]") {
    // The account check is made after a yes, so a grant row that survived a deactivation is not
    // enough.
    Reads r;
    r.execute = true;
    r.active = false;
    CHECK(r.verdict("alice") == V::Denied);
    REQUIRE(r.calls.size() == 3);
    CHECK(r.calls[2] == "active:alice");
}

TEST_CASE("submitter authority: with RBAC off the local admin role decides, not the securable",
          "[outbound_submit][outbound_authority]") {
    Reads r;
    r.mode = R::Off;
    r.execute = false; // never consulted
    r.local_admin = true;
    CHECK(r.verdict("alice") == V::Permitted);
    // The three reads of an RBAC-off check, in order: the state, the role, the account.
    REQUIRE(r.calls.size() == 3);
    CHECK(r.calls[0] == "enforcement");
    CHECK(r.calls[1] == "local_admin:alice");
    CHECK(r.calls[2] == "active:alice");
    for (const auto& call : r.calls)
        CHECK(call.rfind("execute:", 0) != 0);
    r.local_admin = false;
    r.execute = true; // would permit, but is not read with RBAC off
    CHECK(r.verdict("alice") == V::Denied);
}

TEST_CASE("submitter authority: with RBAC off a role read that cannot be made is a hold",
          "[outbound_submit][outbound_authority]") {
    Reads r;
    r.mode = R::Off;
    r.local_admin = std::nullopt;
    CHECK(r.verdict("alice") == V::Unknown);
    // The account is not read once the role read failed.
    CHECK(r.calls.size() == 2);
}

TEST_CASE("submitter authority: with RBAC off an admin role on a deactivated account is denied, a "
          "non-admin role on an active account is denied",
          "[outbound_submit][outbound_authority]") {
    Reads admin_inactive;
    admin_inactive.mode = R::Off;
    admin_inactive.local_admin = true;
    admin_inactive.active = false;
    CHECK(admin_inactive.verdict("alice") == V::Denied);
    Reads user_active;
    user_active.mode = R::Off;
    user_active.local_admin = false;
    user_active.active = true;
    CHECK(user_active.verdict("alice") == V::Denied);
    // Denied before the account is read.
    CHECK(user_active.calls.size() == 2);
}

TEST_CASE("submitter authority: an enforcement state that cannot be confirmed is a hold",
          "[outbound_submit][outbound_authority]") {
    Reads r;
    r.mode = R::Unknown;
    CHECK(r.verdict("alice") == V::Unknown);
    CHECK(r.calls.size() == 1); // no grant is read on a state nobody confirmed
}

TEST_CASE("submitter authority: a federated or empty id is denied without any read",
          "[outbound_submit][outbound_authority]") {
    for (const char* who : {"oidc:alice", "saml:bob@corp", "a:b", ":", ""}) {
        INFO(who);
        Reads r;
        CHECK(r.verdict(who) == V::Denied);
        CHECK(r.calls.empty());
        // Denied even when every read would say yes.
        r.mode = R::Off;
        r.local_admin = true;
        CHECK(r.verdict(who) == V::Denied);
    }
}

TEST_CASE("submitter authority: a missing read is a hold, not a pass",
          "[outbound_submit][outbound_authority]") {
    Reads r;
    SubmitterAuthorityReads none;
    CHECK(OutboundSubmitterAuthority{none}.check("alice") == V::Unknown);
    auto no_execute = r.wire();
    no_execute.holds_execute = {};
    CHECK(OutboundSubmitterAuthority{no_execute}.check("alice") == V::Unknown);
    auto no_active = r.wire();
    no_active.account_active = {};
    CHECK(OutboundSubmitterAuthority{no_active}.check("alice") == V::Unknown);
    Reads off;
    off.mode = R::Off;
    auto no_admin = off.wire();
    no_admin.holds_local_admin_role = {};
    CHECK(OutboundSubmitterAuthority{no_admin}.check("alice") == V::Unknown);
}

TEST_CASE("submitter authority: the pure decision matches the class and sees the same reads",
          "[outbound_submit][outbound_authority]") {
    Reads r;
    const auto reads = r.wire();
    CHECK(decide_submitter_authority("alice", reads) == V::Permitted);
    CHECK(OutboundSubmitterAuthority{reads}.check("alice") == V::Permitted);
}

TEST_CASE("submitter authority: a read that throws leaves the exception to the caller",
          "[outbound_submit][outbound_authority]") {
    // The sender wraps the authority in its own handler (an exception before the send intent is a
    // hold); the decision does not swallow it into a pass.
    Reads r;
    auto reads = r.wire();
    reads.holds_execute = [](const std::string&) -> std::optional<bool> {
        throw std::runtime_error("store blew up");
    };
    CHECK_THROWS_AS(decide_submitter_authority("alice", reads), std::runtime_error);
}
