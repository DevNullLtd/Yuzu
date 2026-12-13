// Pure rule of the approval read tier (#4654): FULL for a caller who may approve or who is the
// submitter, REDUCED otherwise. Empty names never match.
#include "approval_read_tier.hpp"

#include <catch2/catch_test_macros.hpp>

using yuzu::server::approval_read_tier;
using yuzu::server::ApprovalReadTier;
using yuzu::server::TierAuthority;

TEST_CASE("approval_read_tier: a caller who may approve gets the full ticket",
          "[approval][read_tier]") {
    CHECK(approval_read_tier("alice", "bob", TierAuthority::kApproveAllowed) ==
          ApprovalReadTier::kFull);
    CHECK(approval_read_tier("alice", "alice", TierAuthority::kApproveAllowed) ==
          ApprovalReadTier::kFull);
    CHECK(approval_read_tier("", "", TierAuthority::kApproveAllowed) == ApprovalReadTier::kFull);
}

TEST_CASE("approval_read_tier: the submitter gets the full ticket without approve authority",
          "[approval][read_tier]") {
    CHECK(approval_read_tier("alice", "alice", TierAuthority::kApproveDenied) ==
          ApprovalReadTier::kFull);
}

TEST_CASE("approval_read_tier: another viewer without approve authority gets the reduced ticket",
          "[approval][read_tier]") {
    CHECK(approval_read_tier("alice", "bob", TierAuthority::kApproveDenied) ==
          ApprovalReadTier::kReduced);
    // The match is exact: no case folding, no prefix, no whitespace trimming.
    CHECK(approval_read_tier("alice", "Alice", TierAuthority::kApproveDenied) ==
          ApprovalReadTier::kReduced);
    CHECK(approval_read_tier("alice", "alic", TierAuthority::kApproveDenied) ==
          ApprovalReadTier::kReduced);
    CHECK(approval_read_tier("alice", "alice ", TierAuthority::kApproveDenied) ==
          ApprovalReadTier::kReduced);
}

TEST_CASE("approval_read_tier: an empty name never matches", "[approval][read_tier]") {
    CHECK(approval_read_tier("", "", TierAuthority::kApproveDenied) == ApprovalReadTier::kReduced);
    CHECK(approval_read_tier("alice", "", TierAuthority::kApproveDenied) ==
          ApprovalReadTier::kReduced);
    CHECK(approval_read_tier("", "bob", TierAuthority::kApproveDenied) ==
          ApprovalReadTier::kReduced);
}

// ── The probe mappings and the tier helpers (#4654 qe-4, cppx-4) ───────────────────────────────
// server.cpp calls `tier_authority_from_probe` and `read_probe_from_probe`; pinning every case pair
// here means flipping `kUnavailable` (an outage read as an answer) fails a test.
#include "approval_probe_mapping.hpp"

using yuzu::server::ApprovalReadProbe;
using yuzu::server::AuthRoutes;

TEST_CASE("tier_authority_from_probe: every probe answer, and an unavailable probe is undecided",
          "[approval][read_tier][probe_mapping]") {
    using P = AuthRoutes::TierProbe;
    CHECK(yuzu::server::tier_authority_from_probe(P::kAllowed) == TierAuthority::kApproveAllowed);
    CHECK(yuzu::server::tier_authority_from_probe(P::kDenied) == TierAuthority::kApproveDenied);
    CHECK_FALSE(yuzu::server::tier_authority_from_probe(P::kUnavailable).has_value());
}

TEST_CASE("read_probe_from_probe: every probe answer, and an unavailable probe stays unavailable",
          "[approval][read_tier][probe_mapping]") {
    using P = AuthRoutes::TierProbe;
    CHECK(yuzu::server::read_probe_from_probe(P::kAllowed) == ApprovalReadProbe::kAllowed);
    CHECK(yuzu::server::read_probe_from_probe(P::kDenied) == ApprovalReadProbe::kDenied);
    CHECK(yuzu::server::read_probe_from_probe(P::kUnavailable) == ApprovalReadProbe::kUnavailable);
}

TEST_CASE("is_reduced and tier_audit_label cover both tiers", "[approval][read_tier]") {
    CHECK_FALSE(yuzu::server::is_reduced(ApprovalReadTier::kFull));
    CHECK(yuzu::server::is_reduced(ApprovalReadTier::kReduced));
    CHECK(yuzu::server::tier_audit_label(ApprovalReadTier::kFull) == " tier=full");
    CHECK(yuzu::server::tier_audit_label(ApprovalReadTier::kReduced) == " tier=reduced");
}
