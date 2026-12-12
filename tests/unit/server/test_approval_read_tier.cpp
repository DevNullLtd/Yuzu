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
