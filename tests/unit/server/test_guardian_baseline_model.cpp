/**
 * test_guardian_baseline_model.cpp - the pure shared Baseline read model
 * (guardian_baseline_model.{hpp,cpp}): snapshot parsing, the drift rule, the assignment split and
 * the raw status census. No Postgres: every input is a plain value.
 */

#include "guardian_baseline_model.hpp"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <unordered_map>
#include <vector>

using namespace yuzu::server;

namespace {

BaselineRecord record(std::string lifecycle, std::string snapshot = {}) {
    BaselineRecord r;
    r.baseline_id = "b1";
    r.name = "Workstations";
    r.description = "desc";
    r.lifecycle = std::move(lifecycle);
    r.deployed_snapshot = std::move(snapshot);
    r.created_by = "alice";
    r.updated_by = "bob";
    r.deployed_by = "carol";
    r.created_at = 100;
    r.updated_at = 200;
    r.deployed_at = 300;
    return r;
}

BaselineStatusSample sample(std::string rule, std::string state, bool uncertain = false,
                            bool pending = false) {
    return BaselineStatusSample{std::move(rule), std::move(state), uncertain, pending};
}

} // namespace

TEST_CASE("baseline_parse_deployed_snapshot: sorted strings, empty on anything unusable",
          "[guardian_baseline_model]") {
    CHECK(baseline_parse_deployed_snapshot("[\"r2\",\"r1\"]") ==
          std::vector<std::string>{"r1", "r2"});
    // Duplicates are kept: the drift rule compares the snapshot as stored.
    CHECK(baseline_parse_deployed_snapshot("[\"r1\",\"r1\"]") ==
          std::vector<std::string>{"r1", "r1"});
    // Non-string elements are skipped.
    CHECK(baseline_parse_deployed_snapshot("[\"r1\",7,null,{\"a\":1}]") ==
          std::vector<std::string>{"r1"});
    CHECK(baseline_parse_deployed_snapshot("").empty());
    CHECK(baseline_parse_deployed_snapshot("[]").empty());
    CHECK(baseline_parse_deployed_snapshot("not json").empty());
    CHECK(baseline_parse_deployed_snapshot("{\"a\":\"b\"}").empty());
}

TEST_CASE("baseline_members_drifted: only a deployed baseline with a parsable snapshot can drift",
          "[guardian_baseline_model]") {
    const std::string snap = "[\"r1\",\"r2\"]";
    CHECK_FALSE(baseline_members_drifted("deployed", snap, {"r1", "r2"}));
    CHECK_FALSE(baseline_members_drifted("deployed", snap, {"r2", "r1"})); // order-insensitive
    CHECK(baseline_members_drifted("deployed", snap, {"r1"}));             // a member removed
    CHECK(baseline_members_drifted("deployed", snap, {"r1", "r2", "r3"})); // a member added
    // A snapshot of "[]" is non-empty text: live members then differ from it.
    CHECK(baseline_members_drifted("deployed", "[]", {"r1"}));
    CHECK_FALSE(baseline_members_drifted("deployed", "[]", {}));
    // Never drifted: a draft, a never-deployed (empty snapshot) or an unparsable snapshot.
    CHECK_FALSE(baseline_members_drifted("draft", snap, {"r9"}));
    CHECK_FALSE(baseline_members_drifted("deployed", "", {"r9"}));
    CHECK_FALSE(baseline_members_drifted("deployed", "not json", {"r9"}));
    CHECK_FALSE(baseline_members_drifted("deployed", "{\"a\":1}", {"r9"}));
}

TEST_CASE("baseline_split_assignment: include and exclude, each sorted; unknown dispositions ignored",
          "[guardian_baseline_model]") {
    const auto a = baseline_split_assignment({{"g-b", "include"},
                                              {"g-z", "exclude"},
                                              {"g-a", "include"},
                                              {"g-x", "weird"},
                                              {"g-c", "exclude"}});
    CHECK(a.include_groups == std::vector<std::string>{"g-a", "g-b"});
    CHECK(a.exclude_groups == std::vector<std::string>{"g-c", "g-z"});
    const auto none = baseline_split_assignment({});
    CHECK(none.include_groups.empty());
    CHECK(none.exclude_groups.empty());
}

TEST_CASE("baseline_tally_census: raw state buckets, unknown catch-all, uncertain not a bucket",
          "[guardian_baseline_model]") {
    const auto c = baseline_tally_census({sample("r1", "compliant"),
                                          sample("r1", "compliant", /*uncertain=*/true),
                                          sample("r1", "drifted"),
                                          sample("r2", "errored", false, /*pending=*/true),
                                          sample("r2", "something-else")});
    CHECK(c.compliant == 2);
    CHECK(c.drifted == 1);
    CHECK(c.errored == 1);
    CHECK(c.unknown == 1);
    CHECK(c.uncertain == 2);
    CHECK(c.total() == 5); // uncertain pairs are already in a bucket
}

TEST_CASE("build_baseline_summary: copies the record and derives the assignment counts",
          "[guardian_baseline_model]") {
    BaselineAssignment a;
    a.include_groups = {"g1", "g2"};
    a.exclude_groups = {"g3"};
    const auto s = build_baseline_summary(record("deployed", "[\"r1\"]"), 4, true, a);
    CHECK(s.baseline_id == "b1");
    CHECK(s.name == "Workstations");
    CHECK(s.description == "desc");
    CHECK(s.lifecycle == "deployed");
    CHECK(s.created_by == "alice");
    CHECK(s.updated_by == "bob");
    CHECK(s.deployed_by == "carol");
    CHECK(s.created_at == 100);
    CHECK(s.updated_at == 200);
    CHECK(s.deployed_at == 300);
    CHECK(s.member_count == 4);
    CHECK(s.drifted);
    CHECK(s.include_group_count == 2);
    CHECK(s.exclude_group_count == 1);
}

TEST_CASE("build_baseline_detail: live members, snapshot, drift flag, assignment and raw census",
          "[guardian_baseline_model]") {
    std::unordered_map<std::string, BaselineRuleInfo> rules;
    rules["r1"] = {"Disable SMBv1", "high", "enforce"};
    rules["r2"] = {"", "low", "audit"}; // resolved but unnamed: falls back to the id
    // r3 is a live member whose rule is no longer in the catalogue.

    const std::vector<BaselineStatusSample> statuses = {
        sample("r1", "compliant"), sample("r1", "compliant"), sample("r1", "drifted"),
        sample("r2", "errored", /*uncertain=*/true),
        sample("r9", "compliant"), // not a member: ignored
    };
    const auto d = build_baseline_detail(
        record("deployed", "[\"r1\",\"r2\"]"), {"r3", "r1", "r2"},
        {{"g-in", "include"}, {"g-ex", "exclude"}}, rules, statuses);

    // Live members are sorted; the snapshot is exposed beside them, not instead of them.
    REQUIRE(d.members.size() == 3);
    CHECK(d.members[0].rule_id == "r1");
    CHECK(d.members[1].rule_id == "r2");
    CHECK(d.members[2].rule_id == "r3");
    CHECK(d.deployed_snapshot_members == std::vector<std::string>{"r1", "r2"});
    CHECK(d.summary.member_count == 3);
    CHECK(d.summary.drifted); // r3 was added after the deploy

    CHECK(d.members[0].name == "Disable SMBv1");
    CHECK(d.members[0].severity == "high");
    CHECK(d.members[0].enforcement_mode == "enforce");
    CHECK(d.members[0].rule_resolved);
    CHECK(d.members[0].census.compliant == 2);
    CHECK(d.members[0].census.drifted == 1);

    CHECK(d.members[1].name == "r2");
    CHECK(d.members[1].rule_resolved);
    CHECK(d.members[1].census.errored == 1);
    CHECK(d.members[1].census.uncertain == 1);

    CHECK(d.members[2].name == "r3");
    CHECK_FALSE(d.members[2].rule_resolved);
    CHECK(d.members[2].severity.empty());
    CHECK(d.members[2].census.total() == 0);

    CHECK(d.census.compliant == 2);
    CHECK(d.census.drifted == 1);
    CHECK(d.census.errored == 1);
    CHECK(d.census.uncertain == 1);
    CHECK(d.census.total() == 4); // the r9 row is not counted

    CHECK(d.assignment.include_groups == std::vector<std::string>{"g-in"});
    CHECK(d.assignment.exclude_groups == std::vector<std::string>{"g-ex"});
    CHECK(d.summary.include_group_count == 1);
    CHECK(d.summary.exclude_group_count == 1);

    // The census is raw: no offline fold, no synthetic not-implemented pairs, stated on the value.
    CHECK_FALSE(d.census_offline_folded);
    CHECK_FALSE(d.census_not_implemented_counted);
}

TEST_CASE("build_baseline_detail: a draft with no members, no assignment and no census is a clean empty",
          "[guardian_baseline_model]") {
    const auto d = build_baseline_detail(record("draft"), {}, {}, {}, {});
    CHECK(d.members.empty());
    CHECK(d.deployed_snapshot_members.empty());
    CHECK_FALSE(d.summary.drifted);
    CHECK(d.summary.member_count == 0);
    CHECK(d.census.total() == 0);
    CHECK(d.assignment.include_groups.empty());
    CHECK(d.assignment.exclude_groups.empty());
}
