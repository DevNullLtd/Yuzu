/**
 * test_guardian_baseline_model.cpp - the pure shared Baseline read model
 * (guardian_baseline_model.{hpp,cpp}): snapshot parsing, the drift rule, the assignment split and
 * the raw status census. No Postgres: every input is a plain value.
 */

#include "guardian_baseline_model.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>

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

BaselineStatusSample sample(std::string state, bool uncertain = false, bool pending = false) {
    return BaselineStatusSample{std::move(state), uncertain, pending};
}

// Tally a list of samples into one census with the production function.
BaselineStatusCensus tally(const std::vector<BaselineStatusSample>& samples) {
    BaselineStatusCensus c;
    for (const auto& s : samples)
        baseline_tally_sample(c, s);
    return c;
}

} // namespace

TEST_CASE("baseline_parse_deployed_snapshot: sorted unique strings, empty on anything unusable",
          "[guardian_baseline_model]") {
    CHECK(baseline_parse_deployed_snapshot("[\"r2\",\"r1\"]") ==
          std::vector<std::string>{"r1", "r2"});
    // Duplicates collapse: the store de-duplicates a Baseline's members, so a repeated id in the
    // snapshot must not read as drift.
    CHECK(baseline_parse_deployed_snapshot("[\"r1\",\"r1\"]") ==
          std::vector<std::string>{"r1"});
    CHECK(baseline_parse_deployed_snapshot("").empty());
    CHECK(baseline_parse_deployed_snapshot("[]").empty());
    CHECK(baseline_parse_deployed_snapshot("not json").empty());
    CHECK(baseline_parse_deployed_snapshot("{\"a\":\"b\"}").empty());
    // Any non-string element makes the whole snapshot unreadable, so none of it is returned.
    CHECK(baseline_parse_deployed_snapshot("[\"r1\",7,null,{\"a\":1}]").empty());
}

TEST_CASE("baseline_snapshot_state: ok, none and unreadable",
          "[guardian_baseline_model]") {
    // ok: deployed and a parsed array of strings, an empty array included.
    CHECK(baseline_snapshot_state("deployed", "[\"r1\"]") == kBaselineSnapshotOk);
    CHECK(baseline_snapshot_state("deployed", "[]") == kBaselineSnapshotOk);
    // none: not deployed (whatever the snapshot text).
    CHECK(baseline_snapshot_state("draft", "[\"r1\"]") == kBaselineSnapshotNone);
    CHECK(baseline_snapshot_state("draft", "") == kBaselineSnapshotNone);
    // unreadable: deployed, and the text is empty (enforcement reads it as zero guards) or not a
    // parsable array of strings.
    CHECK(baseline_snapshot_state("deployed", "") == kBaselineSnapshotUnreadable);
    CHECK(baseline_snapshot_state("deployed", "not json") == kBaselineSnapshotUnreadable);
    CHECK(baseline_snapshot_state("deployed", "{\"a\":1}") == kBaselineSnapshotUnreadable);
    CHECK(baseline_snapshot_state("deployed", "\"r1\"") == kBaselineSnapshotUnreadable);
    CHECK(baseline_snapshot_state("deployed", "[\"r1\",7]") == kBaselineSnapshotUnreadable);
    CHECK(baseline_snapshot_state("deployed", "[null]") == kBaselineSnapshotUnreadable);
}

TEST_CASE("baseline_members_drifted: the one rule, unreadable snapshots included",
          "[guardian_baseline_model]") {
    const std::string snap = "[\"r1\",\"r2\"]";
    CHECK_FALSE(baseline_members_drifted("deployed", snap, {"r1", "r2"}));
    CHECK_FALSE(baseline_members_drifted("deployed", snap, {"r2", "r1"})); // order-insensitive
    CHECK(baseline_members_drifted("deployed", snap, {"r1"}));             // a member removed
    CHECK(baseline_members_drifted("deployed", snap, {"r1", "r2", "r3"})); // a member added
    // A snapshot of "[]" is non-empty text: live members then differ from it.
    CHECK(baseline_members_drifted("deployed", "[]", {"r1"}));
    CHECK_FALSE(baseline_members_drifted("deployed", "[]", {}));
    // Never drifted: a Baseline that is not deployed.
    CHECK_FALSE(baseline_members_drifted("draft", snap, {"r9"}));
    CHECK_FALSE(baseline_members_drifted("draft", "", {"r9"}));
    CHECK_FALSE(baseline_members_drifted("draft", "not json", {"r9"}));
    // Always drifted: a deployed Baseline whose snapshot is unreadable, whatever the members.
    CHECK(baseline_members_drifted("deployed", "", {"r9"}));
    CHECK(baseline_members_drifted("deployed", "", {}));
    CHECK(baseline_members_drifted("deployed", "not json", {"r9"}));
    CHECK(baseline_members_drifted("deployed", "{\"a\":1}", {"r9"}));
    CHECK(baseline_members_drifted("deployed", "[\"r1\",7]", {"r1"})); // a non-string element
    // A duplicate in the snapshot, or in the live members, is not drift.
    CHECK_FALSE(baseline_members_drifted("deployed", "[\"r1\",\"r1\",\"r2\"]", {"r1", "r2"}));
    CHECK_FALSE(baseline_members_drifted("deployed", snap, {"r1", "r1", "r2"}));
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

TEST_CASE("baseline_tally_sample: raw state buckets, unknown catch-all, uncertain not a bucket",
          "[guardian_baseline_model]") {
    const auto c = tally({sample("compliant"), sample("compliant", /*uncertain=*/true),
                          sample("drifted"), sample("errored", false, /*pending=*/true),
                          sample("something-else")});
    CHECK(c.compliant == 2);
    CHECK(c.drifted == 1);
    CHECK(c.errored == 1);
    CHECK(c.unknown == 1);
    CHECK(c.uncertain == 2);
    CHECK(c.total() == 5); // uncertain pairs are already in a bucket
    CHECK(tally({}).total() == 0);
}

TEST_CASE("build_baseline_summary: copies the record and derives the assignment counts",
          "[guardian_baseline_model]") {
    BaselineAssignment a;
    a.include_groups = {"g1", "g2"};
    a.exclude_groups = {"g3"};
    const auto s = build_baseline_summary(record("deployed", "[\"r1\"]"), {"r2", "r3", "r4", "r5"}, a);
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
    CHECK(s.snapshot_state == "ok");
    CHECK(s.include_group_count == 2);
    CHECK(s.exclude_group_count == 1);
}

TEST_CASE("build_baseline_summary: drifted comes from the live members through the shared rule",
          "[guardian_baseline_model]") {
    const BaselineAssignment none;
    // The summary computes drift itself, so it cannot disagree with `snapshot_state`: every
    // unreadable snapshot reads drifted, whatever the live members are.
    for (const char* bad : {"", "not json", "{\"a\":1}", "[\"r1\",7]"}) {
        INFO(bad);
        for (const auto& live : {std::vector<std::string>{"r1"}, std::vector<std::string>{}}) {
            const auto s = build_baseline_summary(record("deployed", bad), live, none);
            CHECK(s.snapshot_state == "unreadable");
            CHECK(s.drifted);
            CHECK(s.member_count == live.size());
        }
    }
    // A valid empty snapshot with no live members is in sync, and says so.
    const auto empty_ok = build_baseline_summary(record("deployed", "[]"), {}, none);
    CHECK(empty_ok.snapshot_state == "ok");
    CHECK_FALSE(empty_ok.drifted);
    // Not deployed: none, not drifted, whatever the members are.
    const auto draft = build_baseline_summary(record("draft"), {"r1", "r2"}, none);
    CHECK(draft.snapshot_state == "none");
    CHECK_FALSE(draft.drifted);
    CHECK(draft.member_count == 2);
    // A readable snapshot is compared with the live members.
    CHECK(build_baseline_summary(record("deployed", "[\"r1\"]"), {"r1", "r2"}, none).drifted);
    CHECK_FALSE(build_baseline_summary(record("deployed", "[\"r1\"]"), {"r1"}, none).drifted);
}

TEST_CASE("build_baseline_detail: live members, snapshot, drift flag, assignment and raw census",
          "[guardian_baseline_model]") {
    std::unordered_map<std::string, BaselineRuleInfo> rules;
    rules["r1"] = {"Disable SMBv1", "high", "enforce"};
    rules["r2"] = {"", "low", "audit"}; // resolved but unnamed: falls back to the id
    // r3 is a live member whose rule is no longer in the catalogue.

    // Already tallied per rule by the caller, one member's rows at a time.
    const std::unordered_map<std::string, BaselineStatusCensus> statuses = {
        {"r1", tally({sample("compliant"), sample("compliant"), sample("drifted")})},
        {"r2", tally({sample("errored", /*uncertain=*/true)})},
        {"r9", tally({sample("compliant")})}, // not a member: ignored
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

    // The census is raw: no offline fold, no synthetic not-implemented pairs.
    CHECK(kBaselineCensusBasis == "raw");
    CHECK(kBaselineCensusMemberSet == "live");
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

TEST_CASE("build_baseline_detail: an unreadable snapshot is drifted with no snapshot members",
          "[guardian_baseline_model]") {
    const auto d = build_baseline_detail(record("deployed", "garbage"), {"r1"}, {}, {}, {});
    CHECK(d.summary.snapshot_state == "unreadable");
    CHECK(d.summary.drifted);
    CHECK(d.deployed_snapshot_members.empty());
}

TEST_CASE("baseline JSON projection: key order, new fields, escaping",
          "[guardian_baseline_model]") {
    std::unordered_map<std::string, BaselineRuleInfo> rules;
    rules["r1"] = {"Quote \" and \\ and \n newline", "high", "enforce"};
    const std::unordered_map<std::string, BaselineStatusCensus> statuses = {
        {"r1", tally({sample("compliant"), sample("drifted", /*uncertain=*/true)})}};
    auto rec = record("deployed", "[\"r1\"]");
    rec.description = "<b>\"x\"</b>\t";
    const auto d = build_baseline_detail(rec, {"r1"}, {{"g1", "include"}}, rules, statuses);

    const auto sj = baseline_summary_json(d.summary);
    std::vector<std::string> summary_keys;
    for (auto it = sj.begin(); it != sj.end(); ++it)
        summary_keys.push_back(it.key());
    CHECK(summary_keys ==
          std::vector<std::string>{"baseline_id", "name", "description", "lifecycle",
                                   "deployed_by", "created_by", "updated_by", "deployed_at",
                                   "created_at", "updated_at", "member_count", "drifted",
                                   "snapshot_state", "include_group_count",
                                   "exclude_group_count"});
    CHECK(sj["snapshot_state"] == "ok");

    const auto dj = baseline_detail_json(d);
    std::vector<std::string> keys;
    for (auto it = dj.begin(); it != dj.end(); ++it)
        keys.push_back(it.key());
    // The summary keys flat, then the detail keys in this order.
    REQUIRE(keys.size() == summary_keys.size() + 6);
    CHECK(std::vector<std::string>(keys.begin() + static_cast<std::ptrdiff_t>(summary_keys.size()),
                                   keys.end()) ==
          std::vector<std::string>{"members", "deployed_snapshot_members", "assignment", "census",
                                   "census_basis", "census_member_set"});
    CHECK(dj["census_basis"] == "raw");
    CHECK(dj["census_member_set"] == "live");
    CHECK(dj["census"]["total"] == 2);
    CHECK(dj["census"]["uncertain"] == 1);
    CHECK(dj["assignment"]["include_groups"] == nlohmann::ordered_json::array({"g1"}));

    // Operator-authored strings round-trip through the serialized text, so they are escaped.
    const auto text = baseline_json_text(dj);
    const auto parsed = nlohmann::json::parse(text);
    CHECK(parsed["description"] == rec.description);
    CHECK(parsed["members"][0]["name"] == "Quote \" and \\ and \n newline");
    CHECK(text.find('\n') == std::string::npos);

    // The list projection is an array of summaries in order.
    const auto list = baseline_summaries_json({d.summary, d.summary});
    CHECK(list.size() == 2);
    // Invalid UTF-8 is replaced, never thrown on.
    auto bad = d.summary;
    bad.name = "bad\xff";
    CHECK_NOTHROW(baseline_json_text(baseline_summary_json(bad)));
}

TEST_CASE("baseline_apply_list_cap: cap-1, cap, cap+1 and a zero cap",
          "[guardian_baseline_model]") {
    SECTION("under the cap keeps everything") {
        const auto r = baseline_apply_list_cap(4, 5);
        CHECK(r.kept == 4);
        CHECK_FALSE(r.truncated);
    }
    SECTION("exactly the cap keeps everything and is not truncated") {
        const auto r = baseline_apply_list_cap(5, 5);
        CHECK(r.kept == 5);
        CHECK_FALSE(r.truncated);
    }
    SECTION("one over the cap keeps the cap and says truncated") {
        const auto r = baseline_apply_list_cap(6, 5);
        CHECK(r.kept == 5);
        CHECK(r.truncated);
    }
    SECTION("an empty list is never truncated, even with a zero cap") {
        const auto r = baseline_apply_list_cap(0, 0);
        CHECK(r.kept == 0);
        CHECK_FALSE(r.truncated);
    }
    SECTION("a zero cap keeps nothing and reports truncated when rows exist") {
        const auto r = baseline_apply_list_cap(3, 0);
        CHECK(r.kept == 0);
        CHECK(r.truncated);
    }
    SECTION("the production cap is the one the list reads use") {
        const auto at = baseline_apply_list_cap(kGuardianBaselineListCap, kGuardianBaselineListCap);
        CHECK(at.kept == kGuardianBaselineListCap);
        CHECK_FALSE(at.truncated);
        const auto over =
            baseline_apply_list_cap(kGuardianBaselineListCap + 1, kGuardianBaselineListCap);
        CHECK(over.kept == kGuardianBaselineListCap);
        CHECK(over.truncated);
    }
}
