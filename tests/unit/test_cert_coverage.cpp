/**
 * test_cert_coverage.cpp -- the typed coverage model (agents/shared/cert_coverage.hpp): the state tokens, the one
 * is_gap, the closed reason table and the per-source tally. Pure.
 *
 * MUTATION NOTES (each guard was removed in turn and the named case went red):
 *  - is_gap returning true for `unsupported` or `continuing`: "is_gap over the six states".
 *  - the check of a literal reason: a literal not in the table stops a constant evaluation from compiling (no case).
 *  - reason_from accepting any token: "a run-time token the table does not hold gives no Reason".
 *  - the tally's first-met order, counts and cap: "first-met order and counts", "a ninth reason".
 *  - the state rule (a gap before a non-gap): "the state of a tally".
 */

#include <catch2/catch_test_macros.hpp>

#include <cert_coverage.hpp>

#include "cert_reasons_column.hpp"

#include <set>
#include <string>

namespace sc = yuzu::shared::cert;
using sc::CoverageState;
using sc::CoverageTally;

TEST_CASE("cert coverage: is_gap over the six states", "[cert][coverage]") {
    CHECK(sc::is_gap(CoverageState::partial));
    CHECK(sc::is_gap(CoverageState::inaccessible));
    CHECK(sc::is_gap(CoverageState::not_attempted));
    CHECK_FALSE(sc::is_gap(CoverageState::complete));
    CHECK_FALSE(sc::is_gap(CoverageState::unsupported));
    CHECK_FALSE(sc::is_gap(CoverageState::continuing));
}

TEST_CASE("cert coverage: every state and reason token round-trips", "[cert][coverage]") {
    for (const std::string_view t : sc::kCoverageStateTokens) {
        const auto s = sc::state_from(t);
        REQUIRE(s);
        CHECK(sc::token(*s) == t);
    }
    CHECK_FALSE(sc::state_from("slice_continues"));
    std::set<std::string_view> seen;
    for (const std::string_view t : sc::kReasons) {
        const auto r = sc::reason_from(t);
        REQUIRE(r);
        CHECK(r->view() == t);
        CHECK(seen.insert(t).second); // no token twice
    }
    CHECK(sc::reason_from("")->empty());
    CHECK_FALSE(sc::is_reason(sc::kMoreReasons)); // a list marker, never a source's own reason
}

TEST_CASE("cert coverage: a run-time token the table does not hold gives no Reason", "[cert][coverage]") {
    CHECK_FALSE(sc::reason_from("because"));
    CHECK_FALSE(sc::reason_from("Absent"));
    CHECK_FALSE(sc::reason_from("more_reasons"));
    const sc::Reason lit = "permission_denied"; // checked when this runs (not a constant evaluation); a table token
    CHECK(lit == *sc::reason_from(std::string("permission_denied")));
}

TEST_CASE("cert coverage: tally keeps first-met order and counts", "[cert][coverage]") {
    CoverageTally t;
    CHECK(t.reasons() == "-");
    t.add(CoverageState::partial, "read_failed");
    t.add(CoverageState::inaccessible, "permission_denied");
    t.add(CoverageState::partial, "read_failed");
    t.add(CoverageState::partial, "read_failed");
    t.add(CoverageState::partial, "unreadable_file");
    CHECK(t.reasons() == "read_failed*3,permission_denied,unreadable_file");
    CHECK(t.entries().size() == 3);
}

TEST_CASE("cert coverage: a ninth distinct reason becomes more_reasons", "[cert][coverage]") {
    CoverageTally t;
    const sc::Reason eight[] = {"absent",       "permission_denied", "root_is_link",   "network_mount",
                                "read_failed", "open_failed",       "not_readable",   "no_progress"};
    for (const sc::Reason r : eight)
        t.add(CoverageState::partial, r);
    CHECK_FALSE(t.more());
    t.add(CoverageState::partial, "walk_budget");
    t.add(CoverageState::partial, "name_too_long");
    CHECK(t.more());
    CHECK(t.entries().size() == CoverageTally::kMaxTallyReasons);
    CHECK(t.reasons() ==
          "absent,permission_denied,root_is_link,network_mount,read_failed,open_failed,not_readable,no_progress,more_reasons");
    t.add(CoverageState::partial, "absent"); // a reason already in the list still counts
    CHECK(t.reasons().starts_with("absent*2,"));
}

TEST_CASE("cert coverage: the state of a tally", "[cert][coverage]") {
    CoverageTally none;
    CHECK(none.state() == CoverageState::complete);

    CoverageTally absent; // a complete source with a reason of its own stays complete
    absent.add(CoverageState::complete, "absent");
    CHECK(absent.state() == CoverageState::complete);
    CHECK(absent.reasons() == "absent");

    CoverageTally cont;
    cont.add(CoverageState::continuing, {});
    CHECK(cont.state() == CoverageState::continuing);
    CHECK_FALSE(cont.gap());

    CoverageTally mixed; // the first gap decides, whatever came before it
    mixed.add(CoverageState::unsupported, "no_system_policy_file");
    mixed.add(CoverageState::continuing, {});
    CHECK(mixed.state() == CoverageState::unsupported); // no gap: the first non-complete state
    mixed.add(CoverageState::inaccessible, "permission_denied");
    mixed.add(CoverageState::partial, "read_failed");
    CHECK(mixed.state() == CoverageState::inaccessible);
    CHECK(mixed.gap());
}

TEST_CASE("cert coverage: merging two tallies keeps first-met order and adds counts", "[cert][coverage]") {
    CoverageTally a, b;
    a.add(CoverageState::partial, "read_failed");
    a.add(CoverageState::partial, "absent");
    b.add(CoverageState::inaccessible, "absent");
    b.add(CoverageState::inaccessible, "permission_denied");
    a.merge(b);
    CHECK(a.reasons() == "read_failed,absent*2,permission_denied");
    CHECK(a.state() == CoverageState::partial); // this tally's own first gap
    CoverageTally c;
    c.add(CoverageState::complete, "absent");
    c.merge(b);
    CHECK(c.state() == CoverageState::inaccessible);
}

TEST_CASE("cert coverage: the reasons column checker accepts what a tally writes and no other shape", "[cert][coverage]") {
    using yuzu::test::is_reasons_column;
    CoverageTally tally;
    CHECK(is_reasons_column(tally.reasons()));
    // One reason after another, past the point where the list is cut.
    for (std::size_t i = 0; i < CoverageTally::kMaxTallyReasons + 2; ++i) {
        tally.add(CoverageState::partial, *yuzu::shared::cert::reason_from(yuzu::shared::cert::kReasons[i]),
                  static_cast<std::uint32_t>(1 + i % 2));
        INFO(tally.reasons());
        CHECK(is_reasons_column(tally.reasons()));
    }
    CHECK(tally.reasons().ends_with(yuzu::shared::cert::kMoreReasons));
    for (const char* ok : {"-", "absent", "link_not_followed*2", "profile_hive_not_loaded*3,absent"}) {
        INFO(ok);
        CHECK(is_reasons_column(ok));
    }
    for (const char* bad : {"", "because", "more_reasons", "absent,more_reasons", "more_reasons,absent", "absent,", ",absent", "absent*", "absent*1", "absent*02",
                            "absent*2x", "absent*2*2", "absent -", "-,absent",
                            "absent,absent,absent,absent,absent,absent,absent,absent,absent"}) {
        INFO(bad);
        CHECK_FALSE(is_reasons_column(bad));
    }
}
