/**
 * test_certificates_pipeline_table.cpp -- every source state through all four actions, against one expected column.
 *
 * discover, scan and walk are `cd::run_slice` over their plan, and protocols is `cd::run_slice` over its adapter
 * (`protocols_slice_env`), so one fake source per state is run through each of the four and the four answers are held to
 * the SAME verdict: the coverage row's state and reasons, the trailer's `coverage=`, `gaps=` and `not_attempted=`, the
 * slice's own gap flag, and the counter the governor files the answer under (`outcome_of`). A row of the table that
 * drifts for one action, or for the driver as a whole, fails here and names the action. A plan that changed since the
 * cursor was issued is held to one verdict the same way: the two `plan_changed` rows the driver writes for no source of
 * its own, each in the unit its action counts in.
 *
 * Pure: fake sources and a fake clock, no file, process, thread or sleep. Portable.
 *
 * MUTATION NOTES (each case FAILS if the named rule is removed):
 *  - an `unsupported` source counted as a gap, or a `not_attempted` one left out of the trailer's not_attempted count,
 *    fails its row for all four actions;
 *  - a source that was cut by the slice and written as complete (not `continuing`) fails the last row, and so does a
 *    non-final slice whose trailer reads `coverage=complete`;
 *  - a gap that does not set the slice's own gap flag fails the governor column (`gapped`);
 *  - a `plan_changed` row written in a unit other than its action's (the protocols report counts `rows`) fails its row, and
 *    so does a plan change that one action reads as a refusal or as a clean answer.
 */
#include <catch2/catch_test_macros.hpp>

#include <certificates_discover.hpp>
#include <certificates_governor.hpp>
#include <certificates_scan.hpp>
#include <certificates_walk.hpp>
#include <protocols_action.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cd = yuzu::certificates_discover;
namespace cp = yuzu::certificates_protocols;
namespace cs = yuzu::certificates_scan;
namespace cw = yuzu::certificates_walk;
namespace gov = yuzu::certificates_governor;
namespace sc = yuzu::shared::cert;
namespace st = yuzu::shared::sealed_token;

namespace {

enum class Act { discover, scan, walk, protocols };

constexpr std::array<Act, 4> kActions = {Act::discover, Act::scan, Act::walk, Act::protocols};

constexpr std::string_view name_of(Act a) {
    switch (a) {
    case Act::discover: return "discover";
    case Act::scan: return "scan";
    case Act::walk: return "walk";
    case Act::protocols: return "protocols";
    }
    return "";
}

/// One state a source ends in, and the one verdict every action must give it.
struct Case {
    std::string_view name;
    sc::CoverageState state; ///< the state the source meets
    std::string_view token;  ///< the reason it gives, none for a complete source
    bool cut;                ///< the slice ends inside the source (it is read again on the next slice)
    // the verdict
    std::string_view row_state, row_reasons, coverage;
    std::uint32_t gaps, not_attempted;
    bool slice_gap;
    gov::Outcome outcome;
};

constexpr Case kTable[] = {
    {"complete", sc::CoverageState::complete, "", false, "complete", "-", "complete", 0, 0, false, gov::Outcome::ok},
    {"partial", sc::CoverageState::partial, "read_failed", false, "partial", "read_failed", "partial", 1, 0, true,
     gov::Outcome::gapped},
    {"inaccessible", sc::CoverageState::inaccessible, "permission_denied", false, "inaccessible", "permission_denied", "partial",
     1, 0, true, gov::Outcome::gapped},
    // a source this OS cannot read is neither a gap nor a source left unread
    {"unsupported", sc::CoverageState::unsupported, "not_supported_here", false, "unsupported", "not_supported_here",
     "complete", 0, 0, false, gov::Outcome::ok},
    {"not_attempted", sc::CoverageState::not_attempted, "user_dir_unmeasured", false, "not_attempted", "user_dir_unmeasured",
     "partial", 0, 1, true, gov::Outcome::gapped},
    // the slice ends inside the source: not a gap, and the answer is not the whole plan
    {"continuing", sc::CoverageState::complete, "", true, "continuing", "-", "partial", 0, 0, false, gov::Outcome::ok},
};

st::Key key_of() {
    st::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i)
        k[i] = static_cast<unsigned char>(0x31 + i);
    return k;
}

struct Answer {
    std::vector<std::string> rows;
    cd::SliceResult result;
    [[nodiscard]] std::string cursor() const {
        for (const auto& r : rows)
            if (r.starts_with("cursor|"))
                return r.substr(7);
        return {};
    }
    [[nodiscard]] std::string trailer() const { return rows.empty() ? std::string{} : rows.back(); }
    [[nodiscard]] std::vector<std::string> coverage_rows() const {
        std::vector<std::string> out;
        for (const auto& r : rows)
            if (r.starts_with("coverage|"))
                out.push_back(r);
        return out;
    }
};

std::vector<std::string> columns(const std::string& row) {
    std::vector<std::string> out(1);
    for (const char c : row) {
        if (c == '|')
            out.emplace_back();
        else
            out.back() += c;
    }
    return out;
}

using Ids = std::vector<std::string>;

/// `cd::run_slice` of a plan that holds one source per id (each meets the case), under the cursor of the action (scan and
/// walk have their own labels).
Answer run_driver(Act act, const Case& c, const std::string& cursor, const Ids& ids) {
    cd::Source source;
    source.kind = "machine";
    source.read = [c](const std::string& position, std::size_t, std::size_t) {
        cd::Chunk chunk;
        if (c.cut) { // the first read of the slice is cut where the action's stop fired; the next read finishes
            if (position.empty()) {
                chunk.finished = false;
                chunk.interrupted = true;
                chunk.end_position = "p1";
            }
            return chunk;
        }
        const cd::SourceStatus status{c.state, cd::reason_of(c.token)};
        if (c.state == sc::CoverageState::partial) {
            chunk.gaps.push_back(status);
        } else if (c.state != sc::CoverageState::complete) {
            chunk.ok = false;
            chunk.failure = status;
        }
        return chunk;
    };
    std::vector<cd::Source> plan;
    for (const std::string& id : ids) {
        source.id = id;
        plan.push_back(source);
    }
    const cd::Request req = cd::parse_request([&](std::string_view name) { return name == "cursor" ? cursor : std::string{}; });
    cd::SliceEnv env;
    env.request = &req;
    env.make_plan = [plan] { return plan; };
    env.key.value = key_of();
    env.decode = [](sc::Kind, std::span<const unsigned char>, std::optional<std::int64_t>, sc::Budget&) { return sc::ObjectRecord{}; };
    if (act == Act::walk)
        env.cursor = cw::kWalkCursor;
    else if (act == Act::scan)
        env.cursor = cs::kScanCursor;
    Answer a;
    a.result = cd::run_slice(env, [&](std::string_view row) { a.rows.emplace_back(row); });
    return a;
}

cp::Row setting_row(const std::string& key) {
    cp::Setting x;
    x.family = cp::Family::tls;
    x.implementation = "x";
    x.role = cp::Role::both;
    x.origin = cp::Origin::explicit_;
    x.source_id = "s";
    x.locator = "/p";
    x.scope = "g";
    x.key = key;
    x.value = "v";
    return x;
}

/// `cd::run_slice` over the protocols adapter: a source of two rows that meets the state after its rows, or is cut by the
/// clock after its first row (the driver's own ask of the clock passes, and so does the sink's first; the sink's second does not).
Answer run_protocols(const Case& c, const std::string& cursor, const Ids& ids) {
    cp::SourceSpec spec;
    spec.family = cp::Family::tls;
    spec.implementation = "alpha";
    spec.source_kind = "file";
    spec.collect = [c](const cp::Boundaries&, const cp::RowSink& sink) {
        cp::SourceEnd end;
        for (const char* key : {"k0", "k1"}) {
            if (!sink(setting_row(key))) { // the adapter's sink asks the clock before it takes a row
                end.interrupted = true;
                return end;
            }
        }
        if (c.state != sc::CoverageState::complete)
            end.tally.add(c.state, cd::reason_of(c.token));
        return end;
    };
    std::vector<cp::SourceSpec> plan;
    for (const std::string& id : ids) {
        spec.id = id;
        plan.push_back(spec);
    }
    const cp::ProtoRequest req =
        cp::parse_protocols_request([&](std::string_view name) { return name == "cursor" ? cursor : std::string{}; });
    const std::size_t cut_after = c.cut && cursor.empty() ? 2 : static_cast<std::size_t>(-1);
    cp::ProtoEnv env;
    env.request = &req;
    env.plan = plan;
    env.key.value = key_of();
    env.make_boundaries = [cut_after](std::chrono::steady_clock::time_point) {
        cp::Boundaries b;
        auto asks = std::make_shared<std::size_t>(0);
        b.out_of_time = [asks, cut_after] { return ++*asks > cut_after; };
        return b;
    };
    env.clock = [] { return std::chrono::steady_clock::time_point{}; };
    Answer a;
    a.result = cd::run_slice(cp::protocols_slice_env(env), [&](std::string_view row) { a.rows.emplace_back(row); });
    return a;
}

Answer run_action(Act act, const Case& c, const std::string& cursor = {}, const Ids& ids = {"s1"}) {
    return act == Act::protocols ? run_protocols(c, cursor, ids) : run_driver(act, c, cursor, ids);
}

} // namespace

TEST_CASE("pipeline table: every source state gives one verdict through discover, scan, walk and protocols",
          "[certificates_pipeline]") {
    for (const Act act : kActions) {
        for (const Case& c : kTable) {
            INFO(name_of(act) << " / " << c.name);
            const Answer a = run_action(act, c);
            const std::string kind(act == Act::protocols ? "protocols" : "discover");
            CHECK(a.result.exit_code == 0);
            CHECK(a.result.status == "ok");
            CHECK(a.result.reason.empty());

            // the coverage row of the one source
            const auto cov = a.coverage_rows();
            REQUIRE(cov.size() == 1);
            const auto cols = columns(cov[0]);
            REQUIRE(cols.size() >= 5);
            CHECK(cols[3] == c.row_state);
            CHECK(cols[4] == c.row_reasons);

            // the trailer: the one status source, the same three counts for every action
            CHECK(a.trailer().starts_with(kind + "|ok|"));
            CHECK(a.trailer().ends_with("|coverage=" + std::string(c.coverage) + "|gaps=" + std::to_string(c.gaps) +
                                        "|not_attempted=" + std::to_string(c.not_attempted)));
            CHECK(a.cursor().empty() == !c.cut);

            // the counter: the slice's own gap flag decides ok against gapped
            CHECK(a.result.slice_gap == c.slice_gap);
            CHECK(gov::outcome_of(a.result.status, a.result.reason, a.result.whole()) == std::optional<gov::Outcome>{c.outcome});
        }
    }
}

TEST_CASE("pipeline table: the slice after a continuing one reads the source to its end and answers complete for every action",
          "[certificates_pipeline]") {
    const Case& cut = kTable[5];
    REQUIRE(cut.cut);
    for (const Act act : kActions) {
        INFO(name_of(act));
        const Answer first = run_action(act, cut);
        REQUIRE_FALSE(first.cursor().empty());
        const Answer last = run_action(act, cut, first.cursor());
        CHECK(last.cursor().empty());
        const auto cov = last.coverage_rows();
        REQUIRE(cov.size() == 1);
        CHECK(columns(cov[0])[3] == "complete");
        CHECK(last.trailer().ends_with("|coverage=complete|gaps=0|not_attempted=0"));
        CHECK_FALSE(last.result.slice_gap);
    }
}

TEST_CASE("pipeline table: a plan that changed since the cursor was issued gives one verdict through every action, each row in its unit",
          "[certificates_pipeline]") {
    const Case& cut = kTable[5];
    const Case& whole = kTable[0];
    REQUIRE(cut.cut);
    for (const Act act : kActions) {
        INFO(name_of(act));
        const Answer first = run_action(act, cut);
        REQUIRE_FALSE(first.cursor().empty());
        // the source the cursor stands in is gone and a source before it is new: the answer reads on over the new plan
        // and says so, once for the plan and once for the source
        const Answer after = run_action(act, whole, first.cursor(), {"s0", "s2"});
        CHECK(after.result.exit_code == 0);
        CHECK(after.result.status == "ok");
        CHECK(after.result.reason.empty());
        CHECK(after.cursor().empty());
        const std::string unit = act == Act::protocols ? "rows" : "objects";
        const std::string kind(act == Act::protocols ? "file" : "machine");
        const auto cov = after.coverage_rows();
        REQUIRE(cov.size() == 3);
        CHECK(cov[0] == "coverage|plan|plan|partial|plan_changed|" + unit + "=0");   // the plan itself, a source of no action
        CHECK(cov[1] == "coverage|s1|" + kind + "|partial|plan_changed|" + unit + "=0"); // the source the cursor stood in
        CHECK(columns(cov[2])[1] == "s2");
        CHECK(columns(cov[2])[3] == "complete");
        CHECK(after.trailer().ends_with("|coverage=partial|gaps=2|not_attempted=0"));
        CHECK(after.result.slice_gap);
        CHECK(gov::outcome_of(after.result.status, after.result.reason, after.result.whole()) ==
              std::optional<gov::Outcome>{gov::Outcome::gapped});
    }
}
