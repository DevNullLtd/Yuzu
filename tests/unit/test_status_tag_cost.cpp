// test_status_tag_cost.cpp -- pure tests of agents/core/src/status_tag_cost.hpp (ADR-0073 unit U2,
// slice 2 metrics): the agent's local measurement of what its status tags WOULD cost on the wire
// under each candidate policy (owner decision 122: evaluate "4 deltas, then the full set on the
// fifth", not only "delta vs full on change"), before the wire changes.
//
// The proto3 size arithmetic is checked against the real generated HeartbeatRequest (its
// `map<string,string> status_tags = 3` is the same map shape StatusTags will carry), so the
// estimates are encodings, not guesses.

#include "clock_offset.hpp"
#include "status_tag_cost.hpp"

#include "agent.pb.h"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <map>
#include <string>

namespace tc = yuzu::agent::status_tag_cost;
namespace agent_pb = ::yuzu::agent::v1;

using Tags = std::map<std::string, std::string>;

namespace {

/// The sizes of a StatusTags message built from parts, from the arithmetic under test.
std::size_t status_tags_size(const Tags& interval, const Tags& upsert, std::size_t removed_bytes,
                             bool full, bool with_base) {
    std::size_t n = tc::map_field_size(1, interval) + tc::map_field_size(2, upsert) +
                    removed_bytes + tc::bytes_field_size(4, tc::kDigestBytes);
    if (full)
        n += 2;
    if (with_base)
        n += tc::bytes_field_size(6, tc::kDigestBytes);
    return n;
}

Tags typical() {
    return {{"yuzu.os", "linux"},           {"yuzu.arch", "x86_64"},
            {"yuzu.agent_version", "0.14"}, {"yuzu.healthy", "1"},
            {"yuzu.uptime_s", "120"},       {"yuzu.perf_cpu_pct", "3.5"},
            {"yuzu.net_rtt_p50_ms", "12"},  {"yuzu.plugins_failed", ""}};
}

} // namespace

TEST_CASE("proto3 size arithmetic matches the generated encoder", "[status_tags][cost]") {
    CHECK(tc::varint_size(0) == 1);
    CHECK(tc::varint_size(127) == 1);
    CHECK(tc::varint_size(128) == 2);
    CHECK(tc::varint_size(16383) == 2);
    CHECK(tc::varint_size(16384) == 3);

    for (const Tags& tags :
         {Tags{}, Tags{{"k", "v"}}, Tags{{"k", ""}}, Tags{{"", ""}}, typical(),
          Tags{{"yuzu.plugin.p.big", std::string(300, 'x')}, {std::string(200, 'k'), "v"}}}) {
        agent_pb::HeartbeatRequest req;
        for (const auto& [k, v] : tags)
            (*req.mutable_status_tags())[k] = v;
        CHECK(tc::map_field_size(3, tags) == req.ByteSizeLong());
    }

    // A bytes field (fleet_snapshot_json = 4) of several sizes, including a two-byte length.
    for (const std::size_t len :
         {std::size_t{1}, std::size_t{127}, std::size_t{128}, std::size_t{5000}}) {
        agent_pb::HeartbeatRequest req;
        req.set_fleet_snapshot_json(std::string(len, 'x'));
        CHECK(tc::bytes_field_size(4, len) == req.ByteSizeLong());
    }
    // The ADR's new field numbers are all below 16, so every tag is one byte.
    CHECK(tc::bytes_field_size(6, 0) == 2);
}

TEST_CASE("diff_state: upserts, changes and removals against the base", "[status_tags][cost]") {
    const Tags base{{"a", "1"}, {"b", "2"}, {"c", "3"}};
    const Tags next{{"a", "1"}, {"b", "20"}, {"d", "4"}};
    const auto d = tc::diff_state(base, next);
    CHECK(d.upsert == Tags{{"b", "20"}, {"d", "4"}});
    CHECK(d.removed == std::vector<std::string>{"c"});
    CHECK(d.changed());

    const auto same = tc::diff_state(base, base);
    CHECK(same.upsert.empty());
    CHECK(same.removed.empty());
    CHECK_FALSE(same.changed());
}

TEST_CASE("TagCostMeter: the first beat of a session stands in for Register and is not observed",
          "[status_tags][cost]") {
    tc::TagCostMeter meter;
    CHECK_FALSE(meter.observe(typical()).has_value());
    meter.acknowledged();
    const auto beat = meter.observe(typical());
    REQUIRE(beat.has_value());
    CHECK_FALSE(beat->changed);
    CHECK(beat->upserts == 0);
    CHECK(beat->removed == 0);
}

TEST_CASE("TagCostMeter: per-policy sizes for a quiet beat and a changed beat",
          "[status_tags][cost]") {
    tc::TagCostMeter meter;
    (void)meter.observe(typical());
    meter.acknowledged();

    // The state set the meter works on: caps applied, interval keys split off, the retired
    // yuzu.uptime_s excluded (ADR-0073 D1 retires it in slice 5, and it changes every beat).
    const Tags interval{{"yuzu.perf_cpu_pct", "3.5"}, {"yuzu.net_rtt_p50_ms", "12"}};
    Tags state = typical();
    state.erase("yuzu.perf_cpu_pct");
    state.erase("yuzu.net_rtt_p50_ms");
    state.erase("yuzu.uptime_s");

    // Quiet beat: uptime moved, the interval values moved, no state changed.
    auto quiet_in = typical();
    quiet_in["yuzu.uptime_s"] = "150";
    quiet_in["yuzu.perf_cpu_pct"] = "4.0";
    const Tags quiet_interval{{"yuzu.perf_cpu_pct", "4.0"}, {"yuzu.net_rtt_p50_ms", "12"}};
    const auto quiet = meter.observe(quiet_in);
    REQUIRE(quiet.has_value());
    CHECK_FALSE(quiet->changed);
    CHECK(quiet->bytes[tc::policy_index(tc::Policy::Full)] ==
          status_tags_size(quiet_interval, state, 0, true, false));
    CHECK(quiet->bytes[tc::policy_index(tc::Policy::Delta)] ==
          status_tags_size(quiet_interval, {}, 0, false, true));
    CHECK(quiet->bytes[tc::policy_index(tc::Policy::FullOnChange)] ==
          status_tags_size(quiet_interval, {}, 0, false, false));
    meter.acknowledged();

    // Changed beat: one state key changes, one is removed.
    auto changed_in = quiet_in;
    changed_in["yuzu.agent_version"] = "0.15";
    changed_in.erase("yuzu.plugins_failed");
    Tags changed_state = state;
    changed_state["yuzu.agent_version"] = "0.15";
    changed_state.erase("yuzu.plugins_failed");
    const auto changed = meter.observe(changed_in);
    REQUIRE(changed.has_value());
    CHECK(changed->changed);
    CHECK(changed->upserts == 1);
    CHECK(changed->removed == 1);
    CHECK(changed->bytes[tc::policy_index(tc::Policy::Delta)] ==
          status_tags_size(quiet_interval, {{"yuzu.agent_version", "0.15"}},
                           tc::bytes_field_size(3, std::string("yuzu.plugins_failed").size()),
                           false, true));
    CHECK(changed->bytes[tc::policy_index(tc::Policy::FullOnChange)] ==
          status_tags_size(quiet_interval, changed_state, 0, true, false));
}

TEST_CASE("TagCostMeter: delta4_full5 sends the full set on every fifth acknowledged beat",
          "[status_tags][cost]") {
    tc::TagCostMeter meter; // period 5 (decision 122)
    (void)meter.observe(typical());
    meter.acknowledged(); // the Register stand-in counts as a full set

    std::vector<bool> full_beats;
    for (int i = 0; i < 12; ++i) {
        const auto b = meter.observe(typical());
        REQUIRE(b.has_value());
        full_beats.push_back(b->bytes[tc::policy_index(tc::Policy::Delta4Full5)] ==
                             b->bytes[tc::policy_index(tc::Policy::Full)]);
        meter.acknowledged();
    }
    // Beats 1-4 are deltas, beat 5 is full, 6-9 deltas, 10 full, ...
    CHECK(full_beats == std::vector<bool>{false, false, false, false, true, false, false, false,
                                          false, true, false, false});
}

TEST_CASE("TagCostMeter: an unacknowledged beat does not advance the base or the cycle",
          "[status_tags][cost]") {
    tc::TagCostMeter meter;
    (void)meter.observe(typical());
    meter.acknowledged();

    auto next = typical();
    next["yuzu.agent_version"] = "0.15";
    const auto first = meter.observe(next); // not acknowledged: the RPC failed
    REQUIRE(first.has_value());
    CHECK(first->changed);
    const auto retry = meter.observe(next); // the change repeats in the next delta
    REQUIRE(retry.has_value());
    CHECK(retry->changed);
    CHECK(retry->upserts == 1);
    meter.acknowledged();
    const auto after = meter.observe(next);
    REQUIRE(after.has_value());
    CHECK_FALSE(after->changed);
    meter.acknowledged();

    // The unacknowledged attempt did not move the fifth-beat cycle: two acked beats so far
    // (`retry` and `after`), so the loop's beats are 3, 4 (deltas) and 5 (full, index 2).
    int until_full = 0;
    for (; until_full < 10; ++until_full) {
        const auto b = meter.observe(next);
        REQUIRE(b.has_value());
        meter.acknowledged();
        if (b->bytes[tc::policy_index(tc::Policy::Delta4Full5)] ==
            b->bytes[tc::policy_index(tc::Policy::Full)])
            break;
    }
    CHECK(until_full == 2);
}

TEST_CASE("TagCostMeter: totals feed the periodic summary", "[status_tags][cost]") {
    tc::TagCostMeter meter;
    (void)meter.observe(typical());
    meter.acknowledged();
    auto changed = typical();
    changed["yuzu.healthy"] = "0";
    (void)meter.observe(typical());
    meter.acknowledged();
    (void)meter.observe(changed);
    meter.acknowledged();
    const auto t = meter.totals();
    CHECK(t.beats == 2);
    CHECK(t.changed_beats == 1);
    CHECK(t.bytes[tc::policy_index(tc::Policy::Full)] >
          t.bytes[tc::policy_index(tc::Policy::Delta)]);
}

TEST_CASE("summary_line: strict key=value, counts and per-beat means only", "[status_tags][cost]") {
    tc::Totals all;
    all.beats = 4;
    all.changed_beats = 1;
    all.dropped_beats = 2;
    all.bytes = {4000, 400, 1000, 1120};
    tc::Totals ex;
    ex.beats = 4;
    ex.changed_beats = 0;
    ex.bytes = {3600, 360, 360, 960};
    CHECK(tc::summary_line(all, ex, false) ==
          "adr0073_tag_cost final=0 beats=4 changed=1 f=0.2500 dropped_beats=2 "
          "mean_bytes_full=1000 mean_bytes_delta=100 mean_bytes_full_on_change=250 "
          "mean_bytes_delta4_full5=280 ex_movers_beats=4 ex_movers_changed=0 "
          "ex_movers_f=0.0000 ex_movers_mean_bytes_delta=90 "
          "ex_movers_mean_bytes_full_on_change=90 ex_movers_mean_bytes_delta4_full5=240");
    CHECK(tc::summary_line(tc::Totals{}, tc::Totals{}, true)
              .starts_with("adr0073_tag_cost final=1 beats=0 changed=0 f=0.0000"));
    // Maximal counters still fit the buffer: the line ends with its last key.
    tc::Totals big;
    big.beats = big.changed_beats = big.dropped_beats = ~std::uint64_t{0};
    big.bytes = {~std::uint64_t{0}, ~std::uint64_t{0}, ~std::uint64_t{0}, ~std::uint64_t{0}};
    const auto line = tc::summary_line(big, big, true);
    CHECK(line.find("ex_movers_mean_bytes_delta4_full5=1") != std::string::npos);
}

TEST_CASE("TagCostMeter: a failed acknowledgement on the full (fifth) beat resends the full set",
          "[status_tags][cost]") {
    tc::TagCostMeter meter;
    (void)meter.observe(typical());
    meter.acknowledged();
    const auto is_full = [](const tc::BeatCost& b) {
        return b.bytes[tc::policy_index(tc::Policy::Delta4Full5)] ==
               b.bytes[tc::policy_index(tc::Policy::Full)];
    };
    for (int i = 0; i < 4; ++i) { // beats 1-4: deltas, acknowledged
        const auto b = meter.observe(typical());
        REQUIRE(b.has_value());
        CHECK_FALSE(is_full(*b));
        meter.acknowledged();
    }
    const auto fifth = meter.observe(typical()); // full, but the RPC fails
    REQUIRE(fifth.has_value());
    CHECK(is_full(*fifth));
    const auto retry = meter.observe(typical()); // the full set is sent again
    REQUIRE(retry.has_value());
    CHECK(is_full(*retry));
    meter.acknowledged();
    const auto after = meter.observe(typical()); // the cycle restarts
    REQUIRE(after.has_value());
    CHECK_FALSE(is_full(*after));
}

TEST_CASE("TagCostMeter: a beat measured part-way is never acknowledged into the base",
          "[status_tags][cost]") {
    tc::TagCostMeter meter;
    (void)meter.observe(typical());
    meter.acknowledged();
    auto a = typical();
    a["yuzu.agent_version"] = "0.15";
    (void)meter.observe(a);  // the RPC fails: A stays pending
    meter.discard_pending(); // the next beat's measurement failed before observe() finished
    meter.acknowledged();    // that beat's RPC succeeds: must not adopt A
    const auto b = meter.observe(a);
    REQUIRE(b.has_value());
    CHECK(b->changed); // still a change against the acknowledged base (typical())
    CHECK(b->upserts == 1);
}

TEST_CASE("TagCostMeter: per-beat movers count as interval in the ex-movers meter",
          "[status_tags][cost]") {
    CHECK(tc::is_per_beat_mover("yuzu.dex_observed"));
    CHECK(tc::is_per_beat_mover("yuzu.guardian_journal_bytes"));
    // The clock-offset pair moves by a few ms a beat; the jump tags change only on a jump.
    CHECK(tc::is_per_beat_mover(yuzu::agent::clockoff::kClockTagOffsetMs));
    CHECK(tc::is_per_beat_mover(yuzu::agent::clockoff::kClockTagUncertMs));
    CHECK_FALSE(tc::is_per_beat_mover(yuzu::agent::clockoff::kClockTagJumps));
    CHECK_FALSE(tc::is_per_beat_mover(yuzu::agent::clockoff::kClockTagLastJumpMs));
    CHECK_FALSE(tc::is_per_beat_mover("yuzu.guardian_journal"));
    CHECK_FALSE(tc::is_per_beat_mover("yuzu.healthy"));
    // Bounded by the class table: an unlisted key with the stem is not a mover.
    CHECK_FALSE(tc::is_per_beat_mover("yuzu.guardian_journal_unlisted"));
    CHECK_FALSE(tc::is_per_beat_mover("yuzu"));
    CHECK_FALSE(tc::is_per_beat_mover(""));

    tc::TagCostMeter all;
    tc::TagCostMeter ex{tc::Movers::AsInterval};
    auto tags = typical();
    for (int beat = 0; beat < 41; ++beat) {
        tags["yuzu.dex_observed"] = std::to_string(beat);
        tags["yuzu.guardian_journal_bytes"] = std::to_string(beat * 100);
        tags[yuzu::agent::clockoff::kClockTagOffsetMs] = std::to_string(-beat);
        tags[yuzu::agent::clockoff::kClockTagUncertMs] = std::to_string(10 + beat);
        if (beat == 20)
            tags["yuzu.healthy"] = "0"; // one real change
        (void)all.observe(tags);
        (void)ex.observe(tags);
        all.acknowledged();
        ex.acknowledged();
    }
    CHECK(all.totals().beats == 40);
    CHECK(all.totals().changed_beats == 40);
    CHECK(ex.totals().changed_beats == 1);
    // A quiet beat in the ex-movers meter carries the movers as interval, so full_on_change is
    // far below full there.
    CHECK(ex.totals().bytes[tc::policy_index(tc::Policy::FullOnChange)] <
          ex.totals().bytes[tc::policy_index(tc::Policy::Full)]);
    CHECK(all.totals().bytes[tc::policy_index(tc::Policy::FullOnChange)] ==
          all.totals().bytes[tc::policy_index(tc::Policy::Full)]);
}

TEST_CASE("TagCostMeter: the retired uptime key never takes a cap slot", "[status_tags][cost]") {
    Tags tags;
    for (std::size_t i = 0; i < yuzu::status_tags::kMaxTags; ++i)
        tags.emplace("yuzu.plugin.p.k" + std::to_string(1000 + i), "v");
    tags.emplace(std::string{tc::kRetiredUptimeKey}, "1");
    tc::TagCostMeter meter;
    (void)meter.observe(tags);
    meter.acknowledged();
    const auto b = meter.observe(tags);
    REQUIRE(b.has_value());
    CHECK(meter.totals().dropped_beats == 0); // exactly kMaxTags after uptime is removed
    tags.emplace("yuzu.plugin.p.k9999", "v");
    const auto over = meter.observe(tags);
    REQUIRE(over.has_value());
    CHECK(meter.totals().dropped_beats == 1);
}

TEST_CASE("would_be_delta_heartbeat_bytes swaps only the flat map", "[status_tags][cost]") {
    agent_pb::HeartbeatRequest with_map;
    with_map.set_session_id("s-1");
    with_map.set_fleet_snapshot_json(std::string(300, 's'));
    for (const auto& [k, v] : typical())
        (*with_map.mutable_status_tags())[k] = v;
    agent_pb::HeartbeatRequest without_map = with_map;
    without_map.clear_status_tags();
    const Tags flat(with_map.status_tags().begin(), with_map.status_tags().end());
    for (const std::size_t tags_bytes : {std::size_t{0}, std::size_t{90}, std::size_t{200}})
        CHECK(tc::would_be_delta_heartbeat_bytes(with_map.ByteSizeLong(), flat, tags_bytes) ==
              without_map.ByteSizeLong() + tc::bytes_field_size(6, tags_bytes));
}

TEST_CASE("policy labels: the closed set", "[status_tags][cost]") {
    std::vector<std::string_view> labels;
    for (const auto p : tc::kPolicies)
        labels.emplace_back(tc::policy_label(p));
    CHECK(labels ==
          std::vector<std::string_view>{"full", "delta", "full_on_change", "delta4_full5"});
}
