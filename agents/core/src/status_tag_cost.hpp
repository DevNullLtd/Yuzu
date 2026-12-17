#pragma once

// What the agent's status tags WOULD cost on the wire under each candidate policy (ADR-0073
// unit U2, slice 2 metrics), measured locally before the wire changes. Nothing here is sent.
//
// ADR-0073 open point 22 asks whether the heartbeat should carry deltas against an acknowledged
// base, or the full state set whenever its digest changes. Owner decision 122 (2026-12-05)
// defers it until this measurement reports `f` (the share of beats on which any state tag
// changed), and names a third shape to evaluate: four deltas, then the full set on the fifth.
// So every observed beat is priced under four policies:
//
//   full            the full state set on every beat (an upper bound; today's map, as bytes)
//   delta           upserts and removals against the acknowledged base, plus base_digest
//   full_on_change  the state digest only on a quiet beat; the full set when anything changed
//   delta4_full5    deltas, except every fifth acknowledged beat after the last full set,
//                   which carries the full set (Register counts as a full set)
//
// Each price is the encoded size of the ADR-0073 D2 `StatusTags` message the policy would send,
// computed with proto3 size arithmetic (checked against the generated encoder in
// tests/unit/test_status_tag_cost.cpp). Every policy carries the same interval tags and digest,
// so the differences between them are the state part alone.
//
// The state set is what ADR-0073 would send: the D1 caps are applied first
// (status_tag_classes.hpp), interval keys are split off, and the retired `yuzu.uptime_s` is
// excluded (D1 retires it in slice 5 because it changes on every beat; counting it would make
// every beat a change). It is removed BEFORE the caps, as an agent with it retired would never
// count it against them. Its replacement `yuzu.started_at` is static and not modelled.
//
// Per-beat movers. Some STATE keys are counters or gauges that move on nearly every beat: the
// raw DEX sequence counter `yuzu.dex_observed`, the clock-offset pair `yuzu.clock_offset_ms` and
// `yuzu.clock_uncert_ms` (a windowed estimate that moves by a few milliseconds a beat; ADR-0076
// "Interaction with ADR-0073" owes it a deadband), and members of the Guardian journal family
// `yuzu.guardian_journal_*` (its live gauges and activity counters; the family also holds failure
// counters that are normally zero). One such key makes `f` about 1 by construction, whatever the
// facts do. So the agent runs a SECOND meter that prices
// those keys as interval keys (sent every beat, never a change) and logs it beside the first, as
// `ex_movers_*`: the owner can then see both "the state as emitted today" and "the state if
// `yuzu.dex_observed`, the clock pair and the WHOLE journal family were reclassified" (open
// point 22). Moving a key between the two maps does not change `full` (both map fields have one-byte tags), so the
// second meter logs no `full` figure of its own.
//
// What the figures are NOT (read them as steady-state lower bounds for delta and delta4_full5):
//   - No recovery cost. A lost or coalesced delta forces a full resync under `delta`
//     (ADR-0073 D3/D4); `delta4_full5` repairs itself within five beats. The meter sees only the
//     agent's acknowledgement, so a gateway that acknowledges and then coalesces or drops a beat,
//     or an RPC that fails after the server applied it, is invisible here. Pair the agent figures
//     with the gateway's coalesced and dropped counters.
//   - `changed` (and so `f`) is judged against the ACKNOWLEDGED base: after a failed beat that
//     carried a change, every retry until the acknowledgement counts as changed, because each
//     would carry it. Option 20's agent compares against the previous digest instead; on a
//     healthy link the two agree.
//
// Each summary line is cumulative for its session (a reconnect starts a new meter). Aggregate
// one line per session: the line with `final=1`, logged when the session ends, or failing that
// the session's last line. Fleet `f` is sum(changed) / sum(beats); a fleet byte mean is the
// beats-weighted mean of the per-session means.
//
// Pure: no I/O, no clock, no metrics registry. The heartbeat loop in agent.cpp owns one meter
// per session (a reconnect starts a new one) and records the results.

#include <yuzu/status_tag_classes.hpp>

#include <array>
#include <cstdio>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::agent::status_tag_cost {

using TagMap = std::map<std::string, std::string>;

/// "v1:" + 32 hex (status_tag_digest.hpp).
inline constexpr std::size_t kDigestBytes = 35;

/// Decision 122: four deltas, then the full set on the fifth.
inline constexpr std::uint32_t kFullEveryN = 5;

/// Observed beats between two summary log lines: 120 beats at the default 30 s is one hour.
inline constexpr std::uint64_t kSummaryEveryBeats = 120;

/// The retired key D1 removes in slice 5.
inline constexpr std::string_view kRetiredUptimeKey = "yuzu.uptime_s";

/// The keys the second meter reclassifies: the raw DEX sequence counter, the clock-offset pair
/// (clock_offset.hpp), and the Guardian journal family as a whole (some members move every beat;
/// every exactly listed STATE key whose name, after the `yuzu.` namespace, starts with `guardian_journal_`). Fixed names from the class
/// table, never a value. The journal family is matched by its stem after the namespace, so the
/// class table gate (tests/test_status_tag_classes_complete.py), which reads every `yuzu.`-prefixed
/// literal under agents/core as an emitted key or key prefix, does not mistake this read-only
/// matcher for an emitter; the family itself is bounded by kStateKeys.
inline constexpr std::string_view kPerBeatMoverKey = "yuzu.dex_observed";
inline constexpr std::string_view kPerBeatMoverClockOffset = "yuzu.clock_offset_ms";
inline constexpr std::string_view kPerBeatMoverClockUncert = "yuzu.clock_uncert_ms";
inline constexpr std::string_view kPerBeatMoverStem = "guardian_journal_";
/// Length of the `yuzu.` namespace every listed key starts with.
inline constexpr std::size_t kTagNamespaceSize = kPerBeatMoverKey.find('.') + 1;

[[nodiscard]] constexpr bool is_per_beat_mover(std::string_view key) noexcept {
    if (key == kPerBeatMoverKey || key == kPerBeatMoverClockOffset ||
        key == kPerBeatMoverClockUncert)
        return true;
    // The size guard makes substr() safe; is_exact_state_key() bounds the family to kStateKeys.
    return key.size() > kTagNamespaceSize && yuzu::status_tags::is_exact_state_key(key) &&
           key.substr(kTagNamespaceSize).starts_with(kPerBeatMoverStem);
}
static_assert(!is_per_beat_mover("yuzu") && !is_per_beat_mover(""));

/// How a meter treats the per-beat movers: as the STATE keys they are today, or as if they were
/// reclassified INTERVAL (sent every beat, never counted as a change).
enum class Movers : std::uint8_t { AsState, AsInterval };

enum class Policy : std::uint8_t { Full, Delta, FullOnChange, Delta4Full5 };

inline constexpr std::array<Policy, 4> kPolicies = {Policy::Full, Policy::Delta,
                                                    Policy::FullOnChange, Policy::Delta4Full5};

[[nodiscard]] constexpr std::size_t policy_index(Policy p) noexcept {
    return static_cast<std::size_t>(p);
}

/// The closed `policy` label set of `yuzu_agent_heartbeat_would_be_tag_bytes{policy}`.
[[nodiscard]] constexpr std::string_view policy_label(Policy p) noexcept {
    switch (p) {
    case Policy::Full:
        return "full";
    case Policy::Delta:
        return "delta";
    case Policy::FullOnChange:
        return "full_on_change";
    case Policy::Delta4Full5:
        return "delta4_full5";
    }
    return "full"; // unreachable: every enumerator is handled above
}

// ── proto3 size arithmetic ──────────────────────────────────────────────────

[[nodiscard]] constexpr std::size_t varint_size(std::uint64_t v) noexcept {
    std::size_t n = 1;
    while (v >= 0x80) {
        v >>= 7;
        ++n;
    }
    return n;
}

/// One length-delimited field (string, bytes or sub-message) of `len` bytes.
[[nodiscard]] constexpr std::size_t bytes_field_size(std::uint32_t field,
                                                     std::size_t len) noexcept {
    return varint_size(static_cast<std::uint64_t>(field) << 3) + varint_size(len) + len;
}

/// A `map<string, string>` field: one entry sub-message per pair, each with its key (1) and
/// value (2) always written, even when empty.
[[nodiscard]] inline std::size_t map_field_size(std::uint32_t field, const TagMap& m) noexcept {
    std::size_t n = 0;
    for (const auto& [k, v] : m)
        n += bytes_field_size(field, bytes_field_size(1, k.size()) + bytes_field_size(2, v.size()));
    return n;
}

/// What the whole HeartbeatRequest would weigh if its flat `status_tags` map (field 3) were
/// replaced by a `status_tags_pb` StatusTags message of `tags_bytes` (field 6). `heartbeat_bytes`
/// is the request's ByteSizeLong() and `flat` its own status_tags map, so the subtraction is the
/// map's exact share and cannot underflow. Every other field (fleet_snapshot_json included) is
/// kept as sent today.
[[nodiscard]] inline std::size_t would_be_delta_heartbeat_bytes(std::size_t heartbeat_bytes,
                                                                const TagMap& flat,
                                                                std::size_t tags_bytes) noexcept {
    const std::size_t map_bytes = map_field_size(3, flat);
    const std::size_t rest = heartbeat_bytes >= map_bytes ? heartbeat_bytes - map_bytes : 0;
    return rest + bytes_field_size(6, tags_bytes);
}

// ── state diff ──────────────────────────────────────────────────────────────

struct StateDiff {
    TagMap upsert;
    std::vector<std::string> removed;
    [[nodiscard]] bool changed() const noexcept { return !upsert.empty() || !removed.empty(); }
};

[[nodiscard]] inline StateDiff diff_state(const TagMap& base, const TagMap& next) {
    StateDiff d;
    for (const auto& [k, v] : next) {
        const auto it = base.find(k);
        if (it == base.end() || it->second != v)
            d.upsert.emplace(k, v);
    }
    for (const auto& kv : base) {
        if (!next.contains(kv.first))
            d.removed.push_back(kv.first);
    }
    return d;
}

// ── the meter ───────────────────────────────────────────────────────────────

/// One observed beat.
struct BeatCost {
    std::array<std::size_t, kPolicies.size()> bytes{}; // StatusTags size, by policy_index
    std::size_t upserts = 0;
    std::size_t removed = 0;
    bool changed = false;
};

/// Cumulative figures since the meter was created, for the periodic summary log line.
struct Totals {
    std::uint64_t beats = 0;
    std::uint64_t changed_beats = 0;
    std::uint64_t dropped_beats = 0; // beats on which the D1 caps dropped at least one tag
    std::array<std::uint64_t, kPolicies.size()> bytes{};
};

class TagCostMeter {
public:
    explicit TagCostMeter(Movers movers = Movers::AsState) noexcept : movers_(movers) {}

    /// Price the beat the agent is about to send. `emitted` is the full flat tag map as it goes
    /// on the wire today. The first beat of a session returns nullopt: under ADR-0073 the full
    /// set rides the Register, so that beat only establishes the base (once acknowledged).
    /// A throw leaves no pending beat, so a later acknowledged() is a no-op.
    std::optional<BeatCost> observe(TagMap emitted) {
        pending_valid_ = false;
        emitted.erase(std::string{kRetiredUptimeKey});
        auto capped = yuzu::status_tags::apply_tag_caps(emitted);
        if (movers_ == Movers::AsInterval) {
            for (auto it = capped.state.begin(); it != capped.state.end();) {
                if (is_per_beat_mover(it->first))
                    capped.interval.insert(capped.state.extract(it++));
                else
                    ++it;
            }
        }
        pending_state_ = std::move(capped.state);
        pending_full_ = false;
        if (!base_) {
            pending_full_ = true; // the Register stand-in
            pending_valid_ = true;
            return std::nullopt;
        }

        const auto diff = diff_state(*base_, pending_state_);
        std::size_t removed_bytes = 0;
        for (const auto& k : diff.removed)
            removed_bytes += bytes_field_size(3, k.size());
        const std::size_t interval = map_field_size(1, capped.interval);
        const std::size_t digest = bytes_field_size(4, kDigestBytes);
        const std::size_t full_flag = 2; // bool field 5 = true
        const std::size_t base_digest = bytes_field_size(6, kDigestBytes);

        const std::size_t full = interval + map_field_size(2, pending_state_) + digest + full_flag;
        const std::size_t delta =
            interval + map_field_size(2, diff.upsert) + removed_bytes + digest + base_digest;
        const std::size_t quiet = interval + digest;

        BeatCost c;
        c.upserts = diff.upsert.size();
        c.removed = diff.removed.size();
        c.changed = diff.changed();
        c.bytes[policy_index(Policy::Full)] = full;
        c.bytes[policy_index(Policy::Delta)] = delta;
        c.bytes[policy_index(Policy::FullOnChange)] = c.changed ? full : quiet;
        pending_full_ = acked_since_full_ + 1 >= kFullEveryN;
        c.bytes[policy_index(Policy::Delta4Full5)] = pending_full_ ? full : delta;

        ++totals_.beats;
        if (c.changed)
            ++totals_.changed_beats;
        if (!capped.dropped.empty())
            ++totals_.dropped_beats;
        for (std::size_t i = 0; i < c.bytes.size(); ++i)
            totals_.bytes[i] += c.bytes[i];
        pending_valid_ = true;
        return c;
    }

    /// The beat last observed was acknowledged (the RPC returned OK): its state becomes the base,
    /// and the fifth-beat cycle advances. A failed beat is never acknowledged, so its changes
    /// repeat in the next delta (ADR-0073 D2). A second call without a new observe() is a no-op.
    void acknowledged() {
        if (!pending_valid_)
            return;
        base_ = std::move(pending_state_);
        acked_since_full_ = pending_full_ ? 0 : acked_since_full_ + 1;
        pending_valid_ = false;
    }

    /// The beat last observed will not be acknowledged (its measurement failed part-way):
    /// forget it, so a later acknowledged() cannot adopt a stale state as the base.
    void discard_pending() noexcept { pending_valid_ = false; }

    [[nodiscard]] const Totals& totals() const noexcept { return totals_; }

private:
    Movers movers_;
    std::optional<TagMap> base_;
    TagMap pending_state_;
    bool pending_valid_ = false;
    bool pending_full_ = false;
    std::uint32_t acked_since_full_ = 0;
    Totals totals_;
};

/// The summary log line (the agent has no /metrics endpoint, so the log is how the measurement
/// leaves the box): strict `key=value` after a constant first token, so a log pipeline can parse
/// it. Fixed vocabulary: counts and per-beat byte means only, never a tag key or value. `all` is
/// the meter with the movers as state (today's emitters), `ex` the meter with them as interval.
/// `final` is 1 on the line logged when the session ends. `f` is changed / beats.
[[nodiscard]] inline std::string summary_line(const Totals& all, const Totals& ex, bool final) {
    const auto mean = [](const Totals& t, Policy p) {
        return static_cast<unsigned long long>(t.beats == 0 ? 0
                                                            : t.bytes[policy_index(p)] / t.beats);
    };
    const auto f = [](const Totals& t) {
        return t.beats == 0 ? 0.0
                            : static_cast<double>(t.changed_beats) / static_cast<double>(t.beats);
    };
    char buf[640];
    std::snprintf(buf, sizeof buf,
                  "adr0073_tag_cost final=%d beats=%llu changed=%llu f=%.4f dropped_beats=%llu "
                  "mean_bytes_full=%llu mean_bytes_delta=%llu mean_bytes_full_on_change=%llu "
                  "mean_bytes_delta4_full5=%llu ex_movers_beats=%llu ex_movers_changed=%llu "
                  "ex_movers_f=%.4f ex_movers_mean_bytes_delta=%llu "
                  "ex_movers_mean_bytes_full_on_change=%llu ex_movers_mean_bytes_delta4_full5=%llu",
                  final ? 1 : 0, static_cast<unsigned long long>(all.beats),
                  static_cast<unsigned long long>(all.changed_beats), f(all),
                  static_cast<unsigned long long>(all.dropped_beats), mean(all, Policy::Full),
                  mean(all, Policy::Delta), mean(all, Policy::FullOnChange),
                  mean(all, Policy::Delta4Full5), static_cast<unsigned long long>(ex.beats),
                  static_cast<unsigned long long>(ex.changed_beats), f(ex), mean(ex, Policy::Delta),
                  mean(ex, Policy::FullOnChange), mean(ex, Policy::Delta4Full5));
    return buf;
}

} // namespace yuzu::agent::status_tag_cost
