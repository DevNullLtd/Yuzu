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
// every beat a change). Its replacement `yuzu.started_at` is static and not modelled.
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
    std::array<std::uint64_t, kPolicies.size()> bytes{};
};

class TagCostMeter {
public:
    /// Price the beat the agent is about to send. `emitted` is the full flat tag map as it goes
    /// on the wire today. The first beat of a session returns nullopt: under ADR-0073 the full
    /// set rides the Register, so that beat only establishes the base (once acknowledged).
    std::optional<BeatCost> observe(const TagMap& emitted) {
        auto capped = yuzu::status_tags::apply_tag_caps(emitted);
        capped.state.erase(std::string{kRetiredUptimeKey});
        pending_state_ = std::move(capped.state);
        pending_full_ = false;
        pending_valid_ = true;
        if (!base_) {
            pending_full_ = true; // the Register stand-in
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
        for (std::size_t i = 0; i < c.bytes.size(); ++i)
            totals_.bytes[i] += c.bytes[i];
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

    [[nodiscard]] const Totals& totals() const noexcept { return totals_; }

private:
    std::optional<TagMap> base_;
    TagMap pending_state_;
    bool pending_valid_ = false;
    bool pending_full_ = false;
    std::uint32_t acked_since_full_ = 0;
    Totals totals_;
};

/// The periodic summary line (the agent has no /metrics endpoint, so the log is how the
/// measurement leaves the box). Fixed vocabulary: counts and byte means only, never a tag key or
/// value. `f` is changed_beats / beats.
[[nodiscard]] inline std::string summary_line(const Totals& t) {
    const auto beats = t.beats == 0 ? 1 : t.beats;
    char buf[256];
    std::snprintf(
        buf, sizeof buf,
        "ADR-0073 tag cost (this session): beats=%llu changed=%llu f=%.4f mean StatusTags "
        "bytes full=%llu delta=%llu full_on_change=%llu delta4_full5=%llu",
        static_cast<unsigned long long>(t.beats), static_cast<unsigned long long>(t.changed_beats),
        static_cast<double>(t.changed_beats) / static_cast<double>(beats),
        static_cast<unsigned long long>(t.bytes[policy_index(Policy::Full)] / beats),
        static_cast<unsigned long long>(t.bytes[policy_index(Policy::Delta)] / beats),
        static_cast<unsigned long long>(t.bytes[policy_index(Policy::FullOnChange)] / beats),
        static_cast<unsigned long long>(t.bytes[policy_index(Policy::Delta4Full5)] / beats));
    return buf;
}

} // namespace yuzu::agent::status_tag_cost
