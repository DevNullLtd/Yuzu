#pragma once

/// @file spark_count_set_fleet_tags.hpp
/// The shared reader/publisher for the Spark "closed count sets" (#7658): a fixed set of heartbeat
/// tags, written together by one agent emitter, rolled up as a COUNT OF AGENTS per normalised `os`.
/// The File verification set (spark_file_verify_fleet_tags.hpp) is the first user. A later set of
/// the same SHAPE (a 0/1 witness presence row plus count rows, published as a count of agents per
/// `os`) is expected to reuse this header: every set supplies its own row table, its own two meta
/// gauge names and its own bucket, and shares only the verdicts, the tally and the publisher
/// below. Nothing here names File or a verification. A set of another shape (a count-valued
/// presence row, or a fleet SUM row) needs this header extended, not forked.
/// A set that ALSO carries MAX rows (a fleet maximum per `os`, absent-not-zero) uses the sibling
/// SparkMaxRow, accumulate_spark_count_max_set and publish_spark_count_max_set appended at the end
/// of this header; the File publisher above them is unchanged.
///
/// Header-only, with no I/O of its own (no file, socket, clock or log). Its publisher MUTATES the
/// metrics registry it is handed (`clear_gauge_family`, `gauge(...).set(...)`), so do not call this
/// header pure. It holds no HELP text (only the label name and assert messages).
///
/// The presence row of every set read through `tally_spark_count_rows` is a BINARY witness: exactly
/// the one-byte token "0" or "1" (ADR-0073, still Proposed, calls a tag that changes on every beat
/// the worst kind of state tag and retires `yuzu.uptime_s` for it; a latched 0/1 changes only on an
/// event, so it stays cheap under tag deltas). Every other row is a count read through
/// `parse_spark_count`: digits only, at most 10 characters, at most kMaxPlausibleSparkCount, never
/// clamped.
///
/// MEASURED rule: an agent is measured only if its presence row is a valid witness AND every tag of
/// the set is present. The agent writes the presence row LAST, so a set without it, or a presence
/// row without a sibling, is a half-written or forged set: counted once as rejected, not measured,
/// and in no count (never a clean 0 for a counter nobody sent). A fully absent set is skipped.

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>

#include "spark_fleet_tags.hpp" // parse_spark_count

namespace yuzu::server::detail {

/// One row of a closed count set. `tag` is the heartbeat key, `gauge` the published family and
/// `help` its HELP text (7-bit ASCII).
struct SparkCountRow {
    const char* tag;
    const char* gauge;
    const char* help;
};

enum class SparkCountVerdict { kRejected, kNotCounted, kCounted };

struct SparkCountParsed {
    SparkCountVerdict verdict;
    double value;
};

/// A count row: no value (out of contract) is kRejected, 0 is kNotCounted, above 0 is kCounted.
[[nodiscard]] inline SparkCountParsed classify_spark_count(std::string_view raw) {
    const auto v = parse_spark_count(raw);
    if (!v)
        return {SparkCountVerdict::kRejected, 0.0};
    return {*v > 0.0 ? SparkCountVerdict::kCounted : SparkCountVerdict::kNotCounted, *v};
}

/// The presence row of a closed set is a BINARY witness: exactly the one-byte token "0" or "1".
/// Anything else ("2", "10", "01", "", "+1", "-1", "0x1", " 1", an oversized token) is out of
/// contract and REJECTED: the set is then not measured and is counted in the tag_rejected gauge.
/// Deliberately NOT parse_spark_count, which accepts every value up to 1e9.
[[nodiscard]] constexpr SparkCountVerdict classify_spark_witness(std::string_view raw) noexcept {
    if (raw.size() != 1)
        return SparkCountVerdict::kRejected;
    if (raw[0] == '0')
        return SparkCountVerdict::kNotCounted;
    if (raw[0] == '1')
        return SparkCountVerdict::kCounted;
    return SparkCountVerdict::kRejected;
}

inline constexpr const char* kSparkCountLabelOs = "os";

/// One agent's reading of one closed set.
struct SparkCountSetTally {
    std::size_t present{0};
    bool presence_valid{false};
    bool value_rejected{false};
    /// measured: the presence row is a valid witness AND every tag of the set is present.
    [[nodiscard]] constexpr bool measured(std::size_t set_size) const noexcept {
        return presence_valid && present == set_size;
    }
    /// rejected: a value was refused, or some tag is present but the set is not measured.
    [[nodiscard]] constexpr bool rejected(std::size_t set_size) const noexcept {
        return value_rejected || (present > 0 && !measured(set_size));
    }
};

/// Reads one agent's tags for one closed set, in place (no copy, no allocation). For each key:
/// absent is skipped, present increments `tally.present`. The row at `presence_index` is judged by
/// classify_spark_witness, every other row by classify_spark_count. kRejected sets
/// `value_rejected`, kCounted sets `counted[i]`, and a non-rejected presence row sets
/// `presence_valid`.
template <typename TagMap, std::size_t N>
void tally_spark_count_rows(const TagMap& tags, const std::array<std::string, N>& keys,
                            std::size_t presence_index, SparkCountSetTally& tally,
                            std::array<bool, N>& counted) {
    for (std::size_t i = 0; i < N; ++i) {
        const auto it = tags.find(keys[i]);
        if (it == tags.end())
            continue;
        ++tally.present;
        const bool is_presence = i == presence_index;
        const auto verdict = is_presence ? classify_spark_witness(it->second)
                                         : classify_spark_count(it->second).verdict;
        switch (verdict) {
        case SparkCountVerdict::kRejected:
            tally.value_rejected = true;
            break;
        case SparkCountVerdict::kCounted:
            counted[i] = true;
            if (is_presence)
                tally.presence_valid = true;
            break;
        case SparkCountVerdict::kNotCounted:
            if (is_presence)
                tally.presence_valid = true;
            break;
        }
    }
}

/// One `os` bucket of one closed set: `reporting` is the denominator (measured agents), `rejected`
/// the agents with a refused value or a partial set (an agent can be in both), `counts[i]` the
/// reporting agents whose row-i value is above 0 (row 0: the witness is 1).
template <std::size_t N>
struct SparkCountOsBucket {
    int reporting{0};
    int rejected{0};
    std::array<int, N> counts{};
};

/// Publishes one closed set. Clears the two meta families and then the N count families, then for
/// each `os` in `by_os`: each count gauge (0 included) ONLY where `reporting > 0`, then
/// `_rejected`, then `_reporting` LAST. An os with no measured agent has no count series (not
/// measured), never a fabricated clean 0, and both meta gauges are published for it (0 included).
/// Label values are the normalize_os allowlist, never agent bytes. The caller holds the lock that
/// makes the sweep one pass.
///
/// NOT scrape-atomic: the registry locks per operation and has no batch call, so a scrape (or a
/// throw part-way) can land between two operations. The ORDER is what bounds the damage:
/// `_reporting` is cleared first and set last, so a reader never sees `_reporting` above 0 without
/// that os's count series. Any other subset of an os's families can be visible (an absent os,
/// counts, or counts plus `_rejected`, each without `_reporting`); a ratio query on `_reporting`
/// then returns no data, never a clean reading. The next sweep heals every case.
template <typename Metrics, std::size_t N, typename Buckets>
void publish_spark_count_set(Metrics& metrics, const SparkCountRow (&rows)[N],
                             const char* reporting_gauge, const char* rejected_gauge,
                             const Buckets& by_os) {
    metrics.clear_gauge_family(reporting_gauge);
    metrics.clear_gauge_family(rejected_gauge);
    for (const auto& r : rows)
        metrics.clear_gauge_family(r.gauge);
    for (const auto& [os, bucket] : by_os) {
        static_assert(std::tuple_size_v<std::remove_cvref_t<decltype(bucket.counts)>> == N,
                      "a set's os bucket must hold exactly one count per table row");
        if (bucket.reporting > 0)
            for (std::size_t i = 0; i < N; ++i)
                metrics.gauge(rows[i].gauge, {{kSparkCountLabelOs, os}})
                    .set(static_cast<double>(bucket.counts[i]));
        metrics.gauge(rejected_gauge, {{kSparkCountLabelOs, os}})
            .set(static_cast<double>(bucket.rejected));
        metrics.gauge(reporting_gauge, {{kSparkCountLabelOs, os}}) // LAST: see the note above
            .set(static_cast<double>(bucket.reporting));
    }
}

// ---------------------------------------------------------------------------------------------
// MAX rows (#7658 PR 3). Additive siblings of the count-set primitives above: a closed set whose
// rows are N count rows (the presence witness among them) plus M MAX rows, each a bounded gauge
// the agent sends as a plain decimal. The server keeps the largest valid value per `os` among the
// MEASURED agents and publishes it only where one was seen (absent-not-zero). The count rows, the
// witness and `publish_spark_count_set` are not touched: the duplication below is deliberate (a
// batch write, #10041, is the place to merge the two publishers).
// ---------------------------------------------------------------------------------------------

/// One MAX row of a closed set. `ceiling` and `max_digits` are its frozen value domain: the
/// largest accepted value and the longest accepted token. A value above `ceiling` is REJECTED,
/// never clamped (a clamped forged value would own the fleet maximum).
struct SparkMaxRow {
    const char* tag;
    const char* gauge;
    const char* help;
    std::uint64_t ceiling;
    std::size_t max_digits;
};

/// A bounded non-negative decimal gauge: the length gate first (empty, or longer than
/// `max_digits`, is rejected unread), then a leading zero on a token longer than one character,
/// then digits only over the WHOLE token, then `ceiling`. Never clamps; any failure is nullopt,
/// never 0. Deliberately NOT parse_spark_count (that one admits up to ten digits and a leading
/// zero).
[[nodiscard]] inline std::optional<double>
parse_spark_bounded_gauge(std::string_view raw, std::uint64_t ceiling,
                          std::size_t max_digits) noexcept {
    if (raw.empty() || raw.size() > max_digits)
        return std::nullopt;
    if (raw.size() > 1 && raw[0] == '0')
        return std::nullopt;
    std::uint64_t v = 0;
    for (const char c : raw) {
        if (c < '0' || c > '9')
            return std::nullopt;
        const auto d = static_cast<std::uint64_t>(c - '0');
        if (v > (UINT64_MAX - d) / 10)
            return std::nullopt; // a gate wider than 19 digits can reach this: still a refusal
        v = v * 10 + d;
    }
    if (v > ceiling)
        return std::nullopt;
    return static_cast<double>(v);
}

/// One `os` bucket of a set that has count rows AND MAX rows. `counts` keeps the meaning it has in
/// SparkCountOsBucket (`reporting`, `rejected`, `counts[i]`). `max[k]` is meaningful only where
/// `max_seen[k]`: a measured agent sent a valid value for MAX row k.
template <std::size_t N, std::size_t M> struct SparkCountMaxOsBucket {
    SparkCountOsBucket<N> counts;
    std::array<double, M> max{};
    std::array<bool, M> max_seen{};
};

/// The per-agent step of a set with MAX rows. Tallies the N count rows (through
/// tally_spark_count_rows) and the M MAX rows into ONE tally, so MEASURED means the presence row
/// is a valid witness AND all N + M tags are present. A refused MAX value marks the set rejected;
/// the agent still counts if it is measured (it is in `reporting` and `rejected`, its count rows
/// count, its MAX value is unused). A partial set is rejected once and is in no count and no MAX.
/// A fully absent set is skipped. `bucket` is the agent's os bucket, to be touched for EVERY agent
/// by the caller, so the meta gauges publish for each os the sweep saw. No copy, no allocation.
template <typename TagMap, std::size_t N, std::size_t M>
void accumulate_spark_count_max_set(const TagMap& tags,
                                    const std::array<std::string, N>& count_keys,
                                    std::size_t presence_index,
                                    const std::array<std::string, M>& max_keys,
                                    const SparkMaxRow (&max_rows)[M],
                                    SparkCountMaxOsBucket<N, M>& bucket) {
    SparkCountSetTally tally;
    std::array<bool, N> counted{};
    tally_spark_count_rows(tags, count_keys, presence_index, tally, counted);
    std::array<double, M> values{};
    std::array<bool, M> valid{};
    for (std::size_t k = 0; k < M; ++k) {
        const auto it = tags.find(max_keys[k]);
        if (it == tags.end())
            continue;
        ++tally.present;
        const auto v =
            parse_spark_bounded_gauge(it->second, max_rows[k].ceiling, max_rows[k].max_digits);
        if (!v) {
            tally.value_rejected = true;
            continue;
        }
        values[k] = *v;
        valid[k] = true;
    }
    if (tally.rejected(N + M))
        ++bucket.counts.rejected;
    if (!tally.measured(N + M))
        return;
    ++bucket.counts.reporting;
    for (std::size_t i = 0; i < N; ++i)
        if (counted[i])
            ++bucket.counts.counts[i];
    for (std::size_t k = 0; k < M; ++k) {
        if (!valid[k])
            continue;
        if (!bucket.max_seen[k] || values[k] > bucket.max[k])
            bucket.max[k] = values[k];
        bucket.max_seen[k] = true;
    }
}

/// Publishes one set that has MAX rows. ONE function owns the whole order: clear `_reporting`
/// FIRST, then `_rejected`, then the N count families, then the M MAX families; then for each `os`
/// in `by_os`: the count gauges (0 included) ONLY where `reporting > 0`, then each MAX gauge ONLY
/// where `reporting > 0` AND a valid value was seen (absent-not-zero: never a fabricated 0), then
/// `_rejected`, then `_reporting` LAST. Label values are the normalize_os allowlist, never agent
/// bytes. The caller holds the lock that makes the sweep one pass.
///
/// INVARIANT (pinned by the throw-at-every-operation test): at every point of the call, including
/// after a throw at any operation, if `_reporting{os}` is visible and above 0 then every count
/// series of that os and every MAX series that sweep computed for it is visible with THIS sweep's
/// value (a throw at the very first operation changes nothing, so the previous sweep stays whole).
/// The previous sweep's `_reporting` is gone before any count or MAX family is cleared, so an old
/// positive `_reporting` never sits beside missing or new MAX data. Any other subset can be
/// visible; the next sweep heals it. NOT scrape-atomic: the registry locks per operation and has no
/// batch call (#10041).
template <typename Metrics, std::size_t N, std::size_t M, typename Buckets>
void publish_spark_count_max_set(Metrics& metrics, const SparkCountRow (&rows)[N],
                                 const SparkMaxRow (&max_rows)[M], const char* reporting_gauge,
                                 const char* rejected_gauge, const Buckets& by_os) {
    metrics.clear_gauge_family(reporting_gauge); // FIRST: see the invariant above
    metrics.clear_gauge_family(rejected_gauge);
    for (const auto& r : rows)
        metrics.clear_gauge_family(r.gauge);
    for (const auto& r : max_rows)
        metrics.clear_gauge_family(r.gauge);
    for (const auto& [os, bucket] : by_os) {
        static_assert(std::tuple_size_v<std::remove_cvref_t<decltype(bucket.counts.counts)>> == N,
                      "a set's os bucket must hold exactly one count per table row");
        static_assert(std::tuple_size_v<std::remove_cvref_t<decltype(bucket.max)>> == M &&
                          std::tuple_size_v<std::remove_cvref_t<decltype(bucket.max_seen)>> == M,
                      "a set's os bucket must hold exactly one maximum per MAX row");
        if (bucket.counts.reporting > 0) {
            for (std::size_t i = 0; i < N; ++i)
                metrics.gauge(rows[i].gauge, {{kSparkCountLabelOs, os}})
                    .set(static_cast<double>(bucket.counts.counts[i]));
            for (std::size_t k = 0; k < M; ++k)
                if (bucket.max_seen[k])
                    metrics.gauge(max_rows[k].gauge, {{kSparkCountLabelOs, os}}).set(bucket.max[k]);
        }
        metrics.gauge(rejected_gauge, {{kSparkCountLabelOs, os}})
            .set(static_cast<double>(bucket.counts.rejected));
        metrics
            .gauge(reporting_gauge, {{kSparkCountLabelOs, os}}) // LAST: see the invariant above
            .set(static_cast<double>(bucket.counts.reporting));
    }
}

} // namespace yuzu::server::detail
