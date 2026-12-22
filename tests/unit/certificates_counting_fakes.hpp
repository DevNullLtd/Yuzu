#pragma once

/**
 * certificates_counting_fakes.hpp -- what the resume tests of the certificates actions count with: the rows of the slices
 * of one scan reduced to what must not depend on where the slices fell (scan_equal), and fakes that count every page,
 * listing and read made through them. Pure: no OS call, no file, no process, no clock.
 *
 * SCAN EQUALITY. Two runs of one scan over a source that did not change (one slice against many, a carried tail held
 * against dropped) are scan-equal when they agree on three things and on nothing else (ADR-3010, the decision of the plan
 * gate):
 *   E1 the object and occurrence rows in the same order, each identity's rows once (the driver writes them once per
 *      identity per slice, so a run of more slices writes them more often);
 *   E2 the coverage of every source (its states and reasons, never their counts, a `continuing` or clean row of a slice that
 *      did not end the source left out) and its objects summed over the slices, and the trailer's verdict and counts;
 *   E3 the set of gap places.
 * The slice a row lands in, and a gap row or identity row that a read made again repeats, may differ.
 */

#include <certificates_discover.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

namespace yuzu::test::certcount {

namespace cd = ::yuzu::certificates_discover;
namespace sc = ::yuzu::shared::cert;

using SliceRows = std::vector<std::string>;

/// A row's columns, `\|` kept as one escaped pipe inside its column.
[[nodiscard]] inline std::vector<std::string> columns(const std::string& row) {
    std::vector<std::string> out(1);
    for (std::size_t i = 0; i < row.size(); ++i) {
        if (row[i] == '\\' && i + 1 < row.size() && row[i + 1] == '|') {
            out.back() += "\\|";
            ++i;
        } else if (row[i] == '|') {
            out.emplace_back();
        } else {
            out.back() += row[i];
        }
    }
    return out;
}

/// What two runs of one scan must agree on (the banner).
struct ScanView {
    std::vector<std::string> rows;
    std::map<std::string, std::set<std::string>> coverage; ///< source id -> `state/reason` entries
    std::map<std::string, std::string> objects;            ///< source id -> the `objects=` counts summed, as text
    std::set<std::string> gaps;                            ///< `source|reason|at`
    std::string verdict;                                   ///< the last trailer without its slice number
    bool operator==(const ScanView&) const = default;
};

namespace detail {

[[nodiscard]] inline bool identity_kind(std::string_view kind) {
    return kind == "field" || kind == "name" || kind == "san" || kind == "ext" || kind == "bytes";
}

/// Joins the columns back, the slice number of a trailer left out.
[[nodiscard]] inline std::string without_seq(const std::vector<std::string>& c) {
    std::string out;
    for (std::size_t i = 0; i < c.size(); ++i)
        if (i != 3)
            out += (out.empty() ? "" : "|") + c[i];
    return out;
}

} // namespace detail

/// The view of the rows of every slice of a run, in the order the slices ran.
[[nodiscard]] inline ScanView scan_view_of(const std::vector<SliceRows>& slices) {
    ScanView v;
    std::set<std::string> seen;
    std::map<std::string, std::uint64_t> sums;
    bool skipping = false; // the identity rows of an identity already written
    for (const SliceRows& slice : slices)
        for (const std::string& row : slice) {
            const std::vector<std::string> c = columns(row);
            const std::string& kind = c[0];
            if (kind == "cursor")
                continue;
            if ((kind == "discover" || kind == "protocols") && c.size() > 3 && c[3].starts_with("seq=")) {
                v.verdict = detail::without_seq(c);
            } else if (kind == "gap" && c.size() >= 4) {
                v.gaps.insert(c[1] + "|" + c[2] + "|" + c[3]);
            } else if (kind == "coverage" && c.size() >= 6) {
                const std::size_t eq = c[5].find('=');
                sums[c[1]] += eq == std::string::npos ? 0 : std::stoull(c[5].substr(eq + 1));
                std::set<std::string>& entries = v.coverage[c[1]];
                std::size_t at = 0;
                while (at <= c[4].size()) {
                    const std::size_t comma = c[4].find(',', at);
                    std::string reason = c[4].substr(at, (comma == std::string::npos ? c[4].size() : comma) - at);
                    at = comma == std::string::npos ? c[4].size() + 1 : comma + 1;
                    if (const std::size_t star = reason.find('*'); star != std::string::npos)
                        reason.resize(star);
                    if (c[3] == "continuing" || (c[3] == "complete" && reason == "-"))
                        continue;
                    entries.insert(c[3] + "/" + reason);
                }
            } else if (kind == "cert") {
                skipping = !seen.insert(c.size() > 1 ? c[1] : row).second;
                if (!skipping)
                    v.rows.push_back(row);
            } else if (detail::identity_kind(kind)) {
                if (!skipping)
                    v.rows.push_back(row);
            } else {
                skipping = false;
                v.rows.push_back(row);
            }
        }
    for (const auto& [id, n] : sums)
        v.objects[id] = std::to_string(n);
    for (auto& [id, entries] : v.coverage)
        if (entries.empty())
            entries.insert("complete/-");
    return v;
}

/// True when the two runs are scan-equal; a difference names the first row that differs.
[[nodiscard]] inline bool scan_equal(const std::vector<SliceRows>& a, const std::vector<SliceRows>& b) {
    const ScanView x = scan_view_of(a), y = scan_view_of(b);
    if (x == y)
        return true;
    const std::size_t n = (std::min)(x.rows.size(), y.rows.size());
    std::size_t at = 0;
    while (at < n && x.rows[at] == y.rows[at])
        ++at;
    UNSCOPED_INFO("rows: " << x.rows.size() << " against " << y.rows.size() << ", the first difference at " << at << ": "
                           << (at < x.rows.size() ? x.rows[at] : std::string("(none)")) << " against "
                           << (at < y.rows.size() ? y.rows[at] : std::string("(none)")));
    UNSCOPED_INFO("coverage equal: " << (x.coverage == y.coverage) << ", objects equal: " << (x.objects == y.objects)
                                     << ", gaps equal: " << (x.gaps == y.gaps) << ", verdict: " << x.verdict << " against "
                                     << y.verdict);
    return false;
}

/// A keyed store of certificates (by their text) paged like an OS page read, that counts every page it is asked for by the
/// floor it was asked from: a floor read twice is a page read twice.
struct CountingKeyedStore {
    std::vector<std::string> certs;
    std::size_t page_items = 256;
    std::map<std::string, std::size_t> reads; ///< floor -> times that page was read
    std::size_t page_calls = 0;

    [[nodiscard]] cd::KeyedPage page(const std::string& floor, std::size_t max_items) {
        ++page_calls;
        ++reads[floor];
        std::vector<std::pair<std::string, const std::string*>> all; // id, text
        for (const std::string& c : certs)
            all.emplace_back(sc::object_id(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(c.data()), c.size())), &c);
        std::ranges::stable_sort(all, {}, &std::pair<std::string, const std::string*>::first);
        const std::size_t cap = (std::min)(max_items, page_items);
        cd::KeyedPage p;
        std::size_t at = 0;
        while (at < all.size() && all[at].first <= floor)
            ++at;
        while (at < all.size()) {
            std::size_t end = at;
            while (end < all.size() && all[end].first == all[at].first)
                ++end;
            if (p.items.size() + (end - at) > cap) {
                p.more = true;
                break;
            }
            for (std::size_t k = at; k < end; ++k) {
                cd::KeyedItem it;
                it.id = all[k].first;
                it.der.assign(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(all[k].second->data()),
                                                             all[k].second->size()));
                it.der_len = it.der.size();
                it.dup_index = static_cast<std::uint32_t>(k - at);
                it.occ.source_kind = "machine";
                it.occ.source_id = "counting";
                it.occ.store_id = "Counting\\Store";
                it.occ.store_or_path = "Counting\\Store";
                it.occ.discriminator = std::to_string(it.dup_index);
                p.items.push_back(std::move(it));
            }
            at = end;
        }
        return p;
    }

    /// The source over this store; the store must outlive it.
    [[nodiscard]] cd::Source source(const std::string& id, const std::string& kind) {
        cd::Source s;
        s.id = id;
        s.kind = kind;
        s.read = cd::keyed_reader([this](const std::string& floor, std::size_t items, std::size_t) { return page(floor, items); });
        return s;
    }

    /// Pages read more than once.
    [[nodiscard]] std::size_t pages_read_again() const {
        return static_cast<std::size_t>(std::ranges::count_if(reads, [](const auto& r) { return r.second > 1; }));
    }
};

} // namespace yuzu::test::certcount
