/**
 * processes_detail_answer.hpp -- the answer of the processes plugin's `detail` action, built from
 * what its two bounded reads returned: the process listing and the names behind the owner ids.
 * Pure: no OS call and no clock, unit-tested on every OS.
 *
 * An owner name is joined to a row by the owner id read inside that row's own identity bracket,
 * never by pid. An answer is complete only when nothing it should hold is missing: every cause
 * below makes it partial, and a row the filters ruled out is no part of the answer.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include <account_names.hpp>

#include "processes_detail_rows.hpp"

namespace yuzu::processes {

namespace detail {

/// No name, no parent and no start time or token: a listed pid whose identity was not read.
inline bool is_unidentified(const yuzu::shared::ProcessDetail& row) {
    return row.name.empty() && !row.ppid && !row.start_token && !row.start_unix_ms;
}

/// What the filters see of a row, the owner's id and name left out.
inline Subject subject_of(const yuzu::shared::ProcessDetail& row, std::int64_t now_unix_ms) {
    Subject out;
    out.pid = row.pid;
    if (!is_unidentified(row))
        out.name = row.name;
    if (row.start_unix_ms)
        out.age_seconds = age_seconds_of(*row.start_unix_ms, now_unix_ms);
    return out;
}

} // namespace detail

/// The owner ids to look up names for: the distinct ids of the rows that pass every filter but
/// `user`, in listing order.
[[nodiscard]] inline std::vector<std::string>
owner_ids_to_look_up(const yuzu::shared::ProcessDetailList& listing, Filters filters,
                     std::int64_t now_unix_ms, NameRule rule = kHostNameRule) {
    filters.user.reset();
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    for (const yuzu::shared::ProcessDetail& row : listing.rows) {
        if (matches(filters, detail::subject_of(row, now_unix_ms), rule) != FilterVerdict::yes)
            continue;
        const yuzu::shared::Field<std::string> id = owner_id_of(row, rule);
        if (id && seen.insert(*id).second)
            out.push_back(*id);
    }
    return out;
}

} // namespace yuzu::processes
