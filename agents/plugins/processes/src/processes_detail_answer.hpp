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

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <account_names.hpp>
#include <constraint_accumulator.hpp>
#include <row_byte_budget.hpp>

#include <yuzu/agent/account_name_read.hpp> // kMaxAccountNameIds
#include <yuzu/agent/bounded_status.hpp>

#include "processes_detail_rows.hpp"

namespace yuzu::processes {

/// What one lookup of a listed process's image answered: its path, or that it has none. Neither
/// when the image could not be read or the pid belongs to a different process than the one listed.
struct ImageFact {
    std::string path;
    bool no_image{false};
};

/// What is known of a listed process's whole name beyond the kept one: the image's file name, or
/// that the process has no image. Neither is nothing.
struct NameFact {
    std::optional<std::string> uncut;
    bool no_image{false};
};

/// `image` kept only when the pid still names the process that was listed: `now` is a read of that pid after
/// the image was resolved, and its start token must equal the one the row was read with. A read that did not
/// answer, a row with no token, or another token is no answer (an empty fact), never a verdict on the listed
/// process.
[[nodiscard]] inline ImageFact image_of_listed_process(ImageFact image,
                                                       std::optional<std::uint64_t> listed_token,
                                                       const yuzu::shared::ProcessDetailList& now,
                                                       std::uint32_t pid) {
    if (!listed_token)
        return {};
    for (const yuzu::shared::ProcessDetail& row : now.rows)
        if (row.pid == pid)
            return row.start_token && *row.start_token == *listed_token ? std::move(image) : ImageFact{};
    return {};
}

/// The image behind one macOS `detail` row: the image path first, then a read of that pid that checks the start
/// token (image_of_listed_process). Each read is given what is left of `deadline`, sampled straight before it, and a
/// read with nothing left is not made. `now()` is the clock; `read_path(left)` and `read_list(left)` return nullopt
/// when their read did not complete.
template <typename Now, typename ReadPath, typename ReadList>
[[nodiscard]] ImageFact macos_row_image(std::uint32_t pid, std::optional<std::uint64_t> listed_token,
                                        std::chrono::steady_clock::time_point deadline, Now&& now,
                                        ReadPath&& read_path, ReadList&& read_list) {
    const auto left = [&deadline, &now] {
        return std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now());
    };
    const std::chrono::milliseconds for_path = left();
    if (for_path <= std::chrono::milliseconds::zero())
        return {};
    std::optional<std::string> path = read_path(for_path);
    if (!path)
        return {};
    const std::chrono::milliseconds for_list = left();
    if (for_list <= std::chrono::milliseconds::zero())
        return {};
    const std::optional<yuzu::shared::ProcessDetailList> list = read_list(for_list);
    if (!list)
        return {};
    return image_of_listed_process({std::move(*path), false}, listed_token, *list, pid);
}

namespace detail {

/// No name, no parent and no start time or token: a listed pid whose identity was not read.
inline bool is_unidentified(const yuzu::shared::ProcessDetail& row) {
    return row.name.empty() && !row.ppid && !row.start_token && !row.start_unix_ms;
}

constexpr unsigned cause_bit(yuzu::shared::FieldCause cause) {
    return 1u << static_cast<unsigned>(cause);
}

/// The causes of a row's fields that hold no value, one bit each.
inline unsigned field_causes_of(yuzu::shared::ProcessDetail row) {
    unsigned out = 0;
    yuzu::shared::for_each_field(row, [&out](const auto& field) {
        if (!field)
            out |= cause_bit(field.error());
    });
    return out;
}

inline const NameFact& fact_at(const std::vector<NameFact>& facts, std::size_t row) {
    static const NameFact none;
    return row < facts.size() ? facts[row] : none;
}

/// What the filters see of a row, the owner's id and name left out. `fact` is what is known of its
/// whole name; the subject views its string.
inline Subject subject_of(const yuzu::shared::ProcessDetail& row, std::int64_t now_unix_ms,
                          NameSource name_source, const NameFact& fact) {
    Subject out;
    out.pid = row.pid;
    if (!is_unidentified(row)) {
        out.name = row.name;
        out.name_may_be_cut = may_be_cut(row.name, name_source);
        out.no_image = fact.no_image;
        if (fact.uncut)
            out.uncut_name = *fact.uncut;
    }
    // A start later than now is a clock that stepped: the row shows age 0, which is no age to
    // filter on.
    if (row.start_unix_ms && *row.start_unix_ms <= now_unix_ms)
        out.age_seconds = age_seconds_of(*row.start_unix_ms, now_unix_ms);
    return out;
}

} // namespace detail

/// One fact per listing row, in listing order. A row is asked about only with a name filter set,
/// when it is identified, its kept name may be cut and does not hold the text: `lookup(pid,
/// start_token)` answers an ImageFact, and `start_token` is the one the row was read with.
template <typename Lookup>
[[nodiscard]] std::vector<NameFact>
resolve_name_facts(const yuzu::shared::ProcessDetailList& listing, const Filters& filters,
                   NameSource name_source, const Lookup& lookup) {
    std::vector<NameFact> out(listing.rows.size());
    if (!filters.name)
        return out;
    for (std::size_t i = 0; i < listing.rows.size(); ++i) {
        const yuzu::shared::ProcessDetail& row = listing.rows[i];
        if (detail::is_unidentified(row) || !may_be_cut(row.name, name_source) ||
            ascii_lower(row.name).find(*filters.name) != std::string::npos)
            continue;
        const std::optional<std::uint64_t> token =
            row.start_token ? std::optional<std::uint64_t>{*row.start_token} : std::nullopt;
        const ImageFact image = lookup(row.pid, token);
        out[i].no_image = image.no_image;
        if (!image.no_image)
            out[i].uncut = uncut_from_image(row.name, image.path);
    }
    return out;
}

/// The owner ids to look up names for: the distinct ids of the rows that pass every filter but
/// `user`, in listing order. `facts` is resolve_name_facts of the same listing and filters.
[[nodiscard]] inline std::vector<std::string>
owner_ids_to_look_up(const yuzu::shared::ProcessDetailList& listing, Filters filters,
                     const std::vector<NameFact>& facts, std::int64_t now_unix_ms,
                     NameRule rule = kHostNameRule, NameSource name_source = kHostDetailNames,
                     NameEqual equal = ascii_name_equal) {
    filters.user.reset();
    filters.user_id.reset();
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    for (std::size_t i = 0; i < listing.rows.size(); ++i) {
        const yuzu::shared::ProcessDetail& row = listing.rows[i];
        if (matches(filters, detail::subject_of(row, now_unix_ms, name_source, detail::fact_at(facts, i)),
                    rule) != FilterVerdict::yes)
            continue;
        const yuzu::shared::Field<std::string> id = owner_id_of(row, rule);
        if (id && seen.insert(*id).second)
            out.push_back(*id);
    }
    return out;
}

/// The most bytes one answer writes, newlines and the summary row included.
inline constexpr std::size_t kDetailMaxBytes = 8u * 1024u * 1024u;

/// The rows to write, the summary row last. An empty provenance is a complete answer.
struct DetailAnswer {
    std::vector<std::string> rows;
    std::string provenance;
};

/// `facts` is resolve_name_facts of the same listing and filters. `ids` are what `names` was asked
/// for, in order; with no ids no name read was made and
/// `names_status` is not looked at. Process rows stop at the first one that does not fit
/// `max_bytes` less the summary's reserve (kDetailMaxBytes is what the action passes).
[[nodiscard]] inline DetailAnswer
build_detail_answer(yuzu::agent::BoundedStatus listing_status,
                    const yuzu::shared::ProcessDetailList& listing,
                    const std::vector<std::string>& ids, yuzu::agent::BoundedStatus names_status,
                    const yuzu::shared::AccountNameList& names, const Filters& filters,
                    const std::vector<NameFact>& facts, std::int64_t now_unix_ms,
                    std::size_t max_bytes,
                    NameRule rule = kHostNameRule, NameSource name_source = kHostDetailNames,
                    NameEqual equal = ascii_name_equal) {
    using yuzu::agent::BoundedStatus;
    using yuzu::shared::AccountNameCause;
    DetailAnswer out;
    DetailSummary summary;
    yuzu::shared::ConstraintAccumulator causes;

    if (listing_status != BoundedStatus::Completed || !listing.listed) {
        std::string cause{listing_status != BoundedStatus::Completed
                              ? yuzu::agent::bounded_cause(listing_status)
                              : list_fault_token(listing.fault)};
        if (listing_status == BoundedStatus::Completed &&
            listing.fault == yuzu::shared::ListFault::os_error)
            cause += '_' + std::to_string(listing.list_error);
        summary.verdict = "not_listed";
        summary.causes = cause;
        out.rows.push_back(detail_summary_row(summary));
        out.provenance = "processes:detail:" + cause;
        return out;
    }

    std::unordered_map<std::string_view, std::size_t> asked;
    for (std::size_t i = 0; i < ids.size(); ++i)
        asked.emplace(ids[i], i);
    bool names_capped = false, names_cut = false, names_unread = false, names_call_failed = false;
    unsigned field_causes = 0; // of the rows that pass
    yuzu::shared::RowByteBudget budget;
    budget.max_bytes = max_bytes > kSummaryReserveBytes ? max_bytes - kSummaryReserveBytes : 0;

    for (std::size_t row_index = 0; row_index < listing.rows.size(); ++row_index) {
        const yuzu::shared::ProcessDetail& row = listing.rows[row_index];
        const yuzu::shared::Field<std::string> id = owner_id_of(row, rule);
        Subject subject = detail::subject_of(row, now_unix_ms, name_source,
                                             detail::fact_at(facts, row_index));
        OwnerName owner;
        bool name_failed = false, past_cap = false;
        if (id) {
            subject.owner_id = *id;
            if (const auto found = asked.find(*id); found != asked.end()) {
                past_cap = found->second >= yuzu::agent::kMaxAccountNameIds;
                if (names_status != BoundedStatus::Completed) {
                    owner.status = yuzu::agent::bounded_cause(names_status);
                    name_failed = true;
                } else if (found->second < names.names.size() &&
                           names.names[found->second].name) {
                    owner = {*names.names[found->second].name, "ok"};
                } else {
                    const AccountNameCause why = found->second < names.names.size()
                                                     ? names.names[found->second].name.error()
                                                     : AccountNameCause::not_attempted;
                    owner.status = yuzu::shared::account_name_cause_token(why);
                    name_failed = why != AccountNameCause::not_found;
                }
            }
        }
        if (owner.status == "ok")
            subject.owner_name = owner.name;

        const FilterVerdict verdict = matches(filters, subject, rule, equal);
        if (verdict == FilterVerdict::no)
            continue;
        if (name_failed) {
            ++summary.names_unread;
            if (names_status != BoundedStatus::Completed)
                names_call_failed = true;
            else if (owner.status != "not_attempted")
                names_unread = true;
            else if (!past_cap && names.cut_time_budget)
                names_cut = true;
            else
                names_capped = true;
        }
        if (verdict == FilterVerdict::unevaluated) {
            ++summary.filter_unevaluated;
            continue;
        }
        ++summary.rows_matched;
        summary.unidentified += detail::is_unidentified(row) ? 1 : 0;
        const unsigned row_causes = detail::field_causes_of(row);
        field_causes |= row_causes;
        summary.refused +=
            (row_causes & detail::cause_bit(yuzu::shared::FieldCause::permission_denied)) != 0 ? 1 : 0;
        if (budget.refused)
            continue;
        std::string text = detail_process_row(row, owner, now_unix_ms, rule);
        if (budget.charge(text.size() + 1))
            out.rows.push_back(std::move(text));
    }

    namespace cause = detail_cause;
    if (listing.truncated)
        causes.add_failure(cause::kRowCap);
    if (listing.cut_time_budget)
        causes.add_failure(cause::kTimeBudget);
    if (listing.torn != 0) // a listed pid has no row
        causes.add_failure(cause::kTorn);
    if (budget.refused)
        causes.add_failure(cause::kByteBudget);
    if (summary.filter_unevaluated != 0)
        causes.add_failure(cause::kFilterUnevaluated);
    // A field the OS has a source for and did not give, by the token its cell holds. `unsupported`
    // has no source and `exited` went with its process: neither is a gap.
    using yuzu::shared::FieldCause;
    for (const FieldCause one :
         {FieldCause::permission_denied, FieldCause::resource_exhausted, FieldCause::oversized,
          FieldCause::budget_exhausted, FieldCause::unreadable})
        if ((field_causes & detail::cause_bit(one)) != 0)
            causes.add_failure(field_cause_token(one));
    if (summary.unidentified != 0)
        causes.add_failure(cause::kUnidentified);
    if (names_capped)
        causes.add_failure(cause::kNamesCapped);
    if (names_cut)
        causes.add_failure(cause::kNamesTimeBudget);
    if (names_unread)
        causes.add_failure(cause::kNamesUnread);
    // Last, so a provenance that ends in a bounded cause stays recognisable as one.
    if (names_call_failed)
        causes.add_failure(std::string{cause::kNamesCall} +
                           std::string{yuzu::agent::bounded_cause(names_status)});

    summary.rows_read = listing.rows.size();
    summary.rows_written = out.rows.size();
    summary.exited = listing.exited;
    summary.torn = listing.torn;
    if (causes.any_failure()) {
        summary.verdict = "partial";
        summary.causes = causes.reason();
        out.provenance = "processes:detail:" + summary.causes;
    }
    out.rows.push_back(detail_summary_row(summary));
    return out;
}

} // namespace yuzu::processes
