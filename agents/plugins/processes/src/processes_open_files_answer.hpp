/**
 * processes_open_files_answer.hpp -- what the processes plugin's `open_files` action decides from
 * what its two bounded reads returned: the descriptor listing and the hash of a file behind one
 * descriptor. Pure: no OS call and no clock, unit-tested on every OS.
 *
 * One action budget covers the listing, the Windows volume-names read and every hash. A hash has no
 * deadline of the plugin's own: it asks for the largest file the time left covers by agent-core's
 * rule (descriptor_hash_bytes_within) and passes the deadline that rule gives that limit
 * (descriptor_hash_deadline), so every call keeps the margin the core's constants carry (ADR-3008
 * D6). With no more than the base deadline left no hash starts.
 */
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <constraint_accumulator.hpp>
#include <helper_budget.hpp> // HelperBudget, hash_unavailable
#include <open_descriptors_hash.hpp>
#include <open_descriptors_model.hpp>
#include <row_byte_budget.hpp>

#include <yuzu/agent/bounded_status.hpp>
#include <yuzu/agent/open_descriptor_hash.hpp>

#include "processes_detail_rows.hpp" // kSummaryReserveBytes
#include "processes_filters.hpp"
#include "processes_open_files_rows.hpp"

namespace yuzu::processes {

/// The `sha256` cell of one file row, and whether the time left rather than the file decided it.
struct DescriptorHash {
    std::string field;       ///< the digest, or `hash_unavailable:<cause>`
    bool budget_cut{false};  ///< skipped for want of helper or time, or over the limit the time left set
};

/// Hashes one descriptor inside the helper budget and the core's deadline rule. `call(max_bytes,
/// deadline)` makes the bounded call and answers its DescriptorHashRead; `remaining` is the action
/// time left. With the helper cap spent, or no more than the base deadline left, nothing is called
/// and the row reads `hash_unavailable:skipped`. A call that did not complete is counted against
/// the cap. A file over a limit below the byte ceiling is `too_large` through the time left, not
/// through the file's own size, and is a budget cut.
template <typename Call>
[[nodiscard]] DescriptorHash hash_descriptor_within(yuzu::shared::HelperBudget& budget,
                                                    std::chrono::milliseconds remaining,
                                                    const Call& call) {
    const std::uint64_t limit = yuzu::agent::descriptor_hash_bytes_within(remaining);
    if (limit == 0 || !budget.may_start())
        return {yuzu::shared::kHashUnavailableSkipped, true};
    const yuzu::agent::DescriptorHashRead read =
        call(limit, yuzu::agent::descriptor_hash_deadline(limit));
    const bool completed = read.status == yuzu::agent::BoundedStatus::Completed;
    budget.note(completed ? yuzu::shared::BoundedCallStatus::Completed
                          : yuzu::shared::BoundedCallStatus::TimedOut);
    DescriptorHash out;
    out.field = yuzu::agent::descriptor_hash_field(read);
    out.budget_cut = completed && read.outcome == yuzu::shared::DescriptorHashOutcome::too_large &&
                     limit < yuzu::agent::kDescriptorHashByteCeiling;
    return out;
}

/// What an open_files answer may hold: the detail answer's 8 MiB. The summary's reserve comes off
/// it in build_open_files_answer.
inline constexpr std::size_t kOpenFilesMaxBytes = 8u * 1024u * 1024u;

/// The rows to write, the summary row last. An empty provenance is a complete answer.
struct OpenFilesAnswer {
    std::vector<std::string> rows;
    std::string provenance;
};

namespace open_files_detail {

constexpr std::string_view kDeviceFormPrefix = "\\Device\\";

/// A hash field of a file that holds no file content to hash: the object is no file, so a digest
/// is not a gap in the answer.
[[nodiscard]] inline bool is_no_file(std::string_view field) {
    return field == "hash_unavailable:not_regular" || field == "hash_unavailable:memfd";
}

/// Whether the field is a marker (a digest has none).
[[nodiscard]] inline bool is_marker(std::string_view field) {
    return field.starts_with(yuzu::shared::kHashUnavailablePrefix);
}

/// The rows that name a file whose content a digest is of.
[[nodiscard]] constexpr bool is_hashed_kind(yuzu::shared::DescriptorKind kind) {
    return kind == yuzu::shared::DescriptorKind::file || kind == yuzu::shared::DescriptorKind::mapped;
}

} // namespace open_files_detail

/// The answer of `open_files` from what the listing returned. `display(name)` answers the DosPath
/// a name is shown as (the identity on a host that has no device paths); `hash(process,
/// descriptor)` answers the DescriptorHash of a `file` or `mapped` row and is called only for a row that passed
/// the `pid`, `kind` and `path` filters. `volume_map_complete` says whether a Windows path left in
/// device form is a path no volume names.
///
/// The `sha256` filter regards regular files only: a row that is neither `file` nor `mapped`, a
/// pid-only endpoint row, and a row the hash answered `not_regular` or `memfd` for, are a definite
/// no; a `file` or `mapped` row whose digest could not be obtained is unevaluated. A `path` filter on a name that was
/// not read is unevaluated, and on a path left in device form under an incomplete volume map it is
/// unevaluated unless the path holds the text. A name on the network redirector is also judged in
/// its `\\server\share` spelling, and one with no such spelling is never a no.
template <typename Display, typename Hash>
[[nodiscard]] OpenFilesAnswer
build_open_files_answer(yuzu::agent::BoundedStatus listing_status,
                        const yuzu::shared::OpenDescriptorList& list, const Filters& filters,
                        bool volume_map_complete, const Display& display, const Hash& hash,
                        std::size_t max_bytes) {
    using yuzu::agent::BoundedStatus;
    using yuzu::shared::EndpointState;
    namespace cause = open_files_cause;
    OpenFilesAnswer out;
    OpenFilesSummary summary;
    yuzu::shared::ConstraintAccumulator causes;

    if (listing_status != BoundedStatus::Completed ||
        list.outcome == yuzu::shared::ListOutcome::failed) {
        std::string why{listing_status != BoundedStatus::Completed
                            ? yuzu::agent::bounded_cause(listing_status)
                            : list.list_error != 0 ? "os_error_" + std::to_string(list.list_error)
                                                   : std::string{"empty"}};
        summary.verdict = "not_listed";
        summary.causes = std::string{cause::kNotListed} + why;
        out.rows.push_back(open_files_summary_row(summary));
        out.provenance = "processes:open_files:" + summary.causes;
        return out;
    }

    bool hash_gap = false, hash_budget_cut = false, map_unevaluated = false;
    yuzu::shared::RowByteBudget budget;
    budget.max_bytes = max_bytes > kSummaryReserveBytes ? max_bytes - kSummaryReserveBytes : 0;
    // A row past the cap is not written. The first one refused was hashed before it was charged,
    // since its size depends on its sha256 cell and a sha256 filter needs the digest; once it is
    // refused no later row is written and no later file is hashed: byte_budget names the cut.
    const auto write = [&](std::string text) {
        if (budget.charge(text.size() + 1))
            out.rows.push_back(std::move(text));
    };
    for (const yuzu::shared::ProcessDescriptors& p : list.processes) {
        if (filters.pid && p.pid != *filters.pid)
            continue;
        if (const auto why = process_outcome_cause(p.outcome); !why.empty())
            causes.add_failure(why);
        if (!yuzu::shared::outcome_has_rows(p.outcome)) {
            ++summary.processes_unread;
            continue;
        }
        ++summary.processes;
        summary.descriptors_unread += p.vanished + p.unlisted; // a refused query or a stall keeps its row
        if (p.vanished != 0)
            causes.add_failure(cause::kDescriptorsVanished);
        if (p.refused != 0)
            causes.add_failure(cause::kDescriptorsRefused);
        if (p.stalled != 0)
            causes.add_failure(cause::kHandlesStalled);

        for (const yuzu::shared::OpenDescriptor& d : p.rows) {
            ++summary.descriptors;
            const std::string_view kind = descriptor_kind_token(d.kind);
            if (filters.kind && *filters.kind != kind)
                continue;
            // The name, and the path filter's verdict on it: the OS text or the text the row shows.
            DosPath shown;
            if (d.name)
                shown = display(*d.name);
            FilterVerdict verdict = FilterVerdict::yes;
            bool by_map = false;
            if (filters.path) {
                if (!d.name) {
                    verdict = FilterVerdict::unevaluated;
                } else {
                    const auto holds = [&](std::string_view text) {
                        return detail::contains(text, *filters.path) == FilterVerdict::yes ||
                               detail::contains(std::string_view{yuzu::shared::row_field_text(text)},
                                                *filters.path) == FilterVerdict::yes;
                    };
                    // A file on a share also answers to its `\\server\share` spelling.
                    const auto unc = unc_spelling(shown.text);
                    if (holds(shown.text) || (unc && holds(*unc))) {
                        verdict = FilterVerdict::yes;
                    } else if (!shown.mapped && !volume_map_complete &&
                               starts_with_ascii_nocase(shown.text,
                                                        open_files_detail::kDeviceFormPrefix)) {
                        verdict = FilterVerdict::unevaluated;
                        by_map = true;
                    } else if (!unc && starts_with_ascii_nocase(shown.text, kMupPrefix)) {
                        verdict = FilterVerdict::unevaluated; // no server spelling to judge
                    } else {
                        verdict = FilterVerdict::no;
                    }
                }
            }
            if (verdict == FilterVerdict::no)
                continue;
            if (budget.refused) {
                // Nothing is hashed or written after the cut; a row the path could not judge is
                // still counted.
                if (verdict == FilterVerdict::unevaluated && !filters.sha256) {
                    ++summary.filter_unevaluated;
                    map_unevaluated = map_unevaluated || by_map;
                }
                continue;
            }
            std::string sha256;
            // A row whose path could not be judged is never written: it is counted as unevaluated. Without a
            // sha256 filter it is not hashed, so no hash budget is spent on it; with one, the digest can still
            // rule it out.
            const bool dropped_unhashed = verdict == FilterVerdict::unevaluated && !filters.sha256;
            if (open_files_detail::is_hashed_kind(d.kind) && !dropped_unhashed) {
                const DescriptorHash hashed = hash(p, d);
                sha256 = hashed.field;
                if (open_files_detail::is_marker(sha256) && !open_files_detail::is_no_file(sha256)) {
                    ++summary.hash_unavailable;
                    // The time or helpers left decided it, or the file did.
                    (hashed.budget_cut ? hash_budget_cut : hash_gap) = true;
                }
            }
            if (filters.sha256) {
                FilterVerdict one;
                if (!open_files_detail::is_hashed_kind(d.kind) || open_files_detail::is_no_file(sha256))
                    one = FilterVerdict::no;
                else if (open_files_detail::is_marker(sha256))
                    one = FilterVerdict::unevaluated;
                else
                    one = detail::verdict_of(ascii_lower(sha256) == *filters.sha256);
                if (one == FilterVerdict::no)
                    continue;
                verdict = std::max(verdict, one);
            }
            if (verdict == FilterVerdict::unevaluated) {
                ++summary.filter_unevaluated;
                map_unevaluated = map_unevaluated || by_map;
                continue;
            }
            const yuzu::shared::SocketEndpoint* endpoint =
                d.endpoint_state == EndpointState::joined && d.endpoint_index < list.endpoints.size()
                    ? &list.endpoints[d.endpoint_index]
                    : nullptr;
            yuzu::shared::Field<std::string> name = d.name;
            if (d.name)
                name = shown.text;
            write(format_descriptor_row(p.pid, d, name, sha256, endpoint));
        }

        // Endpoints the OS ties to the process and not to one handle: no name, no file, no digest.
        for (const std::uint32_t index : p.pid_endpoints) {
            ++summary.descriptors;
            if ((filters.kind && *filters.kind != "socket") || filters.path || filters.sha256 ||
                index >= list.endpoints.size() || budget.refused)
                continue;
            write(format_endpoint_row(p.pid, list.endpoints[index]));
        }
    }

    if (const auto why = list_outcome_cause(list.outcome); !why.empty())
        causes.add_failure(why);
    if (list.not_read != 0) {
        summary.processes_unread += list.not_read;
        causes.add_failure(cause::kProcessesNotRead);
    }
    if (!list.endpoint_tables_complete)
        causes.add_failure(cause::kEndpointTables);
    if (budget.refused)
        causes.add_failure(cause::kByteBudget);
    if (hash_gap)
        causes.add_failure(cause::kHashUnavailable);
    if (hash_budget_cut)
        causes.add_failure(cause::kHashBudget);
    if (summary.filter_unevaluated != 0)
        causes.add_failure(cause::kFilterUnevaluated);
    if (map_unevaluated)
        causes.add_failure(cause::kVolumeNames);

    if (causes.any_failure()) {
        summary.verdict = "partial";
        summary.causes = causes.reason();
        out.provenance = "processes:open_files:" + summary.causes;
    }
    out.rows.push_back(open_files_summary_row(summary));
    return out;
}

} // namespace yuzu::processes
