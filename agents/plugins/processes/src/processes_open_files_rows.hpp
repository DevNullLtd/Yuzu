/**
 * processes_open_files_rows.hpp -- the rows of the processes plugin's `open_files` action: one
 * schema for both row kinds and the text of every cell. Pure: no OS call and no clock, unit-tested
 * on every OS.
 *
 * A `descriptor` row leaves the summary columns empty and the one closing `summary` row leaves the
 * descriptor columns empty. A closed column with no value carries a token no value of that column
 * can spell; a path that was not read carries the cause token of the field (field_cause_token),
 * since a path is the OS's text and never a bare word. Names are the target's own text and are
 * written through row_field, so a pipe, CR or LF in one cannot add a column or a row.
 *
 * A row of a socket Windows could not tie to one handle (`endpoint_state` pid_only) is one row per
 * endpoint the process owns, with no descriptor number.
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include <open_descriptors_model.hpp>
#include <row_field.hpp>

#include "processes_detail_rows.hpp" // field_cause_token

namespace yuzu::processes {

/// The wire fields of both row kinds, in order. The instruction definition's columns are pinned to
/// this array.
inline constexpr std::array<std::string_view, 22> kOpenFilesColumns{
    "row_kind",
    "pid",
    "descriptor",
    "kind",
    "path",
    "link_state",
    "sha256",
    "endpoint_state",
    "proto",
    "local_addr",
    "local_port",
    "remote_addr",
    "remote_port",
    "tcp_state",
    "verdict",
    "list_causes",
    "processes",
    "processes_unread",
    "descriptors",
    "descriptors_unread",
    "hash_unavailable",
    "filter_unevaluated",
};

/// `row_kind` and the columns a descriptor row fills; the columns from here on are the summary
/// row's.
inline constexpr std::size_t kOpenFilesDescriptorColumns = 14;
static_assert(kOpenFilesColumns[kOpenFilesDescriptorColumns] == "verdict");

[[nodiscard]] constexpr std::string_view
descriptor_kind_token(yuzu::shared::DescriptorKind kind) noexcept {
    using enum yuzu::shared::DescriptorKind;
    switch (kind) {
    case file:
        return "file";
    case directory:
        return "directory";
    case pipe:
        return "pipe";
    case socket:
        return "socket";
    case device:
        return "device";
    case other:
        return "other";
    }
    return "other";
}

[[nodiscard]] constexpr std::string_view link_state_token(yuzu::shared::LinkState state) noexcept {
    using enum yuzu::shared::LinkState;
    switch (state) {
    case linked:
        return "linked";
    case unlinked:
        return "unlinked";
    case unknown:
        return "unknown";
    }
    return "unknown";
}

[[nodiscard]] constexpr std::string_view
endpoint_state_token(yuzu::shared::EndpointState state) noexcept {
    using enum yuzu::shared::EndpointState;
    switch (state) {
    case none:
        return "none";
    case joined:
        return "joined";
    case not_ip:
        return "not_ip";
    case not_in_tables:
        return "not_in_tables";
    case unavailable:
        return "unavailable";
    case pid_only:
        return "pid_only";
    }
    return "unavailable";
}

namespace open_files_detail {

/// Appends `|` and one escaped cell.
inline void cell(std::string& out, std::string_view value) {
    out += '|';
    out += yuzu::shared::row_field(value);
}

/// The six endpoint cells: empty when the descriptor has none.
inline void endpoint_cells(std::string& out, const yuzu::shared::SocketEndpoint* endpoint) {
    if (!endpoint) {
        out.append(6, '|');
        return;
    }
    cell(out, endpoint->proto);
    cell(out, endpoint->local_addr);
    cell(out, std::to_string(endpoint->local_port));
    cell(out, endpoint->remote_addr);
    cell(out, std::to_string(endpoint->remote_port));
    cell(out, endpoint->state);
}

} // namespace open_files_detail

/// One open descriptor. `name` is its path as shown (the caller maps a Windows device path to its
/// drive letter first); a name that was not read shows its cause token. `sha256` is the digest or
/// the hash_unavailable marker of a file row, and empty for a row that was not hashed. `endpoint`
/// is the joined endpoint of a socket, else null.
[[nodiscard]] inline std::string
format_descriptor_row(std::uint32_t pid, const yuzu::shared::OpenDescriptor& descriptor,
                      const yuzu::shared::Field<std::string>& name, std::string_view sha256,
                      const yuzu::shared::SocketEndpoint* endpoint) {
    using namespace open_files_detail;
    std::string out{"descriptor"};
    cell(out, std::to_string(pid));
    cell(out, std::to_string(descriptor.number));
    cell(out, descriptor_kind_token(descriptor.kind));
    cell(out, name ? std::string_view{*name} : field_cause_token(name.error()));
    cell(out, link_state_token(descriptor.link_state));
    cell(out, sha256);
    cell(out, endpoint_state_token(descriptor.endpoint_state));
    endpoint_cells(out, endpoint);
    out.append(kOpenFilesColumns.size() - kOpenFilesDescriptorColumns, '|');
    return out;
}

/// One endpoint a process owns that no one handle is tied to (Windows): a socket row with no
/// descriptor number, name or link state.
[[nodiscard]] inline std::string
format_endpoint_row(std::uint32_t pid, const yuzu::shared::SocketEndpoint& endpoint) {
    using namespace open_files_detail;
    std::string out{"descriptor"};
    cell(out, std::to_string(pid));
    cell(out, "");
    cell(out, descriptor_kind_token(yuzu::shared::DescriptorKind::socket));
    cell(out, "");
    cell(out, "");
    cell(out, "");
    cell(out, endpoint_state_token(yuzu::shared::EndpointState::pid_only));
    endpoint_cells(out, &endpoint);
    out.append(kOpenFilesColumns.size() - kOpenFilesDescriptorColumns, '|');
    return out;
}

/// The tokens `list_causes` carries, joined by a comma. A listing that did not read is
/// `not_listed:<cause>` (the read's bounded cause, or a list fault).
namespace open_files_cause {
inline constexpr std::string_view kNotListed = "not_listed:";
inline constexpr std::string_view kListProcessCap = "list_process_cap";
inline constexpr std::string_view kListRowCap = "list_row_cap";
inline constexpr std::string_view kListTimeBudget = "list_time_budget";
inline constexpr std::string_view kProcessesNotRead = "processes_not_read";
inline constexpr std::string_view kDescriptorsVanished = "descriptors_vanished";
inline constexpr std::string_view kDescriptorsRefused = "descriptors_refused";
inline constexpr std::string_view kHandlesStalled = "handles_stalled";
inline constexpr std::string_view kEndpointTables = "endpoint_tables";
inline constexpr std::string_view kHashUnavailable = "hash_unavailable";
inline constexpr std::string_view kHashBudget = "hash_budget";
inline constexpr std::string_view kByteBudget = "byte_budget";
inline constexpr std::string_view kFilterUnevaluated = "filter_unevaluated";
inline constexpr std::string_view kVolumeNames = "volume_names";
} // namespace open_files_cause

/// The cause a process's outcome adds, empty for a complete one.
[[nodiscard]] constexpr std::string_view
process_outcome_cause(yuzu::shared::ProcessOutcome outcome) noexcept {
    using enum yuzu::shared::ProcessOutcome;
    switch (outcome) {
    case complete:
        return "";
    case partial_descriptor_cap:
        return "process_descriptor_cap";
    case partial_list_cap:
        return "process_row_cap";
    case partial_time_budget:
        return "process_time_budget";
    case partial_enumeration_error:
        return "process_enumeration_error";
    case partial_name_cap:
        return "process_name_cap";
    case refused:
        return "process_refused";
    case exited:
        return "process_exited";
    case changed_during_read:
        return "process_changed";
    case leader_exited:
        return "process_leader_exited";
    case unreadable:
        return "process_unreadable";
    }
    return "process_unreadable";
}

/// The cause a list's outcome adds, empty for a list that was read to its end. A failed list is
/// not_listed, and has no cause here.
[[nodiscard]] constexpr std::string_view
list_outcome_cause(yuzu::shared::ListOutcome outcome) noexcept {
    using enum yuzu::shared::ListOutcome;
    switch (outcome) {
    case listed:
    case failed:
        return "";
    case cut_process_cap:
        return open_files_cause::kListProcessCap;
    case cut_list_cap:
        return open_files_cause::kListRowCap;
    case cut_time_budget:
        return open_files_cause::kListTimeBudget;
    }
    return "";
}

/// The closing row of an `open_files` answer. `processes` and `descriptors` count what was read
/// (before the filters); the `_unread` counts are what the OS gave no row for.
struct OpenFilesSummary {
    std::string_view verdict{"complete"}; ///< complete, partial or not_listed
    std::string causes;                   ///< comma-joined closed tokens; empty when complete
    std::size_t processes{0}, processes_unread{0}, descriptors{0}, descriptors_unread{0},
        hash_unavailable{0}, filter_unevaluated{0};
};

[[nodiscard]] inline std::string open_files_summary_row(const OpenFilesSummary& summary) {
    using namespace open_files_detail;
    std::string out{"summary"};
    out.append(kOpenFilesDescriptorColumns - 1, '|');
    cell(out, summary.verdict);
    cell(out, summary.causes);
    for (const std::size_t count : {summary.processes, summary.processes_unread,
                                    summary.descriptors, summary.descriptors_unread,
                                    summary.hash_unavailable, summary.filter_unevaluated})
        cell(out, std::to_string(count));
    return out;
}

} // namespace yuzu::processes
