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

} // namespace yuzu::processes
