/**
 * processes_detail_rows.hpp -- the rows of the processes plugin's `detail` action: one schema for
 * both row kinds and the text of every cell. Pure: no OS call and no clock, unit-tested on every OS.
 *
 * A `process` row leaves the summary columns empty and the one closing `summary` row leaves the
 * process columns empty. A numeric or closed column with no value carries its cause token
 * (field_cause_token), which no value of that column can spell. `name` and `owner_name` are free
 * text, so they carry no token: an owner with no name has an empty owner_name and the reason in
 * owner_name_status.
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include <process_detail.hpp>
#include <row_field.hpp>

#include "processes_filters.hpp" // NameRule

namespace yuzu::processes {

/// The wire fields of both row kinds, in order. The instruction definition's columns are pinned to
/// this array.
inline constexpr std::array<std::string_view, 35> kDetailColumns{
    "row_kind",
    "pid",
    "ppid",
    "name",
    "owner_id",
    "owner_name",
    "owner_name_status",
    "real_uid",
    "start_unix_ms",
    "age_seconds",
    "state",
    "cpu_time_100ns",
    "resident_bytes",
    "private_bytes",
    "threads",
    "handles",
    "io_read_bytes",
    "io_write_bytes",
    "session_id",
    "controlling_tty",
    "integrity_rid",
    "elevated",
    "arch",
    "start_token",
    "list_verdict",
    "list_causes",
    "rows_read",
    "rows_matched",
    "rows_written",
    "exited",
    "torn",
    "refused",
    "unidentified",
    "names_unread",
    "filter_unevaluated",
};

/// `row_kind` and the columns a process row fills; the columns from here on are the summary row's.
inline constexpr std::size_t kProcessColumns = 24;
static_assert(kDetailColumns[kProcessColumns] == "list_verdict");

[[nodiscard]] constexpr std::string_view
field_cause_token(yuzu::shared::FieldCause cause) noexcept {
    using enum yuzu::shared::FieldCause;
    switch (cause) {
    case unsupported:
        return "unsupported";
    case permission_denied:
        return "permission_denied";
    case resource_exhausted:
        return "resource_exhausted";
    case exited:
        return "exited";
    case oversized:
        return "oversized";
    case budget_exhausted:
        return "budget_exhausted";
    case unreadable:
        return "unreadable";
    }
    return "unreadable";
}

[[nodiscard]] constexpr std::string_view state_token(yuzu::shared::ProcState state) noexcept {
    using enum yuzu::shared::ProcState;
    switch (state) {
    case running:
        return "running";
    case sleeping:
        return "sleeping";
    case uninterruptible:
        return "uninterruptible";
    case idle:
        return "idle";
    case stopped:
        return "stopped";
    case traced:
        return "traced";
    case zombie:
        return "zombie";
    case dead:
        return "dead";
    case unknown:
        return "unknown";
    }
    return "unknown";
}

[[nodiscard]] constexpr std::string_view arch_token(yuzu::shared::ProcArch arch) noexcept {
    using enum yuzu::shared::ProcArch;
    switch (arch) {
    case x86:
        return "x86";
    case x64:
        return "x64";
    case arm:
        return "arm";
    case arm64:
        return "arm64";
    case unknown:
        return "unknown";
    }
    return "unknown";
}

/// What the owner columns say about a row's owner name.
struct OwnerName {
    std::string name;                         ///< empty unless `status` is ok
    std::string_view status{"not_attempted"}; ///< ok, an AccountNameCause token or a bounded cause
};

/// A row's owner id: the effective uid, or on Windows the SID of the process token's user.
[[nodiscard]] inline yuzu::shared::Field<std::string>
owner_id_of(const yuzu::shared::ProcessDetail& row, NameRule rule = kHostNameRule) {
    if (rule == NameRule::windows)
        return row.owner_sid;
    if (!row.effective_uid)
        return std::unexpected(row.effective_uid.error());
    return std::to_string(*row.effective_uid);
}

/// Whole seconds from a start time to `now`; 0 for a start later than `now` (the clock stepped).
[[nodiscard]] constexpr std::uint64_t age_seconds_of(std::int64_t start_unix_ms,
                                                     std::int64_t now_unix_ms) noexcept {
    if (now_unix_ms <= start_unix_ms)
        return 0;
    return (static_cast<std::uint64_t>(now_unix_ms) - static_cast<std::uint64_t>(start_unix_ms)) /
           1000;
}

[[nodiscard]] inline std::string detail_process_row(const yuzu::shared::ProcessDetail& row,
                                                    const OwnerName& owner,
                                                    std::int64_t now_unix_ms,
                                                    NameRule rule = kHostNameRule) {
    std::string out{"process"};
    const auto text = [&out](std::string_view value) {
        out += '|';
        out += yuzu::shared::row_field(value);
    };
    const auto number = [&text](const auto& field) {
        if (field)
            text(std::to_string(*field));
        else
            text(field_cause_token(field.error()));
    };
    text(std::to_string(row.pid));
    number(row.ppid);
    text(row.name);
    const yuzu::shared::Field<std::string> id = owner_id_of(row, rule);
    text(id ? std::string_view{*id} : field_cause_token(id.error()));
    text(owner.name);
    text(owner.status);
    number(row.real_uid);
    number(row.start_unix_ms);
    if (row.start_unix_ms)
        text(std::to_string(age_seconds_of(*row.start_unix_ms, now_unix_ms)));
    else
        text(field_cause_token(row.start_unix_ms.error()));
    text(row.state ? state_token(*row.state) : field_cause_token(row.state.error()));
    number(row.cpu_time_100ns);
    number(row.resident_bytes);
    number(row.private_bytes);
    number(row.threads);
    number(row.handles);
    number(row.io_read_bytes);
    number(row.io_write_bytes);
    number(row.session_id);
    number(row.controlling_tty);
    number(row.integrity_rid);
    text(row.elevated ? std::string_view{*row.elevated ? "true" : "false"}
                      : field_cause_token(row.elevated.error()));
    text(row.arch ? arch_token(*row.arch) : field_cause_token(row.arch.error()));
    number(row.start_token);
    out.append(kDetailColumns.size() - kProcessColumns, '|');
    return out;
}

[[nodiscard]] constexpr std::string_view list_fault_token(yuzu::shared::ListFault fault) noexcept {
    using enum yuzu::shared::ListFault;
    switch (fault) {
    case none:
        return "not_listed";
    case os_error:
        return "os_error";
    case empty:
        return "empty";
    case malformed:
        return "malformed";
    case over_ceiling:
        return "over_ceiling";
    case exception:
        return "exception";
    }
    return "exception";
}

/// The tokens `list_causes` carries besides a list_fault_token and a read's bounded cause.
namespace detail_cause {
inline constexpr std::string_view kRowCap = "row_cap";
inline constexpr std::string_view kTimeBudget = "cut_time_budget";
inline constexpr std::string_view kTorn = "torn";
inline constexpr std::string_view kByteBudget = "byte_budget";
inline constexpr std::string_view kFilterUnevaluated = "filter_unevaluated";
inline constexpr std::string_view kRefused = "permission_denied";
inline constexpr std::string_view kUnidentified = "unidentified";
inline constexpr std::string_view kNamesCapped = "owner_names_capped";
inline constexpr std::string_view kNamesTimeBudget = "owner_names_cut_time_budget";
inline constexpr std::string_view kNamesUnread = "owner_names_unread";
inline constexpr std::string_view kNamesCall = "owner_names:"; ///< then the read's bounded cause
} // namespace detail_cause

/// The closing row of a `detail` answer. The counts are of processes.
struct DetailSummary {
    std::string_view verdict{"complete"}; ///< complete, partial or not_listed
    std::string causes;                   ///< comma-joined closed tokens; empty when complete
    std::size_t rows_read{0}, rows_matched{0}, rows_written{0}, exited{0}, torn{0}, refused{0},
        unidentified{0}, names_unread{0}, filter_unevaluated{0};
};

/// Bytes held back from an answer's budget for its summary row and the row's newline. The longest
/// summary row there is fits (pinned by a test).
inline constexpr std::size_t kSummaryReserveBytes = 1024;

[[nodiscard]] inline std::string detail_summary_row(const DetailSummary& summary) {
    std::string out{"summary"};
    out.append(kProcessColumns - 1, '|');
    const auto text = [&out](std::string_view value) {
        out += '|';
        out += yuzu::shared::row_field(value);
    };
    text(summary.verdict);
    text(summary.causes);
    for (const std::size_t count :
         {summary.rows_read, summary.rows_matched, summary.rows_written, summary.exited,
          summary.torn, summary.refused, summary.unidentified, summary.names_unread,
          summary.filter_unevaluated})
        text(std::to_string(count));
    return out;
}

} // namespace yuzu::processes
