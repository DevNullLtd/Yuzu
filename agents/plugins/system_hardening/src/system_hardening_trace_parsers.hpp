/**
 * system_hardening_trace_parsers.hpp -- the PURE layer for the `trace_sessions` action: the closed
 * session-name allowlist, the privacy filter, the row grammar and the status decision. No OS call,
 * no <windows.h>: the Windows leg hands this layer the plain data agent-core's bounded read
 * returned (yuzu/agent/win_etw_sessions.hpp), and the unit suite feeds it fixtures on every OS.
 *
 * ROW GRAMMAR -- nine string fields on every row:
 *   row_kind|name|logger_mode|events_lost|rt_buffers_lost|buffers|other_sessions|slots_used|slots_max
 *   session      fields 1-5 filled, 6-8 `-`: one per LISTED session, in OS order
 *   summary      fields 6-8 filled, 1-5 `-`: exactly one; all dashes when no read happened
 *   unsupported  every field `-` (an OS with no ETW)
 *   constrained  every field `-` (an internal error)
 * `name` is not `-` on a `session` row and nowhere else.
 *
 * PRIVACY: a session name is other software's identifier. listed_name() is the only way a name
 * reaches a row: it returns the TABLE's spelling for a Windows built-in (ASCII case-insensitive
 * whole-string match) or `<Yuzu prefix><digits>` for Echo's own sessions, else nothing. An output
 * name is therefore built only from table text and digits, never copied from OS bytes. Every other
 * session is counted in `other_sessions`; nothing about it is reported.
 *
 * STATUS: OK/FULL needs a completed, successful, untruncated read by LocalSystem or an elevated
 * administrator (EtwSessionsRead::caller_unrestricted; see win_etw_sessions.hpp for what was
 * measured). A successful read by any other token is CONSTRAINED/PARTIAL
 * `trace_sessions:restricted_view`: the sessions listed are true of what that account may query,
 * `other_sessions` is a lower bound, and `slots_used` is `-` because the kernel's count is only
 * that account's view, not the host's slot use. A silent empty answer (return code 0, no sessions)
 * takes the same path: the OS refused nothing.
 *   trace_sessions:access_denied     QueryAllTracesW answered ERROR_ACCESS_DENIED (PERMISSION_DENIED)
 *   trace_sessions:session_array_full  more sessions than the array held (never retried)
 *   trace_sessions:restricted_view   a successful read by a token that is not unrestricted
 *   trace_sessions:win32_<n>         any other Win32 error
 *   trace_sessions:<cause>           the read did not complete: deadline_exceeded,
 *                                    call_in_progress, abandoned_call_pending
 *   slots_max:win32_<n>              the logger-limit query failed, or answered a zero limit (n is
 *                                    then 0); slots_max is `-`
 * The restricted_view token is added only to a read that returned data; a stronger cause stands
 * alone.
 */
#pragma once

#include "system_hardening_parsers.hpp"
#include "system_hardening_win_parsers.hpp"

#include <yuzu/agent/win_etw_sessions.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::system_hardening::trace {

/// Windows built-in session names, in the spelling the OS reports. `Eventlog-Security` (lower-case
/// l) is what the reference host returns for that session; the other three present names matched
/// the documented spelling there. NT Kernel Logger and GlobalLogger were not running on the
/// reference host and keep Microsoft's documented spelling (unmeasured).
inline constexpr std::array<std::string_view, 7> kBuiltinSessions{
    "NT Kernel Logger",
    "Circular Kernel Context Logger",
    "EventLog-Application",
    "EventLog-System",
    "Eventlog-Security",
    "DiagLog",
    "GlobalLogger",
};

/// Echo's own session names, `<prefix><pid>` (echo_proc_etw.cpp, echo_module_etw.cpp,
/// echo_registry_source.cpp).
inline constexpr std::array<std::string_view, 3> kYuzuSessionPrefixes{
    "YuzuEchoProcEtw-",
    "YuzuEchoModuleEtw-",
    "YuzuEchoRegistryEtw-",
};

/// ERROR_MORE_DATA; system_hardening_win.cpp static_asserts it against winerror.h.
inline constexpr std::uint32_t kErrorMoreData = 234;

inline constexpr std::string_view kUnsupportedRow = "unsupported|-|-|-|-|-|-|-|-";
inline constexpr std::string_view kInternalErrorRow = "constrained|-|-|-|-|-|-|-|-";

namespace detail {

[[nodiscard]] inline bool ascii_iequal(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        auto lower = [](char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; };
        if (lower(a[i]) != lower(b[i]))
            return false;
    }
    return true;
}

} // namespace detail

/// The name a session may be reported under, or nothing. A built-in returns the table's spelling;
/// a Yuzu session is its prefix followed by 1 to 10 ASCII digits and nothing else (case-sensitive).
[[nodiscard]] inline std::optional<std::string> listed_name(std::string_view name) {
    for (const auto b : kBuiltinSessions)
        if (detail::ascii_iequal(name, b))
            return std::string{b};
    for (const auto prefix : kYuzuSessionPrefixes) {
        if (!name.starts_with(prefix))
            continue;
        const auto digits = name.substr(prefix.size());
        if (digits.empty() || digits.size() > 10 ||
            !std::all_of(digits.begin(), digits.end(), [](char c) { return c >= '0' && c <= '9'; }))
            return std::nullopt;
        return std::string{name};
    }
    return std::nullopt;
}

struct TraceReport {
    std::vector<std::string> rows;
    PostureStatus status;
};

namespace detail {

[[nodiscard]] inline std::string join_row(std::initializer_list<std::string_view> fields) {
    std::string out;
    for (const auto f : fields) {
        if (!out.empty())
            out += '|';
        out += f;
    }
    return out;
}

} // namespace detail

/// The rows and CC-07 status for one read. Pure: every outcome of the bounded read, including an
/// unanswered one, becomes a row set and a status here.
[[nodiscard]] inline TraceReport build_trace_report(const yuzu::agent::win::EtwSessionsRead& read) {
    namespace mit = yuzu::system_hardening::mitigation;
    constexpr std::string_view kDashedSummary = "summary|-|-|-|-|-|-|-|-";
    yuzu::shared::ConstraintAccumulator acc;
    bool denied = false;

    // A read that returned no data: one dashed summary row, the one cause as its token.
    auto no_data = [&](std::string token) {
        acc.add_failure(token);
        return TraceReport{{std::string{kDashedSummary}}, select_status(acc, denied)};
    };
    if (read.status != yuzu::agent::BoundedStatus::Completed)
        return no_data("trace_sessions:" + std::string{yuzu::agent::bounded_cause(read.status)});
    if (read.win_error == mit::kErrorAccessDenied) {
        denied = true;
        return no_data("trace_sessions:access_denied");
    }
    if (read.win_error != 0 && read.win_error != kErrorMoreData)
        return no_data("trace_sessions:win32_" + std::to_string(read.win_error));

    TraceReport report;
    for (const auto& s : read.sessions) {
        const auto name = listed_name(s.name);
        if (!name)
            continue;
        const auto mode = mit::detail::hex_of(s.logger_mode, 8);
        const auto lost = std::to_string(s.events_lost);
        const auto rt_lost = std::to_string(s.rt_buffers_lost);
        const auto buffers = std::to_string(s.buffers);
        report.rows.push_back(
            detail::join_row({"session", *name, mode, lost, rt_lost, buffers, "-", "-", "-"}));
    }
    const std::size_t listed = report.rows.size();
    const auto other = std::to_string(read.sessions.size() - listed);
    const bool limit_known = read.max_loggers_error == 0 && read.max_loggers != 0;
    const std::string used = read.caller_unrestricted
                                 ? std::to_string((std::max)(static_cast<std::size_t>(read.session_count),
                                                             read.sessions.size()))
                                 : "-";
    const std::string max = limit_known ? std::to_string(read.max_loggers) : "-";
    report.rows.push_back(detail::join_row({"summary", "-", "-", "-", "-", "-", other, used, max}));

    if (read.win_error == kErrorMoreData)
        acc.add_failure("trace_sessions:session_array_full");
    if (!limit_known)
        acc.add_failure("slots_max:win32_" + std::to_string(read.max_loggers_error));
    if (!read.caller_unrestricted)
        acc.add_failure("trace_sessions:restricted_view");
    report.status = select_status(acc, false);
    return report;
}

} // namespace yuzu::system_hardening::trace
