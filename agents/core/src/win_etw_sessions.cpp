// win_etw_sessions.cpp -- bounded read of the ETW trace sessions. See
// yuzu/agent/win_etw_sessions.hpp for why this lives in agent-core.

#include <yuzu/agent/win_etw_sessions.hpp>

#include "bounded_run.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <evntrace.h> // QueryAllTracesW, EnumerateTraceGuidsEx, EVENT_TRACE_PROPERTIES

#include <algorithm>
#include <cwchar>
#include <vector>

#include "win_str.hpp" // yuzu::win::from_wide (agents/shared)

#endif

namespace yuzu::agent::win {

namespace {

// Process-wide: one read in flight.
SingleFlightSlot& g_etw_slot = bounded_run::new_slot();

#ifdef _WIN32

constexpr ULONG kNameSlot = 1024; // wchar_t slots reserved for each logger name and log-file name
constexpr ULONG kFallbackEntries = 64; // the count every host accepts, when the limit is unknown

/// True when this thread's process token is LocalSystem or holds an enabled BUILTIN\Administrators
/// SID. Any failure answers false: an unproven identity is a restricted one. An unelevated
/// administrator's deny-only SID answers false here, correctly.
bool caller_is_unrestricted() {
    for (const WELL_KNOWN_SID_TYPE type : {WinLocalSystemSid, WinBuiltinAdministratorsSid}) {
        BYTE sid[SECURITY_MAX_SID_SIZE];
        DWORD size = sizeof(sid);
        BOOL member = FALSE;
        if (CreateWellKnownSid(type, nullptr, sid, &size) &&
            CheckTokenMembership(nullptr, sid, &member) && member)
            return true;
    }
    return false;
}

EtwSessionsRead read_raw() {
    EtwSessionsRead out;
    out.caller_unrestricted = caller_is_unrestricted();

    // The documented count ceiling is the host's own; a larger array answers
    // ERROR_INVALID_PARAMETER. Ask the kernel (one ULONG, not the provider map).
    ULONG limit = 0;
    ULONG limit_len = 0;
    out.max_loggers_error = static_cast<std::uint32_t>(
        ::EnumerateTraceGuidsEx(TraceMaxLoggersQuery, nullptr, 0, &limit, sizeof(limit), &limit_len));
    if (out.max_loggers_error == ERROR_SUCCESS)
        out.max_loggers = limit;
    const ULONG count = out.max_loggers_error == ERROR_SUCCESS && limit != 0
                            ? (std::min)(limit, static_cast<ULONG>(kMaxEtwSessions))
                            : kFallbackEntries;

    const size_t stride = sizeof(EVENT_TRACE_PROPERTIES) + 2 * kNameSlot * sizeof(wchar_t);
    // Alignment: vector<BYTE>::data() is max_align_t-aligned and the stride is a multiple of 8.
    std::vector<BYTE> buf(stride * count, 0);
    std::vector<EVENT_TRACE_PROPERTIES*> ptrs(count);
    for (ULONG i = 0; i < count; ++i) {
        auto* p = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buf.data() + i * stride);
        p->Wnode.BufferSize = static_cast<ULONG>(stride);
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        p->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + kNameSlot * sizeof(wchar_t);
        ptrs[i] = p;
    }
    ULONG total = 0;
    out.win_error = static_cast<std::uint32_t>(::QueryAllTracesW(ptrs.data(), count, &total));
    out.session_count = total;
    if (out.win_error != ERROR_SUCCESS && out.win_error != ERROR_MORE_DATA)
        return out;
    for (ULONG i = 0; i < (std::min)(total, count); ++i) {
        const EVENT_TRACE_PROPERTIES& p = *ptrs[i];
        const auto* name = reinterpret_cast<const wchar_t*>(buf.data() + i * stride + p.LoggerNameOffset);
        EtwSession s;
        s.name = yuzu::win::from_wide(name, static_cast<int>(wcsnlen(name, kNameSlot)));
        s.logger_mode = p.LogFileMode;
        s.events_lost = p.EventsLost;
        s.rt_buffers_lost = p.RealTimeBuffersLost;
        s.buffers = p.NumberOfBuffers;
        out.sessions.push_back(std::move(s));
    }
    return out;
}

#else

EtwSessionsRead read_raw() {
    EtwSessionsRead out;
    out.win_error = 120; // ERROR_CALL_NOT_IMPLEMENTED: no ETW on this OS
    return out;
}

#endif

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

EtwSessionsRead read_etw_sessions(std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<EtwSessionsRead>(g_etw_slot, deadline, "etw_sessions",
                                                     [] { return read_raw(); });
}

EtwSessionsRead read_etw_sessions_for_test(std::chrono::milliseconds deadline,
                                           const std::function<EtwSessionsRead()>& reader) {
    return bounded_run::run_bounded_read<EtwSessionsRead>(g_etw_slot, deadline, "etw_sessions", reader);
}

} // namespace yuzu::agent::win
