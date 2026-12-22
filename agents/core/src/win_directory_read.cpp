// win_directory_read.cpp -- bounded reads of the computer object's DN and the directory site. See
// yuzu/agent/win_directory_read.hpp for why this lives in agent-core.

#include <yuzu/agent/win_directory_read.hpp>

#include "bounded_run.hpp"

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define SECURITY_WIN32
#include <windows.h>
#include <security.h> // GetComputerObjectNameW

#include <string>

#include "win_str.hpp" // yuzu::win::from_wide (agents/shared)

#endif

namespace yuzu::agent::win {

namespace {

// Process-wide: one read in flight; the test seam has a slot of its own.
SingleFlightSlot& g_dn_slot = bounded_run::new_slot();
SingleFlightSlot& g_dn_test_slot = bounded_run::new_slot();

#ifdef _WIN32

/// A DN is far shorter than this; a longer answer is refused rather than read.
constexpr ULONG kMaxDnChars = 4096;

ComputerDnRead read_dn_raw() {
    ComputerDnRead out;
    ULONG chars = 0; // size probe: the call reports the length it needs, NUL included
    ::GetComputerObjectNameW(NameFullyQualifiedDN, nullptr, &chars);
    const DWORD probe_error = ::GetLastError();
    if (chars == 0) {
        out.win_error = probe_error; // 0 reads as an empty answer to the caller
        return out;
    }
    if (chars > kMaxDnChars) {
        out.win_error = ERROR_INSUFFICIENT_BUFFER;
        return out;
    }
    std::wstring buf(chars, L'\0');
    if (!::GetComputerObjectNameW(NameFullyQualifiedDN, buf.data(), &chars)) {
        out.win_error = ::GetLastError();
        return out;
    }
    // The text is the buffer up to its first NUL, never the returned count.
    out.dn = yuzu::win::from_wide(buf.c_str());
    return out;
}

#else

ComputerDnRead read_dn_raw() {
    ComputerDnRead out;
    out.win_error = 120; // ERROR_CALL_NOT_IMPLEMENTED: no directory on this OS
    return out;
}

#endif

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

ComputerDnRead read_computer_dn(std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<ComputerDnRead>(g_dn_slot, deadline, "computer_dn",
                                                         [] { return read_dn_raw(); });
}

ComputerDnRead read_computer_dn_for_test(std::chrono::milliseconds deadline,
                                         const std::function<ComputerDnRead()>& reader) {
    return bounded_run::run_bounded_read<ComputerDnRead>(g_dn_test_slot, deadline, "computer_dn",
                                                         reader);
}

} // namespace yuzu::agent::win
