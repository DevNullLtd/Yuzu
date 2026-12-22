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
#include <lm.h>       // NetApiBufferFree
#include <dsgetdc.h>  // DsGetSiteNameW
#include <security.h> // GetComputerObjectNameW

#include <memory>
#include <string>

#include "win_str.hpp" // yuzu::win::from_wide (agents/shared)

#endif

namespace yuzu::agent::win {

namespace {

// Process-wide: one read of each kind in flight; each test seam has a slot of its own.
SingleFlightSlot& g_dn_slot = bounded_run::new_slot();
SingleFlightSlot& g_site_slot = bounded_run::new_slot();
SingleFlightSlot& g_dn_test_slot = bounded_run::new_slot();
SingleFlightSlot& g_site_test_slot = bounded_run::new_slot();

#ifdef _WIN32

/// A DN is far shorter than this; a longer answer is refused rather than read.
constexpr ULONG kMaxDnChars = 4096;

/// RAII owner of a buffer the NetApi functions allocated.
struct NetFree {
    void operator()(void* p) const noexcept { ::NetApiBufferFree(p); }
};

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

DirectorySiteRead read_site_raw() {
    DirectorySiteRead out;
    LPWSTR raw = nullptr;
    out.win_error = ::DsGetSiteNameW(nullptr, &raw);
    const std::unique_ptr<wchar_t, NetFree> name{raw};
    if (out.win_error != ERROR_SUCCESS)
        return out;
    out.site = yuzu::win::from_wide(name.get());
    return out;
}

#else

/// No directory on this OS: ERROR_CALL_NOT_IMPLEMENTED.
template <typename Read> Read not_implemented() {
    Read out;
    out.win_error = 120;
    return out;
}

ComputerDnRead read_dn_raw() {
    return not_implemented<ComputerDnRead>();
}

DirectorySiteRead read_site_raw() {
    return not_implemented<DirectorySiteRead>();
}

#endif

} // namespace

// The driver is instantiated here so every byte the detached thread runs is agent-core text.

ComputerDnRead read_computer_dn(std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<ComputerDnRead>(g_dn_slot, deadline, "computer_dn",
                                                         [] { return read_dn_raw(); });
}

DirectorySiteRead read_directory_site(std::chrono::milliseconds deadline) {
    return bounded_run::run_bounded_read<DirectorySiteRead>(g_site_slot, deadline,
                                                            "directory_site",
                                                            [] { return read_site_raw(); });
}

ComputerDnRead read_computer_dn_for_test(std::chrono::milliseconds deadline,
                                         const std::function<ComputerDnRead()>& reader) {
    return bounded_run::run_bounded_read<ComputerDnRead>(g_dn_test_slot, deadline, "computer_dn",
                                                         reader);
}

DirectorySiteRead read_directory_site_for_test(std::chrono::milliseconds deadline,
                                               const std::function<DirectorySiteRead()>& reader) {
    return bounded_run::run_bounded_read<DirectorySiteRead>(g_site_test_slot, deadline,
                                                            "directory_site", reader);
}

} // namespace yuzu::agent::win
