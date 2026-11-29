#pragma once

/**
 * plugin_pin.hpp -- pin a plugin DSO that a unit test has loaded via PluginHandle::load, so it
 * stays mapped for the rest of the test process (#7872).
 *
 * WHY: plugins call yuzu::shared::bounded_call / bounded_call_ex (agents/shared/bounded_wait.hpp),
 * whose helper thread can still be returning through plugin code (after its condition_variable
 * notify_all()) when the test that loaded the plugin finishes. ~PluginHandle then dlcloses the DSO;
 * on a loader that unmaps at the last dlclose (glibc, for ioc, disk_space, procfetch, processes,
 * windows_updates, power_health, printing, process_introspect) the straggler faults in unmapped
 * text, an intermittent SIGSEGV that only shows under load.
 *
 * Call pin_loaded_plugin(handle) once, right after a successful PluginHandle::load, in any test that
 * loads a plugin that runs bounded helpers. The pin is deliberately never released.
 *
 * TEST-ONLY. It does not change what the agent does in production; a product-side self-pin (the
 * plugin pinning itself at init, as file_search does) is tracked separately.
 *
 * Platform notes: POSIX re-opens the already-loaded image with RTLD_NOLOAD | RTLD_NODELETE and
 * never dlcloses the returned handle (the retained reference plus NODELETE is the pin). Windows
 * uses GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN). The Windows branch is unverified: it has
 * been checked by reading only, not compiled or run.
 */

#include <catch2/catch_test_macros.hpp>

#include <yuzu/agent/plugin_loader.hpp>

#include <filesystem>
#include <string>
#include <string_view>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace yuzu::test {

/// Pin the DSO at `path` (already loaded by this process). Returns false if it is not loaded or the
/// pin could not be taken.
[[nodiscard]] inline bool pin_plugin_by_path(std::string_view path) {
    const std::string p{path};
#if defined(_WIN32)
    const std::wstring wide = std::filesystem::path{p}.wstring();
    HMODULE mod = nullptr;
    return GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, wide.c_str(), &mod) != 0;
#else
    // RTLD_NOLOAD: succeed only if already mapped. RTLD_NODELETE: survive every later dlclose.
    // The returned handle is intentionally leaked -- dlclose-ing it would not undo NODELETE, but
    // there is nothing to gain by closing it.
    return ::dlopen(p.c_str(), RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE) != nullptr;
#endif
}

/// Pin the plugin behind `handle`; FAIL the current test if the pin fails.
inline void pin_loaded_plugin(const yuzu::agent::PluginHandle& handle) {
    if (!pin_plugin_by_path(handle.path()))
        FAIL("could not pin plugin '" << std::string{handle.path()} << "' (#7872)");
}

} // namespace yuzu::test
