#pragma once

/**
 * plugin_pin.hpp -- pin a plugin DSO that a unit test has loaded via PluginHandle::load, so it
 * stays mapped for the rest of the test process (#7872).
 *
 * WHY: plugins call yuzu::shared::bounded_call / bounded_call_ex (agents/shared/bounded_wait.hpp),
 * whose helper thread can still be returning through plugin code (after its condition_variable
 * notify_all()) when the test that loaded the plugin finishes. ~PluginHandle then dlcloses the DSO;
 * glibc keeps only the FIRST object that adds a unique symbol mapped, so the rest unmap at their
 * last dlclose (seen in the #7872 diagnosis: ioc, disk_space, procfetch, processes,
 * windows_updates, power_health, process_introspect) and a straggler faults in unmapped text, an
 * intermittent SIGSEGV that only shows under load. dyld unmaps at the last dlclose too.
 *
 * Call pin_loaded_plugin(handle) once, right after a successful PluginHandle::load, in any test that
 * loads a plugin that runs bounded helpers (also pinned, defensively: printing, http_client,
 * installed_apps, certificates and windows_optional_features). LoadedSink
 * (outbound_sink_test_support.hpp) pins every plugin it loads: discovery, whose hostname lookup
 * runs on a bounded helper (the agent shard B signal 11, also #7872), and network_actions, wol and
 * netprobe. The pin is deliberately never released: a pinned plugin's statics survive across test
 * cases, as they do in production.
 *
 * TEST-ONLY, by owner decision. The race stays open in the product (agent shutdown with a helper
 * still in plugin code); its fix, a product-side self-pin as file_search does at init, is #8983.
 * A green agent shard with these pins is therefore NOT evidence that the product race is fixed.
 * Remove these pins (the one in LoadedSink included) and this header once #8983 lands, so its
 * regression test is not masked.
 *
 * Platform notes: POSIX re-opens the already-loaded image with RTLD_NOLOAD | RTLD_NODELETE and
 * never dlcloses the returned handle (the retained reference plus NODELETE is the pin). Windows pins
 * the module that contains the plugin's descriptor (GetModuleHandleExW with
 * GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN), so no path string is
 * converted. The Windows branch is unverified: it has been checked by reading only, not compiled or
 * run.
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
#if defined(_WIN32)
    // The descriptor is a static inside the plugin DLL, so its address names that module exactly:
    // no path round trip through the ANSI code page, no separator question. With FROM_ADDRESS the
    // "name" argument is an address, never read as a string.
    HMODULE mod = nullptr;
    const bool pinned =
        handle.descriptor() != nullptr &&
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                           reinterpret_cast<LPCWSTR>(handle.descriptor()), &mod) != 0;
#else
    const bool pinned = pin_plugin_by_path(handle.path());
#endif
    if (!pinned)
        FAIL("could not pin plugin '" << std::string{handle.path()} << "' (#7872)");
}

} // namespace yuzu::test
