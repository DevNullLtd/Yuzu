#pragma once

/**
 * guardian_fix_actions.hpp - the Windows writes behind Guardian enforcement, as
 * plain functions of a handle and a desired state. No Guardian rule, event or
 * guard object is involved; the legacy guards call them, and the IFixActions
 * adapter below calls them for the Spark path.
 *
 * The functions are Windows only. Other platforms have no fix actions.
 */

#include "guardian_fix_types.hpp"

#include <yuzu/plugin.h> // YUZU_EXPORT

#include <memory>

namespace yuzu::agent {

/// The platform's fix actions, or null where enforcement is not supported.
[[nodiscard]] YUZU_EXPORT std::shared_ptr<IFixActions> make_platform_fix_actions();

} // namespace yuzu::agent

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <yuzu/agent/guard_service.hpp> // ServiceGuard::Desired, ServiceState

#include <string>

namespace yuzu::agent::fix_actions {

/// Re-encode `expected` per `value_type` and RegSetValueExW it to `value_name`.
/// False for a null `key`, an unsupported type, unparsable numeric text, or a
/// failed write. registry_support::expected_is_writable() is the matching
/// pre-check for type and text.
[[nodiscard]] bool write_registry_value(HKEY key, const std::string& value_name,
                                        const std::string& value_type, const std::string& expected);

/// Create every missing key on `root\key` and open the leaf for notify, read and
/// value writes. True = `out` holds a handle the caller closes; false leaves
/// `out` untouched. No elevation is attempted.
[[nodiscard]] bool create_registry_key(HKEY root, const std::string& key, HKEY& out);

struct ServiceControlResult {
    bool success{false};
    const char* action{""}; ///< "service-start" | "service-continue" | "service-stop"
};

/// Drive `service` from `observed` toward `desired` with StartServiceW or
/// ControlService. "Already running" (start) and "not active" (stop) count as
/// success. An absent service cannot be started.
[[nodiscard]] ServiceControlResult control_service(SC_HANDLE service, ServiceGuard::Desired desired,
                                                   ServiceState observed);

} // namespace yuzu::agent::fix_actions

#endif // _WIN32
