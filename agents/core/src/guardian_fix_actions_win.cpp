#include "guardian_fix_actions.hpp"

#ifdef _WIN32

#include <yuzu/agent/guard_registry.hpp> // registry_support::parse_registry_dword / qword

#include <win_str.hpp> // shared yuzu::win wide<->UTF-8 helpers (#1681)

// Auto-link advapi32 for the registry and service-control APIs.
#pragma comment(lib, "advapi32.lib")

namespace yuzu::agent::fix_actions {

using yuzu::win::to_wide;

// The inverse of the registry guard's read_value(). The write is bounded to the
// rule's `expected`: a fixed-value restore, never an arbitrary-write-of-
// arbitrary-data primitive - value name, type and content all come from the
// server-authored rule, not from any runtime/endpoint input. NOTE on trust: the
// rule's `signature` is NOT yet verified by the agent (deferred - contract G3),
// so the integrity gate on "what gets written where" is Push RBAC + mTLS on the
// control-plane link, not rule signing. Unsupported types are refused rather
// than written as garbage. `key` may be null (target absent) - this returns
// false so the caller reports remediation.failed rather than dereferencing a
// dead handle.
bool write_registry_value(HKEY key, const std::string& value_name, const std::string& value_type,
                          const std::string& expected) {
    if (!key)
        return false;
    std::wstring wname = to_wide(value_name);
    const wchar_t* name = value_name.empty() ? nullptr : wname.c_str();
    if (value_type == "REG_DWORD") {
        const auto parsed = registry_support::parse_registry_dword(expected);
        if (!parsed)
            return false;
        const DWORD v = *parsed;
        return RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&v),
                              sizeof(v)) == ERROR_SUCCESS;
    }
    if (value_type == "REG_QWORD") {
        const auto parsed = registry_support::parse_registry_qword(expected);
        if (!parsed)
            return false;
        const unsigned long long v = *parsed;
        return RegSetValueExW(key, name, 0, REG_QWORD, reinterpret_cast<const BYTE*>(&v),
                              sizeof(v)) == ERROR_SUCCESS;
    }
    if (value_type == "REG_SZ" || value_type == "REG_EXPAND_SZ") {
        std::wstring w = to_wide(expected);
        const DWORD bytes = static_cast<DWORD>((w.size() + 1) * sizeof(wchar_t)); // include NUL
        const DWORD t = (value_type == "REG_EXPAND_SZ") ? REG_EXPAND_SZ : REG_SZ;
        return RegSetValueExW(key, name, 0, t, reinterpret_cast<const BYTE*>(w.c_str()), bytes) ==
               ERROR_SUCCESS;
    }
    // Unsupported type: refuse rather than write garbage. Keep in step with
    // registry_support::expected_is_writable() (guard_registry.hpp), which the
    // remediation path consults before creating an absent key.
    return false;
}

bool create_registry_key(HKEY root, const std::string& key, HKEY& out) {
    std::wstring wkey = to_wide(key);
    HKEY h = nullptr;
    LONG rc = RegCreateKeyExW(root, wkey.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                              KEY_NOTIFY | KEY_READ | KEY_SET_VALUE, nullptr, &h, nullptr);
    if (rc != ERROR_SUCCESS)
        return false;
    out = h;
    return true;
}

ServiceControlResult control_service(SC_HANDLE service, ServiceGuard::Desired desired,
                                     ServiceState observed) {
    SERVICE_STATUS ss{};
    if (desired == ServiceGuard::Desired::Running) {
        if (observed == ServiceState::Stopped) {
            bool ok = StartServiceW(service, 0, nullptr) ||
                      GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
            return {ok, "service-start"};
        }
        if (observed == ServiceState::Paused)
            return {ControlService(service, SERVICE_CONTROL_CONTINUE, &ss) != 0,
                    "service-continue"};
        return {false, "service-start"}; // Absent: cannot start a non-existent service
    }
    // Desired::Stopped - observed is Running or Paused (Stopped/Absent are compliant)
    bool ok = ControlService(service, SERVICE_CONTROL_STOP, &ss) != 0 ||
              GetLastError() == ERROR_SERVICE_NOT_ACTIVE;
    return {ok, "service-stop"};
}

} // namespace yuzu::agent::fix_actions

#endif // _WIN32
