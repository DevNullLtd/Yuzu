#include "guardian_fix_actions.hpp"

#ifdef _WIN32

#include "guardian_state_reader.hpp" // read_registry_unbounded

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

namespace yuzu::agent {
namespace {

using yuzu::win::to_wide;

HKEY hive_from_name(const std::string& hive) { // the guard's and the reader's four hives
    if (hive == "HKLM")
        return HKEY_LOCAL_MACHINE;
    if (hive == "HKCU")
        return HKEY_CURRENT_USER;
    if (hive == "HKCR")
        return HKEY_CLASSES_ROOT;
    if (hive == "HKU")
        return HKEY_USERS;
    return nullptr;
}

std::uint64_t micros_since(std::chrono::steady_clock::time_point t0) {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0)
            .count());
}

struct KeyCloser {
    HKEY h{nullptr};
    ~KeyCloser() {
        if (h)
            RegCloseKey(h);
    }
};
struct ScCloser {
    SC_HANDLE h{nullptr};
    ~ScCloser() {
        if (h)
            CloseServiceHandle(h);
    }
};

FixOutcome apply_registry(const RegistrySparkParams& p, const RuleAssertion& a) {
    // Re-read first, judged by the same evaluation as detection.
    const RegistryRead read = read_registry_unbounded(p, RegistryReadPlan{{a.value_name}});
    if (const auto it = read.values.find(a.value_name); it != read.values.end()) {
        RuleEvalState scratch;
        const EvalOutcome now =
            eval_registry(a, it->second, scratch, 0, std::chrono::steady_clock::now(), true);
        if (now.verdict == ComplianceVerdict::Compliant)
            return FixOutcome{.already_compliant = true};
    }
    FixOutcome out{.attempted = true, .action = "registry-write"};
    const HKEY root = hive_from_name(p.hive);
    if (!root)
        return out;
    const auto t0 = std::chrono::steady_clock::now();
    // An empty key is the hive root itself: written through directly, because opening
    // or closing a predefined root signals every registry watch held on it (D17).
    KeyCloser key;
    if (!p.key.empty() &&
        RegOpenKeyExW(root, to_wide(p.key).c_str(), 0, KEY_SET_VALUE, &key.h) != ERROR_SUCCESS) {
        key.h = nullptr;
        out.action = "registry-create";
        // A value the write would refuse must not create the key chain first.
        if (!registry_support::expected_is_writable(a.value_type, a.expected_value) ||
            !fix_actions::create_registry_key(root, p.key, key.h)) {
            out.latency_us = micros_since(t0);
            return out;
        }
    }
    out.success = fix_actions::write_registry_value(p.key.empty() ? root : key.h, a.value_name,
                                                    a.value_type, a.expected_value);
    out.latency_us = micros_since(t0);
    return out;
}

FixOutcome apply_service(const ServiceSparkParams& p, const RuleAssertion& a) {
    const ServiceGuard::Desired desired = (a.kind == AssertionKind::ServiceRunning)
                                              ? ServiceGuard::Desired::Running
                                              : ServiceGuard::Desired::Stopped;
    const bool start = desired == ServiceGuard::Desired::Running;
    FixOutcome failed{.attempted = true, .action = start ? "service-start" : "service-stop"};
    ScCloser scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm.h)
        return failed;
    ScCloser svc{OpenServiceW(
        scm.h, to_wide(p.service_name).c_str(),
        SERVICE_QUERY_STATUS | (start ? (SERVICE_START | SERVICE_PAUSE_CONTINUE) : SERVICE_STOP))};
    if (!svc.h) {
        // An absent service is stopped; it cannot be started.
        if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
            if (!start)
                return FixOutcome{.already_compliant = true};
            failed.target_absent = true;
        }
        return failed;
    }
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (!QueryServiceStatusEx(svc.h, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                              sizeof(ssp), &needed))
        return failed;
    ServiceState observed{};
    switch (ssp.dwCurrentState) {
    case SERVICE_RUNNING:
        observed = ServiceState::Running;
        break;
    case SERVICE_STOPPED:
        observed = ServiceState::Stopped;
        break;
    case SERVICE_PAUSED:
        observed = ServiceState::Paused;
        break;
    default:
        return FixOutcome{}; // between states: nothing to do now, the next change re-signals
    }
    if (service_is_compliant(desired, observed))
        return FixOutcome{.already_compliant = true};
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = fix_actions::control_service(svc.h, desired, observed);
    return FixOutcome{.attempted = true,
                      .success = r.success,
                      .action = r.action,
                      .latency_us = micros_since(t0)};
}

class PlatformFixActions final : public IFixActions {
public:
    FixOutcome apply(const SparkSpec& spec, const RuleAssertion& a) noexcept override {
        try {
            if (const auto* reg = std::get_if<RegistrySparkParams>(&spec.params);
                reg && a.kind == AssertionKind::RegistryEquals)
                return apply_registry(*reg, a);
            if (const auto* svc = std::get_if<ServiceSparkParams>(&spec.params);
                svc && (a.kind == AssertionKind::ServiceRunning ||
                        a.kind == AssertionKind::ServiceStopped))
                return apply_service(*svc, a);
            return FixOutcome{}; // nothing else is ever written
        } catch (...) {
            return FixOutcome{.attempted = true, .success = false};
        }
    }
};

} // namespace

std::shared_ptr<IFixActions> make_platform_fix_actions() {
    return std::make_shared<PlatformFixActions>();
}

} // namespace yuzu::agent

#else

namespace yuzu::agent {

std::shared_ptr<IFixActions> make_platform_fix_actions() {
    return nullptr;
}

} // namespace yuzu::agent

#endif // _WIN32
