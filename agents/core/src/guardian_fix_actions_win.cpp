#include "guardian_fix_actions.hpp"

#ifdef _WIN32

#include "guardian_state_reader.hpp" // read_registry_value

#include <yuzu/agent/guard_registry.hpp> // registry_support::parse_registry_dword / qword
#include <yuzu/log_token.hpp>

#include <spdlog/spdlog.h>

#include <utility>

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

FixOutcome apply_registry(const RegistrySparkParams& p, const RuleAssertion& a,
                          const FixGate& may_write) {
    const HKEY root = hive_from_name(p.hive);
    // An empty key is the hive root itself: used directly, because opening or closing a
    // predefined root signals every registry watch held on it (D17).
    const bool at_root = p.key.empty();
    const std::wstring wkey = to_wide(p.key);
    // One open for the read and the write, as the legacy guard holds its target.
    KeyCloser key;
    HKEY held = at_root ? root : nullptr;
    bool writable = held != nullptr;
    LONG rc = ERROR_SUCCESS;
    if (root && !at_root) {
        rc = RegOpenKeyExW(root, wkey.c_str(), 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &key.h);
        writable = rc == ERROR_SUCCESS;
        if (rc == ERROR_ACCESS_DENIED)
            rc = RegOpenKeyExW(root, wkey.c_str(), 0, KEY_QUERY_VALUE, &key.h);
        if (rc == ERROR_SUCCESS)
            held = key.h;
        else
            key.h = nullptr;
    }
    // Judged by the same evaluation as detection.
    const auto r0 = std::chrono::steady_clock::now();
    const ReadResult<RegistrySnapshot> read =
        held ? read_registry_value(held, a.value_name)
        : root && (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND)
            ? read_known(RegistrySnapshot{})
            : read_unknown<RegistrySnapshot>("registry key unreadable rc=" + std::to_string(rc));
    FixOutcome out;
    out.read_latency_us = micros_since(r0);
    FixObservation seen;
    {
        RuleEvalState scratch;
        const EvalOutcome now =
            eval_registry(a, read, scratch, 0, std::chrono::steady_clock::now(), true);
        seen = {now.verdict, now.drift.detected_value};
    }
    if (read.known)
        out.registry_seen = read;
    if (seen.verdict == ComplianceVerdict::Compliant) {
        out.already_compliant = true;
        return out;
    }
    if (may_write && !may_write(seen))
        return out;
    out.attempted = true;
    out.action = "registry-write";
    if (!root)
        return out;
    const auto t0 = std::chrono::steady_clock::now();
    // Whether a value write reached Windows. write_registry_value refuses an unparsable
    // value without calling it.
    const bool issued =
        writable && registry_support::expected_is_writable(a.value_type, a.expected_value);
    // The rule can be withdrawn or edited while the calls below run, so each further
    // mutating call asks again first (with the same observation, because a new read can
    // block). The window
    // between an ask and its call stays open, as it does for the first write.
    const auto still_wanted = [&] {
        return !may_write || may_write(seen);
    };
    // A key chain already created is left in place and is a change: it is reported as a
    // failed registry-create, recorded and charged like any attempt. With neither that nor
    // a value write issued, this is no attempt.
    bool created = false;
    const auto withdrawn = [&] {
        if (created) {
            try {
                spdlog::warn("Guardian: registry key created for rule '{}' and left without its "
                             "value: the fix was not confirmed as still wanted",
                             yuzu::log_id_token(a.rule_id));
            } catch (...) {}
        }
        out.attempted = issued || created;
        out.action = created ? "registry-create" : issued ? "registry-write" : "";
        out.latency_us = micros_since(t0);
        return std::move(out); // a copy could throw, and apply() would report it wrongly
    };
    if (writable)
        out.success = fix_actions::write_registry_value(held, a.value_name, a.value_type,
                                                        a.expected_value);
    if (!out.success) {
        // No handle that can write (no key, access refused) or the key went away under the
        // held one: open or create afresh.
        KeyCloser again;
        const LSTATUS reopened =
            at_root ? ERROR_SUCCESS
                    : RegOpenKeyExW(root, wkey.c_str(), 0, KEY_SET_VALUE, &again.h);
        if (reopened != ERROR_SUCCESS) {
            again.h = nullptr;
            // Only a missing key is created; one that refuses the write is a failed write.
            if (reopened != ERROR_FILE_NOT_FOUND && reopened != ERROR_PATH_NOT_FOUND) {
                out.action = "registry-write";
                out.latency_us = micros_since(t0);
                return out;
            }
            out.action = "registry-create";
            // A value the write would refuse must not create the key chain first.
            if (!registry_support::expected_is_writable(a.value_type, a.expected_value)) {
                out.latency_us = micros_since(t0);
                return out;
            }
            if (!still_wanted())
                return withdrawn();
            if (!fix_actions::create_registry_key(root, p.key, again.h)) {
                out.latency_us = micros_since(t0);
                return out;
            }
            created = true;
        }
        if (!still_wanted())
            return withdrawn();
        out.success = fix_actions::write_registry_value(at_root ? root : again.h, a.value_name,
                                                        a.value_type, a.expected_value);
    }
    out.latency_us = micros_since(t0);
    return out;
}

FixOutcome apply_service(const ServiceSparkParams& p, const RuleAssertion& a,
                         const FixGate& may_write) {
    const ServiceGuard::Desired desired = (a.kind == AssertionKind::ServiceRunning)
                                              ? ServiceGuard::Desired::Running
                                              : ServiceGuard::Desired::Stopped;
    const bool start = desired == ServiceGuard::Desired::Running;
    FixOutcome out;
    const auto failed = [&out, start] {
        out.attempted = true;
        out.action = start ? "service-start" : "service-stop";
        return out;
    };
    // Nothing is known about the service: a gate refuses, an ungated write fails.
    const auto unreadable = [&] {
        return may_write && !may_write({ComplianceVerdict::Unknown, {}}) ? out : failed();
    };
    ScCloser scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm.h)
        return unreadable();
    ScCloser svc{OpenServiceW(
        scm.h, to_wide(p.service_name).c_str(),
        SERVICE_QUERY_STATUS | (start ? (SERVICE_START | SERVICE_PAUSE_CONTINUE) : SERVICE_STOP))};
    if (!svc.h) {
        if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST)
            return unreadable();
        // An absent service is stopped (the reader says the same); it cannot be started.
        out.service_seen = read_known(ServiceRunState::Stopped);
        if (!start) {
            out.already_compliant = true;
            return out;
        }
        if (may_write && !may_write({ComplianceVerdict::Drifted,
                                     std::string{service_state_token(ServiceState::Stopped)}}))
            return out;
        out.target_absent = true;
        return failed();
    }
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (!QueryServiceStatusEx(svc.h, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                              sizeof(ssp), &needed))
        return unreadable();
    ServiceState observed{};
    ServiceRunState run{};
    switch (ssp.dwCurrentState) {
    case SERVICE_RUNNING:
        observed = ServiceState::Running;
        run = ServiceRunState::Running;
        break;
    case SERVICE_STOPPED:
        observed = ServiceState::Stopped;
        run = ServiceRunState::Stopped;
        break;
    case SERVICE_PAUSED:
        observed = ServiceState::Paused;
        run = ServiceRunState::Paused;
        break;
    default:
        return out; // between states: nothing to do now, the next change re-signals
    }
    out.service_seen = read_known(run);
    if (service_is_compliant(desired, observed)) {
        out.already_compliant = true;
        return out;
    }
    if (may_write && !may_write({ComplianceVerdict::Drifted,
                                 std::string{service_state_token(observed)}}))
        return out;
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = fix_actions::control_service(svc.h, desired, observed);
    out.attempted = true;
    out.success = r.success;
    out.action = r.action;
    out.latency_us = micros_since(t0);
    return out;
}

class PlatformFixActions final : public IFixActions {
public:
    FixOutcome apply(const SparkSpec& spec, const RuleAssertion& a,
                     const FixGate& may_write) noexcept override {
        try {
            if (const auto* reg = std::get_if<RegistrySparkParams>(&spec.params);
                reg && a.kind == AssertionKind::RegistryEquals)
                return apply_registry(*reg, a, may_write);
            if (const auto* svc = std::get_if<ServiceSparkParams>(&spec.params);
                svc && (a.kind == AssertionKind::ServiceRunning ||
                        a.kind == AssertionKind::ServiceStopped))
                return apply_service(*svc, a, may_write);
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
