#pragma once

/**
 * guard_registry.hpp — Windows Registry Spark for Yuzu Guardian (contract step 4).
 *
 * Watches a registry value via RegNotifyChangeKeyValue (pattern lifted from
 * trigger_engine.cpp's registry watch) and, on change, compares the live value
 * to the rule's expected value (`registry-value-equals`). On drift it reports a
 * RegistryDrift to its sink — the GuardianEngine turns that into a
 * GuaranteedStateEvent and ships it to the server.
 *
 * Deliberately proto-free: this keeps windows.h and protobuf out of the same
 * translation unit (windows.h's ERROR / min / max macros vs protobuf headers).
 * On non-Windows the class is a no-op (start() returns false) so the engine and
 * tests build everywhere; real enforcement is Windows-only for the MVP.
 */

#include <yuzu/plugin.h>  // YUZU_EXPORT
#include <yuzu/guardian_registry_value_parse.hpp> // parse_registry_dword / qword
#include <yuzu/agent/guard.hpp>                 // IGuard, GuardDrift, GuardSink
#include <yuzu/agent/resilience_strategy.hpp>  // ResilienceConfig (C3 retry policy)

#include <atomic>
#include <cassert>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

namespace yuzu::agent {

/// The registry hives and value types the RegistryGuard actually decodes —
/// `parse_hive()` maps these hives, `read_value()` (guard_registry.cpp) decodes and
/// `fix_actions::write_registry_value()` encodes these value types. THIS is the agent-side source of
/// truth: the C3b server JSON-Schema enums and the dashboard form MUST publish
/// exactly these sets, and the `derive_rule_spec` validator MUST reject anything
/// outside them — otherwise a guard authored against an unhandled hive/type reads
/// back as "<unsupported-type>" forever (perpetual false drift in audit, perpetual
/// remediation.failed in enforce). A server↔agent cross-check unit test binds the
/// published enums to these arrays so the two can never drift apart (H2 / G9).
/// Header-only constexpr so the server test binary can read them without linking
/// the (Windows-only) guard implementation — same pattern as `resilience_keys`.
namespace registry_support {
inline constexpr std::string_view kHives[] = {"HKLM", "HKCU", "HKCR", "HKU"};
inline constexpr std::string_view kValueTypes[] = {"REG_DWORD", "REG_QWORD", "REG_SZ",
                                                   "REG_EXPAND_SZ"};

// The numeric parse is shared with the server's authoring check (#10159).
using yuzu::guardian::parse_registry_dword;
using yuzu::guardian::parse_registry_qword;

/// True when write_registry_value() can encode `expected` for `value_type`: a numeric
/// type needs a plain unsigned decimal in range (the strict parse above), REG_SZ and
/// REG_EXPAND_SZ take any text, and any other type string is not writable. This is the
/// exact predicate of write_registry_value(), so the remediation path calls it BEFORE
/// creating an absent key and an unwritable value never leaves an empty key behind.
inline bool expected_is_writable(std::string_view value_type, std::string_view expected) {
    if (value_type == "REG_DWORD")
        return parse_registry_dword(expected).has_value();
    if (value_type == "REG_QWORD")
        return parse_registry_qword(expected).has_value();
    return value_type == "REG_SZ" || value_type == "REG_EXPAND_SZ";
}
} // namespace registry_support

/// Registry drift report alias — the common GuardDrift, kept as a name for the
/// registry guard's call sites and tests. A registry guard leaves
/// `guard_type` at its "registry" default.
using RegistryDrift = GuardDrift;

/// One registry-value watch. start() opens the key, runs an initial compare, and
/// arms RegNotifyChangeKeyValue on a dedicated thread that re-reads + compares on
/// every change and re-arms (resilient, nearest-ancestor re-arm — C1/C2).
class YUZU_EXPORT RegistryGuard : public IGuard {
public:
    struct Config {
        std::string rule_id;
        std::string rule_name;
        std::string hive;        ///< "HKLM" | "HKCU" | "HKCR" | "HKU"
        std::string key;         ///< subkey path, e.g. "SOFTWARE\\YuzuTest"
        std::string value_name;  ///< "" = the key's default value
        std::string value_type;  ///< "REG_DWORD" | "REG_SZ" | ... (load-bearing in enforce mode: selects the write-back encoding)
        std::string expected;    ///< string-encoded (G4): DWORD=decimal, SZ=literal
        bool enforce{false};     ///< true = write `expected` back on drift (registry-write remediation); false = observe/audit only
        /// C3: per-rule enforcement retry policy (Persist/Backoff/Bounded). Default
        /// Persist (immediate, never give up) = the pre-C3 behaviour, so existing
        /// rules are unchanged. Consulted in enforce mode only.
        ResilienceConfig resilience{};
        /// C3: event/sink debounce window (ms) — collapses rapid drift events into a
        /// count. 0 = emit every drift. Default 1000 (the prior hard-coded value).
        std::uint64_t event_debounce_ms{1000};
    };
    using Sink = GuardSink;

    RegistryGuard(Config cfg, Sink sink);
    ~RegistryGuard() override;
    RegistryGuard(const RegistryGuard&) = delete;
    RegistryGuard& operator=(const RegistryGuard&) = delete;

    /// Open the key, run an initial compare, arm the watch, and start the watch
    /// thread. Returns false if the guard could not be started (invalid hive, or
    /// non-Windows build).
    bool start() override;
    void stop() override;

    const std::string& rule_id() const override { return cfg_.rule_id; }

    /// Test-only. Called on the watch thread with the path of an ancestor that was just
    /// opened, BEFORE its notify is armed, so a test can delete that key in exactly this
    /// window. No-op when unset (default; production is unaffected). Set before start().
    void set_ancestor_opened_hook_for_test(std::function<void(const std::string&)> hook) {
        assert(!thread_.joinable() && "set_ancestor_opened_hook_for_test: set before start()");
        ancestor_opened_hook_for_test_ = std::move(hook);
    }

    /// Test-only. Shortens the degraded re-arm wait (30 s in production). Set before start().
    void set_arm_fail_retry_ms_for_test(std::uint64_t ms) {
        assert(!thread_.joinable() && "set_arm_fail_retry_ms_for_test: set before start()");
        arm_fail_retry_ms_ = ms;
    }

private:
    void run();

    Config cfg_;
    Sink sink_;
    std::uint64_t arm_fail_retry_ms_{30000}; ///< re-arm wait when a watch is missing
    std::function<void(const std::string&)> ancestor_opened_hook_for_test_; ///< see setter doc
    std::atomic<bool> stop_{false};
    std::thread thread_;
    void* stop_event_{nullptr};  ///< HANDLE (void* keeps windows.h out of this header)
};

} // namespace yuzu::agent
