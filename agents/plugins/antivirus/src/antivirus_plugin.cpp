/**
 * antivirus_plugin.cpp — Antivirus product detection plugin for Yuzu
 *
 * Actions:
 *   "products"      — List installed AV products.
 *   "status"        — Antivirus engine/definitions status.
 *   "av_exclusions" — Windows Defender exclusion lists (paths/processes/
 *                      extensions), merged from both the local
 *                      operator-editable hive and the GPO/MDM policy hive,
 *                      each row tagged with its source. Windows-only; a
 *                      Windows-only concept.
 *
 * Output is pipe-delimited via write_output(): products and status answer in the `protection`
 * row schema (agents/shared/protection_row_schema.hpp), a leading
 * `status|<action>|<level>|<tokens or ->` row first, then `av_product` / `av_status` rows. The
 * decisions are in antivirus_parsers.hpp and antivirus_legs.hpp; this file is the OS shell.
 *
 * Acquisition (ADR-3002 native/argv migration): Windows reads
 * root\SecurityCenter2 and root\Microsoft\Windows\Defender directly via the
 * shared bounded WMI helper (rung 1, in-process — no more `powershell
 * Get-CimInstance`/`Get-MpComputerStatus` subprocess) and reads Defender's
 * exclusion lists directly from the registry (rung 1). Linux/macOS acquire
 * via yuzu::agent::run_bounded_subprocess — direct argv, no shell, bounded
 * deadline (rung 2; no native replacement exists for `pgrep`/PlistBuddy/
 * `systemextensionsctl` in this plugin), except the definitions-freshness
 * reads, which are plain `stat()` calls (rung 1). See
 * docs/agent-spawn-sink-manifest.md for the per-site evidence rows.
 */

#include <yuzu/plugin.hpp>

#include "antivirus_legs.hpp"
#include "antivirus_parsers.hpp"

#include <inventory_status_row.hpp>

#include <algorithm>
#include <format>
#include <string>
#include <string_view>

#ifndef _WIN32
#include <filesystem>
#include <sys/stat.h> // ::stat() (rung 1) — ClamAV database / XProtect bundle file time
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <win_reg_handle.hpp> // yuzu::win::RegKey (PR1.7)
#include <win_profiles.hpp>   // yuzu::win::enumerate_value_names (PR1.7)
#include <wmi_bounded.hpp>    // yuzu::shared::wmi::run_bounded_wmi_query (WP-A, wave 3)
#endif

namespace {

// Writes an Answer: the status row first, then its rows, then the typed result. A clean answer
// is OK/FULL; a constrained one is CONSTRAINED/PARTIAL unless the runner's own class is set.
void emit(yuzu::CommandContext& ctx, std::string_view action, const yuzu::antivirus::Answer& a) {
    ctx.write_output(yuzu::shared::format_status_row(action, a.level, a.token));
    for (const auto& row : a.rows)
        ctx.write_output(row);
    if (a.typed)
        ctx.set_result_status(a.typed->status, a.typed->completeness, a.typed->provenance);
    else if (a.level == yuzu::shared::StatusLevel::constrained)
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              a.token);
    else
        ctx.set_result_status(YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, "");
}

#ifdef _WIN32

// ── Windows: WMI-backed products/status, registry-backed exclusions ────────

void list_av_products_win(yuzu::CommandContext& ctx) {
    // sink: no manifest row — in-process WMI/COM (rung 1), not a spawn.
    auto result = yuzu::shared::wmi::run_bounded_wmi_query(
        L"root\\SecurityCenter2", L"SELECT displayName, productState FROM AntiVirusProduct");

    if (result.error) {
        // Most commonly root\SecurityCenter2 being entirely absent (Windows
        // Server SKUs don't ship Security Center at all), but *result.error
        // carries whatever the helper actually observed rather than
        // asserting that one cause unconditionally — a typed unavailable
        // result with real provenance, never a crash or a fabricated
        // "0 products".
        ctx.write_output(std::format("not_available|SecurityCenter2 query failed: {}",
                                     yuzu::antivirus::sanitize_field(*result.error)));
        ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "antivirus:securitycenter2_unavailable");
        return;
    }

    auto lines = yuzu::antivirus::render_wsc_products(result.rows);
    if (lines.empty()) {
        ctx.write_output("av_count|0");
    } else {
        for (const auto& line : lines)
            ctx.write_output(line);
    }
    if (result.truncated) {
        ctx.set_result_status(YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "antivirus:securitycenter2_truncated");
    }
}

void defender_status_win(yuzu::CommandContext& ctx) {
    // sink: no manifest row — in-process WMI/COM (rung 1), not a spawn.
    auto result = yuzu::shared::wmi::run_bounded_wmi_query(
        L"root\\Microsoft\\Windows\\Defender",
        L"SELECT RealTimeProtectionEnabled, AntivirusSignatureVersion, "
        L"AntivirusSignatureLastUpdated, QuickScanEndTime FROM MSFT_MpComputerStatus");

    if (result.error) {
        // This namespace is absent when Defender isn't the active AV or is
        // uninstalled -- a different, non-error condition from "Defender is
        // installed but the query broke" that the helper doesn't distinguish
        // today, so both are reported the same honest way rather than
        // guessing which applies.
        ctx.write_output(std::format("not_available|Defender status query failed: {}",
                                     yuzu::antivirus::sanitize_field(*result.error)));
        ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "antivirus:defender_namespace_unavailable");
        return;
    }
    if (result.rows.empty()) {
        ctx.write_output("status|not_available");
        return;
    }
    for (const auto& line : yuzu::antivirus::render_defender_status(result.rows.front()))
        ctx.write_output(line);
}

// Ordered worst-to-best so a plain `std::max` across all six subkey reads
// (3 kinds x 2 hives) picks the single worst outcome to forward, rather than
// whichever happened to be seen first (adversarial-review gate-2 finding:
// a later, worse failure must not be masked by an earlier, milder one).
enum class ExclusionReadOutcome {
    kOk = 0,
    kEnumerationIncomplete = 1,
    kUnavailable = 2,
    kPermissionDenied = 3,
};

// Attempts to open+enumerate one exclusion subkey (either the local
// operator-editable hive or the GPO/MDM policy hive). Returns the value
// names on success; ERROR_FILE_NOT_FOUND is folded into a genuinely-empty
// result (the subkey never existing means no exclusion of this kind was
// ever configured through this source), NOT a failure. Any other non-
// success open outcome is reported via `write_output` exactly once per call
// site (never silently swallowed into a fabricated zero) and signalled back
// via the returned outcome, for the caller to aggregate across all calls.
ExclusionReadOutcome read_exclusion_subkey(yuzu::CommandContext& ctx, const wchar_t* path,
                                           const char* kind,
                                           std::vector<std::string>& out_names) {
    yuzu::win::RegKey key;
    const LSTATUS rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, key.put());
    if (rc == ERROR_FILE_NOT_FOUND)
        return ExclusionReadOutcome::kOk; // a real "zero" for this source, not a lie
    if (rc == ERROR_ACCESS_DENIED) {
        // Current Windows builds ACL this key against non-admin readers.
        // Reported as its own typed status, never collapsed into a silent
        // "no exclusions" -- that would be a false negative that looks
        // like a clean posture.
        ctx.write_output(std::format("permission_denied|exclusions {} access denied", kind));
        return ExclusionReadOutcome::kPermissionDenied;
    }
    if (rc != ERROR_SUCCESS) {
        ctx.write_output(std::format("not_available|exclusions {} read failed", kind));
        return ExclusionReadOutcome::kUnavailable;
    }
    auto enumeration = yuzu::win::enumerate_value_names(key.get());
    out_names = std::move(enumeration.names);
    if (!enumeration.complete) {
        // The key opened fine but enumerate_value_names() could not confirm
        // it collected every value name (a transient RegQueryInfoKeyW/
        // RegEnumValueW failure, or the safety cap). Reported as its own
        // typed status -- never silently presented as a verified-complete,
        // possibly-clean exclusion list.
        ctx.write_output(std::format("partial|exclusions {} enumeration incomplete", kind));
        return ExclusionReadOutcome::kEnumerationIncomplete;
    }
    return ExclusionReadOutcome::kOk;
}

void av_exclusions_win(yuzu::CommandContext& ctx) {
    // Two configuration planes carry exclusions, and they are not
    // interchangeable: the operator-editable local hive, and the
    // GPO/MDM-managed policy hive (the dominant plane in an enterprise
    // deployment -- reading only the local hive would report a clean
    // posture on an endpoint whose exclusions are entirely policy-driven).
    // Each kind is read from both and merged with provenance so an
    // operator can tell which plane an exclusion came from.
    struct ExclusionSubkey {
        const wchar_t* local_path;
        const wchar_t* policy_path;
        const char* kind;
    };
    static constexpr ExclusionSubkey kSubkeys[] = {
        {L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths",
         L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths", "path"},
        {L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes",
         L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Processes", "process"},
        {L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions",
         L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Extensions", "extension"},
    };

    auto worst = ExclusionReadOutcome::kOk;
    std::size_t total = 0;
    for (const auto& sk : kSubkeys) {
        std::vector<std::string> local_names;
        std::vector<std::string> policy_names;
        // Both reads are attempted even if one fails -- an admin-blocked
        // local hive must not hide a still-readable policy hive, and vice
        // versa; every call's outcome feeds the worst-across-all-six
        // aggregate below, not just the first one seen.
        worst = std::max(worst, read_exclusion_subkey(ctx, sk.local_path, sk.kind, local_names));
        worst = std::max(worst, read_exclusion_subkey(ctx, sk.policy_path, sk.kind, policy_names));

        auto merged = yuzu::antivirus::merge_exclusion_sources(local_names, policy_names);
        for (const auto& line : yuzu::antivirus::render_exclusion_lines(merged, sk.kind)) {
            ctx.write_output(line);
            ++total;
        }
    }
    switch (worst) {
    case ExclusionReadOutcome::kPermissionDenied:
        ctx.set_result_status(YUZU_RESULT_STATUS_PERMISSION_DENIED,
                              YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "antivirus:av_exclusions_access_denied");
        break;
    case ExclusionReadOutcome::kUnavailable:
        ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "antivirus:av_exclusions_open_failed");
        break;
    case ExclusionReadOutcome::kEnumerationIncomplete:
        ctx.set_result_status(YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "antivirus:av_exclusions_enumeration_incomplete");
        break;
    case ExclusionReadOutcome::kOk:
        if (total == 0)
            ctx.write_output("exclusion_count|0");
        break;
    }
}

#else

// ── Linux and macOS: the OS reads the leg decisions run over ────────────────

yuzu::antivirus::Host posix_host() {
    yuzu::antivirus::Host h;
    // sink: antivirus/posix_host#1
    h.run = [](const std::vector<std::string>& argv, const yuzu::agent::SubprocessOptions& opts) {
        return yuzu::agent::run_bounded_subprocess(argv, opts);
    };
    h.exists = [](const std::string& path) {
        std::error_code ec;
        return std::filesystem::exists(path, ec);
    };
    // sink: no manifest row — in-process stat() (rung 1), not a spawn.
    h.mtime = [](const std::string& path) -> std::optional<std::int64_t> {
        struct stat st{};
        if (::stat(path.c_str(), &st) != 0)
            return std::nullopt;
        return static_cast<std::int64_t>(st.st_mtime);
    };
#if defined(__linux__)
    h.pgrep = yuzu::agent::probe_tool_path({"/usr/bin/pgrep", "/bin/pgrep"});
#else
    h.pgrep = "/usr/bin/pgrep";
#endif
    return h;
}

#endif

// ── ABI4 capability declarations (#2204) ────────────────────────────────────
//
// Windows: products/status read WMI in process (rung 1); av_exclusions
// reads the registry in process (rung 1). Linux/macOS: no rung-1 API exists
// for the product probes in this plugin, so pgrep/PlistBuddy/systemextensionsctl
// run as direct-argv bounded-runner invocations (rung 2) — never a shell; the
// Linux status answer is a plain stat() of the ClamAV database (rung 1).
const YuzuActionDescriptor kActionDescriptors[] = {
    {"products",
     /* linux   = */ {YUZU_SUPPORT_SUPPORTED, 2, "pgrep+filesystem_probe", nullptr},
     /* macos   = */ {YUZU_SUPPORT_SUPPORTED, 2, "plistbuddy+systemextensionsctl+pgrep", nullptr},
     /* windows = */ {YUZU_SUPPORT_SUPPORTED, 1, "wmi_securitycenter2", nullptr}},
    {"status",
     /* linux   = */ {YUZU_SUPPORT_SUPPORTED, 1, "stat",
                       "ClamAV database file time; realtime protection is not readable"},
     /* macos   = */ {YUZU_SUPPORT_SUPPORTED, 2, "plistbuddy+stat",
                       "XProtect bundle file time; realtime protection is not readable"},
     /* windows = */ {YUZU_SUPPORT_SUPPORTED, 1, "wmi_defender_status", nullptr}},
    {"av_exclusions",
     /* linux   = */ {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr, "Windows-only concept"},
     /* macos   = */ {YUZU_SUPPORT_UNSUPPORTED, 0, nullptr, "Windows-only concept"},
     /* windows = */ {YUZU_SUPPORT_SUPPORTED, 1, "win32_registry",
                       "permission_denied sentinel on ACL'd key, never a silent empty list"}},
};

} // namespace

class AntivirusPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "antivirus"; }
    std::string_view version() const noexcept override { return "0.4.0"; }
    std::string_view description() const noexcept override {
        return "Antivirus product detection, status, and Defender exclusions";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"products", "status", "av_exclusions", nullptr};
        return acts;
    }

    const YuzuActionDescriptor* action_descriptors() const noexcept override {
        return kActionDescriptors;
    }
    size_t action_descriptor_count() const noexcept override {
        return sizeof(kActionDescriptors) / sizeof(kActionDescriptors[0]);
    }

    yuzu::Result<void> init(yuzu::PluginContext& /*ctx*/) override { return {}; }
    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override {}

    int execute(yuzu::CommandContext& ctx, std::string_view action,
                yuzu::Params /*params*/) override {

        if (action == "products") {
#ifdef _WIN32
            list_av_products_win(ctx);
#elif defined(__linux__)
            emit(ctx, "products", yuzu::antivirus::linux_products(posix_host()));
#elif defined(__APPLE__)
            emit(ctx, "products", yuzu::antivirus::macos_products(posix_host()));
#endif
            return 0;
        }

        if (action == "status") {
#ifdef _WIN32
            defender_status_win(ctx);
#elif defined(__linux__)
            emit(ctx, "status", yuzu::antivirus::linux_status(posix_host()));
#elif defined(__APPLE__)
            emit(ctx, "status", yuzu::antivirus::macos_status(posix_host()));
#endif
            return 0;
        }

        if (action == "av_exclusions") {
#ifdef _WIN32
            av_exclusions_win(ctx);
#else
            // Windows-only concept: Linux/macOS have no Defender-equivalent
            // exclusion registry this plugin reads.
            ctx.write_output("unsupported|av_exclusions is Windows-only");
#endif
            return 0;
        }

        ctx.write_output(std::format("unknown action: {}", action));
        return 1;
    }
};

YUZU_PLUGIN_EXPORT(AntivirusPlugin)
