/**
 * services_plugin.cpp — System services listing plugin for Yuzu
 *
 * Actions:
 *   "list"           — List installed services with name, display name, status, startup type.
 *   "running"        — List only running services.
 *   "set_start_mode" — Change a service's startup type (automatic, manual, disabled).
 *
 * Output is pipe-delimited via write_output():
 *   Windows: svc|name|display_name|status|startup_type
 *            `list` with the `resolve` parameter also writes svc| rows for services the
 *            enumeration leaves out
 *   Linux:   svc|name|status|description
 *            `list` with the `resolve` parameter also writes svc| rows for installed units
 *            list-units does not print, and alias|name|unit
 *   macOS:   svc|label|pid|status|startup_type
 *   list / running result: OK/FULL on a clean, complete read; anything else is typed
 *   set_start_mode success: status|ok\nservice|<name>\nmode|<mode>
 *                           Linux also: state|<is-enabled state>, and note|<text> (with a typed
 *                           CONSTRAINED/PARTIAL result, services:start_mode_unchangeable) when the
 *                           unit is static, indirect, alias or generated
 *   set_start_mode failure: error|<message>
 *
 * macOS startup_type (C-1.12): derived from ONE bulk `launchctl print-disabled
 * system` call joined against the enumerated labels (services_macos_launchd.hpp)
 * -- never an N+1 `launchctl print` per service. One of exactly three honest
 * values: automatic (explicitly enabled), disabled, or unknown (no override
 * recorded) -- deliberately NOT Windows' 5-state taxonomy.
 */

#include <yuzu/plugin.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <format>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <win_sc_handle.hpp> // yuzu::win::ScHandle
#include <win_str.hpp>       // shared yuzu::win wide<->UTF-8 helpers (#1681)
#pragma comment(lib, "advapi32.lib")
#else
#include <sys/wait.h>
#endif

#if defined(__linux__) || defined(__APPLE__)
#include <unistd.h> // ::geteuid (the root-or-helper decision for set_start_mode)

#include <chrono>
#include <yuzu/agent/runner_status.hpp>     // yuzu::agent::forward_runner_failure (ABI4 result-status seam, ADR-3002)
#include <yuzu/agent/subprocess_runner.hpp> // yuzu::agent::run_bounded_subprocess / probe_tool_path (K-7/CDX-07, ADR-3002 rung 2)
#endif

#ifdef __APPLE__
#include "services_macos_launchd.hpp" // pure launchctl print-disabled parser (C-1.12)
#endif

#include "services_parsers.hpp" // yuzu::services::{parse_systemctl_list_units,parse_launchctl_list,is_safe_service_name} (Wave-2 PR2.2a, ADR-3002)
#include "services_set_start_mode.hpp" // the Linux set_start_mode body behind a runner seam (WP13)

namespace {

// is_safe_service_name now lives in services_parsers.hpp (yuzu::services) so
// the launchctl-list parser can share the same allowlist without depending
// on this .cpp's anonymous namespace -- pull it in unqualified so every
// existing call site here (do_set_start_mode's param check) keeps working.
using yuzu::services::is_safe_service_name;

#if defined(__linux__) || defined(__APPLE__)
// Outcome of run_tool(): the captured output PLUS the raw runner result, so
// a caller can inspect res.tool_ran/timed_out/exit_code/output_truncated
// itself (e.g. do_list, via forward_list_degrade below).
struct ToolOutcome {
    std::string output;
    yuzu::agent::SubprocessResult res;
};

// Direct-argv, shell-free replacement for the old `/bin/sh -c` hop (ADR-3002
// rung 2/review blocker: the original raw popen() here bypassed both the
// deadline and the fork lock; the shell hop that first replaced it is itself
// an unnecessary hop once every call site builds a clean argv). argv[0] is
// exec'd directly via the bounded, fork-lock-covered runner -- no shell in
// between, so no shell-quoting/injection surface. An empty/probe-miss argv
// (argv[0] empty) is reported the same way run_bounded_subprocess's own
// runtime-reject would (tool_ran=false, spawn_error) without attempting an
// OS call. The runner's own ~1 MiB sanity cap bounds a runaway/adversarial
// `systemctl`/`launchctl` output; stderr -> /dev/null is the runner's
// default (merge_stderr=false), matching the old `2>/dev/null` shell suffix.
ToolOutcome run_tool(std::vector<std::string> argv) {
    if (argv.empty() || argv.front().empty()) {
        return ToolOutcome{std::string{}, yuzu::agent::SubprocessResult{}};
    }
    auto res = yuzu::agent::run_bounded_subprocess(
        argv, yuzu::agent::SubprocessOptions{.deadline = std::chrono::seconds{20}});
    // A cut-short enumeration returns empty/partial output that parses as "0
    // services" — a silent false-negative. Warn so an operator can tell a
    // degraded enumeration from a genuinely empty one (sre-M1).
    if (res.timed_out || !res.tool_ran || res.output_truncated) {
        spdlog::warn("services: degraded run (timed_out={}, tool_ran={}, truncated={}): {}",
                     res.timed_out, res.tool_ran, res.output_truncated, argv.front());
    }
    std::string output = res.output;
    return ToolOutcome{std::move(output), std::move(res)};
}

// Forward a degraded run_tool() outcome through the ABI4 CC-07 result-status
// seam. run_tool() already spdlog::warns on timed_out/!tool_ran/
// output_truncated (a cut-short enumeration parses as "0 services" -- a
// silent false-negative, sre-M1), but a log line alone never reaches the
// operator: do_list must not report a degraded read as a clean success.
// list_read_failure (services_parsers.hpp) is the whole rule. Returns true iff
// a status was set -- callers must not let a later call overwrite an earlier
// degrade (matches network_actions_plugin.cpp's status_forwarded
// discipline for its two-subprocess flush_dns macOS leg).
bool forward_list_degrade(yuzu::CommandContext& ctx, const yuzu::agent::SubprocessResult& res) {
    const auto failure = yuzu::services::list_read_failure(res);
    if (!failure)
        return false;
    ctx.set_result_status(failure->status, failure->completeness, failure->provenance);
    return true;
}
#endif

#ifdef _WIN32

// Wide<->UTF-8 conversion now comes from the shared win_str.hpp (#1681): the old local
// wide_to_utf8 (NUL-terminated) / utf8_to_wide (explicit length) map onto from_wide /
// to_wide -- behaviour-identical for valid input.
using yuzu::win::from_wide;
using yuzu::win::to_wide;

const char* service_state_str(DWORD state) {
    switch (state) {
    case SERVICE_STOPPED:
        return "stopped";
    case SERVICE_START_PENDING:
        return "start_pending";
    case SERVICE_STOP_PENDING:
        return "stop_pending";
    case SERVICE_RUNNING:
        return "running";
    case SERVICE_CONTINUE_PENDING:
        return "continue_pending";
    case SERVICE_PAUSE_PENDING:
        return "pause_pending";
    case SERVICE_PAUSED:
        return "paused";
    default:
        return "unknown";
    }
}

const char* startup_type_str(DWORD start_type) {
    switch (start_type) {
    case SERVICE_AUTO_START:
        return "automatic";
    case SERVICE_BOOT_START:
        return "boot";
    case SERVICE_DEMAND_START:
        return "manual";
    case SERVICE_DISABLED:
        return "disabled";
    case SERVICE_SYSTEM_START:
        return "system";
    default:
        return "unknown";
    }
}

struct ServiceInfo {
    std::string name;
    std::string display_name;
    std::string status;
    std::string startup_type;
};

// `complete` is set only once the fill succeeded, so a failed enumeration is never
// reported as "no services".
std::vector<ServiceInfo> enumerate_services_win(bool running_only, bool& complete) {
    complete = false;
    std::vector<ServiceInfo> services;

    // Owned, so an allocation failure below leaks no handle.
    yuzu::win::ScHandle scm;
    scm.reset(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE));
    if (!scm)
        return services;

    DWORD bytes_needed = 0;
    DWORD service_count = 0;
    DWORD resume_handle = 0;

    // First call to get required buffer size
    EnumServicesStatusExW(scm.get(), SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                          running_only ? SERVICE_ACTIVE : SERVICE_STATE_ALL, nullptr, 0,
                          &bytes_needed, &service_count, &resume_handle, nullptr);

    std::vector<BYTE> buffer(bytes_needed);
    resume_handle = 0;

    if (!EnumServicesStatusExW(scm.get(), SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                               running_only ? SERVICE_ACTIVE : SERVICE_STATE_ALL, buffer.data(),
                               static_cast<DWORD>(buffer.size()), &bytes_needed, &service_count,
                               &resume_handle, nullptr)) {
        return services;
    }
    complete = true;

    auto* entries = reinterpret_cast<ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
    for (DWORD i = 0; i < service_count; ++i) {
        ServiceInfo si;
        si.name = from_wide(entries[i].lpServiceName);
        si.display_name = from_wide(entries[i].lpDisplayName);
        si.status = service_state_str(entries[i].ServiceStatusProcess.dwCurrentState);

        // Query startup type
        yuzu::win::ScHandle svc;
        svc.reset(OpenServiceW(scm.get(), entries[i].lpServiceName, SERVICE_QUERY_CONFIG));
        if (svc) {
            DWORD config_bytes = 0;
            QueryServiceConfigW(svc.get(), nullptr, 0, &config_bytes);
            std::vector<BYTE> config_buf(config_bytes);
            auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config_buf.data());
            if (QueryServiceConfigW(svc.get(), config, config_bytes, &config_bytes)) {
                si.startup_type = startup_type_str(config->dwStartType);
            } else {
                si.startup_type = "unknown";
            }
        } else {
            si.startup_type = "unknown";
        }

        services.push_back(std::move(si));
    }

    return services;
}

static_assert(yuzu::services::kWinErrorServiceDoesNotExist == ERROR_SERVICE_DOES_NOT_EXIST);
static_assert(yuzu::services::kWinServiceWin32 == SERVICE_WIN32);

// One `svc|` row for each watched name of `resolve` that the enumeration left out and that is a
// service all the same. False, with the result status set, when a name cannot be told.
bool write_unlisted_rows(yuzu::CommandContext& ctx, std::string_view resolve,
                         const std::vector<ServiceInfo>& listed) {
    std::vector<std::string> listed_names;
    for (const auto& s : listed)
        listed_names.push_back(s.name);
    const auto names = yuzu::services::windows_unlisted_names(resolve, listed_names);
    if (names.empty())
        return true;

    yuzu::win::ScHandle scm;
    scm.reset(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    bool whole = static_cast<bool>(scm);
    if (scm) {
        for (const auto& name : names) {
            yuzu::win::ScHandle svc;
            const auto wide = to_wide(name); // freed after GetLastError, not before it
            svc.reset(OpenServiceW(scm.get(), wide.c_str(), SERVICE_QUERY_STATUS));
            const DWORD open_error = svc ? ERROR_SUCCESS : GetLastError();
            SERVICE_STATUS_PROCESS status{};
            DWORD needed = 0;
            const bool status_read =
                svc &&
                QueryServiceStatusEx(svc.get(), SC_STATUS_PROCESS_INFO,
                                     reinterpret_cast<LPBYTE>(&status), sizeof(status), &needed);
            const DWORD read_error = svc && !status_read ? GetLastError() : open_error;
            switch (yuzu::services::windows_unlisted_verdict(open_error, status_read,
                                                             status.dwServiceType)) {
            case yuzu::services::WinUnlisted::listed:
                ctx.write_output(yuzu::services::windows_service_row(
                    name, name, service_state_str(status.dwCurrentState), "unknown"));
                break;
            case yuzu::services::WinUnlisted::unread:
                whole = false;
                spdlog::warn("services: watched service '{}' cannot be read (error {})", name,
                             read_error);
                break;
            case yuzu::services::WinUnlisted::absent:
                break;
            }
        }
    }
    if (!whole)
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "services:service_unreadable");
    return whole;
}

#elif defined(__linux__)

using ServiceInfo = yuzu::services::SystemdUnitEntry;

// out_res (out) receives the raw runner result of the list-units call so the
// caller (do_list) can detect a degraded enumeration (timed out, spawn
// failed, or output truncated) and forward an honest non-success status
// instead of reporting an empty/partial list as a clean success.
std::vector<ServiceInfo> enumerate_services_linux(bool running_only,
                                                   yuzu::agent::SubprocessResult& out_res,
                                                   bool& whole) {
    // services/enumerate_services_linux#1 (docs/agent-spawn-sink-manifest.md)
    // Resolve the tool across the two absolute paths systemctl actually
    // lives at across distros (mirrors the installed sudoers grant, which
    // covers both /usr/bin/systemctl and /bin/systemctl -- see
    // scripts/install-agent-user.sh -- and the users_plugin.cpp precedent
    // for probe_tool_path's candidate-list shape).
    auto systemctl_path = yuzu::agent::probe_tool_path({"/usr/bin/systemctl", "/bin/systemctl"});

    std::vector<std::string> argv;
    if (!systemctl_path.empty()) {
        argv = {systemctl_path, "list-units", "--type=service",
                running_only ? "--state=running" : "--all", "--no-pager", "--no-legend",
                "--plain"};
    }

    // Bounded, fork-lock-covered, shell-free argv exec (ADR-3002 rung 2): no
    // `/bin/sh -c` hop, no shell-string interpolation -- systemctl is exec'd
    // directly with each flag its own argv element. Parsing is pure
    // (services_parsers.hpp), unit-testable independent of the runner.
    auto outcome = run_tool(std::move(argv));
    out_res = outcome.res;
    return yuzu::services::parse_systemctl_list_units(outcome.output, &whole);
}

// The second read of `list`, for the names its `resolve` parameter carries: one `svc|` row for each
// installed unit asked about that `list-units` did not print, then one `alias|<name>|<unit>` row for
// each other name systemd gives a unit asked about. True when nothing was asked or the
// answer is whole; false, with the result status set, when it is not.
bool write_alias_rows(yuzu::CommandContext& ctx, std::string_view resolve,
                      const std::vector<ServiceInfo>& listed) {
    const auto units = yuzu::services::systemd_resolve_units(resolve);
    if (units.empty())
        return true;
    // services/write_alias_rows#1 (docs/agent-spawn-sink-manifest.md)
    auto systemctl_path = yuzu::agent::probe_tool_path({"/usr/bin/systemctl", "/bin/systemctl"});
    auto outcome = run_tool(yuzu::services::systemctl_show_names_argv(systemctl_path, units));
    if (forward_list_degrade(ctx, outcome.res))
        return false;
    const auto show = yuzu::services::parse_systemctl_show_names(outcome.output, units);
    if (!show) {
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              "services:alias_read_incomplete");
        return false;
    }
    for (const auto& s : yuzu::services::systemd_unlisted_units(show->installed, listed))
        ctx.write_output(yuzu::services::systemd_service_row(s.name, s.status, s.description));
    for (const auto& a : show->aliases)
        ctx.write_output(yuzu::services::systemd_alias_row(a.name, a.unit));
    return true;
}

#elif defined(__APPLE__)

struct ServiceInfo {
    std::string label;
    std::string pid;
    std::string status;
    std::string startup_type; // honest automatic|disabled|unknown (C-1.12); never Windows' 5-state taxonomy
};

// The defensive row cap is yuzu::services::kMaxServiceRows (services_parsers.hpp).

// total_seen (out) receives the number of services that passed all filters
// (label allowlist + running_only) BEFORE the yuzu::services::kMaxServiceRows
// cap, so the caller can emit an honest truncation sentinel when rows were
// dropped. list_res/disabled_res (out) receive the raw runner results of the
// two `launchctl` calls below so the caller (do_list) can detect a degraded
// enumeration and forward an honest non-success status instead of reporting
// an empty/partial list as a clean success. malformed (out) receives
// services_parsers.hpp's structural verdict on the `launchctl list` capture
// (CA-1, governance A0 round-4): a truncated/zero-line/garbled-header
// capture must never be reported as a genuine "0 services" answer, so the
// caller must check this the same way it already checks list_res/disabled_res.
std::vector<ServiceInfo> enumerate_services_macos(bool running_only, std::string_view resolve,
                                                  std::size_t& total_seen,
                                                  yuzu::agent::SubprocessResult& list_res,
                                                  yuzu::agent::SubprocessResult& disabled_res,
                                                  bool& malformed) {
    total_seen = 0;
    malformed = false;
    std::vector<ServiceInfo> services;

    // services/enumerate_services_macos#1 (docs/agent-spawn-sink-manifest.md)
    // launchctl lives at exactly one absolute path on macOS (no /usr/bin
    // alternative, unlike systemctl's cross-distro split) -- probe_tool_path
    // still verifies it exists+is executable before trusting it into argv[0],
    // same as every other Wave-2-migrated call site.
    auto launchctl_path = yuzu::agent::probe_tool_path({"/bin/launchctl"});

    // Bounded + fork-lock-covered, shell-free argv exec (ADR-3002 rung 2):
    // the whole `launchctl list` output is captured through the shared
    // runner, then parsed by the pure parser in services_parsers.hpp.
    std::vector<std::string> list_argv;
    if (!launchctl_path.empty()) {
        list_argv = {launchctl_path, "list"};
    }
    auto list_outcome = run_tool(std::move(list_argv));
    list_res = list_outcome.res;

    auto parsed = yuzu::services::parse_launchctl_list(
        list_outcome.output, running_only, yuzu::services::kMaxServiceRows, resolve);
    total_seen = parsed.total_seen;
    malformed = parsed.malformed;
    services.reserve(parsed.services.size());
    for (auto& entry : parsed.services) {
        services.push_back(ServiceInfo{std::move(entry.label), std::move(entry.pid),
                                       std::move(entry.status), /*startup_type=*/{}});
    }

    // services/enumerate_services_macos#2 (docs/agent-spawn-sink-manifest.md)
    // P15 (verified): ONE bulk `launchctl print-disabled system` call for the
    // enabled/disabled map of ALL services, joined below -- NOT an N+1
    // `launchctl print system/<label>` per service (hundreds of services would
    // mean hundreds of subprocess spawns). services_macos_launchd.hpp
    // re-validates every label (is_safe_launchd_label, same allowlist as
    // is_safe_service_name above) before trusting it as a join key, so an
    // unparseable/hostile label just yields "unknown".
    std::vector<std::string> disabled_argv;
    if (!launchctl_path.empty()) {
        disabled_argv = {launchctl_path, "print-disabled", "system"};
    }
    auto disabled_outcome = run_tool(std::move(disabled_argv));
    disabled_res = disabled_outcome.res;
    auto disabled_map = yuzu::services_macos::parse_print_disabled(disabled_outcome.output);
    for (auto& si : services) {
        si.startup_type = yuzu::services_macos::startup_type_for(disabled_map, si.label);
    }

    return services;
}

#endif

// ── Shared helpers ──────────────────────────────────────────────────────────

/// Run argv via the bounded, fork-lock-covered runner and return its raw
/// SubprocessResult -- shell-free (ADR-3002 rung 2): argv[0] is exec'd
/// directly, no `/bin/sh -c` hop. stdout is drained-and-discarded by the
/// runner (mutating callers here only need the exit code / termination
/// reason). An empty/probe-miss argv is rejected the same way
/// run_bounded_subprocess's own runtime-reject would (a default-constructed
/// SubprocessResult: tool_ran=false, termination_reason=spawn_error, no OS
/// call attempted). Returning the full result (not just a collapsed exit
/// code) lets a mutating call site distinguish "the tool ran and exited
/// nonzero" from "the runner itself never produced a real exit"
/// (spawn_error/deadline/cancelled/signaled) and forward the latter through
/// the ABI4 result-status seam via yuzu::agent::forward_runner_failure --
/// exactly the pattern network_actions_plugin.cpp's mutating call sites use.
#if defined(__linux__) || defined(__APPLE__)
yuzu::agent::SubprocessResult run_command(const std::vector<std::string>& argv,
                                         bool merge_stderr = true) {
    if (argv.empty() || argv.front().empty())
        return yuzu::agent::SubprocessResult{};
    // merge_stderr=true (matching network_actions_plugin.cpp's Linux
    // flush_dns): without it, a `sudo -n` denial ("a password is required")
    // is discarded to /dev/null and indistinguishable from a genuine
    // systemctl/launchctl failure -- a realistic gap during a pilot
    // enrollment before the sudoers grant lands. The captured output is
    // threaded into the caller's error message via decide_set_start_mode_
    // outcome (services_parsers.hpp).
    return yuzu::agent::run_bounded_subprocess(
        argv, yuzu::agent::SubprocessOptions{.deadline = std::chrono::seconds{20},
                                             .merge_stderr = merge_stderr});
}
#endif

// ── set_start_mode — platform implementations ──────────────────────────────

#ifdef _WIN32

/// Convert a mode string ("automatic", "manual", "disabled") to a Windows
/// SERVICE_* start-type constant.  Returns 0xFFFFFFFF on invalid input.
DWORD mode_to_start_type(std::string_view mode) {
    if (mode == "automatic")
        return SERVICE_AUTO_START;
    if (mode == "manual")
        return SERVICE_DEMAND_START;
    if (mode == "disabled")
        return SERVICE_DISABLED;
    return 0xFFFFFFFF;
}

int do_set_start_mode_win(yuzu::CommandContext& ctx, std::string_view name, std::string_view mode) {
    DWORD start_type = mode_to_start_type(mode);
    if (start_type == 0xFFFFFFFF) {
        ctx.write_output(std::format("error|invalid mode '{}': must be automatic, manual, or disabled", mode));
        return 1;
    }

    auto wide_name = to_wide(name);

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        ctx.write_output(
            std::format("error|failed to open Service Control Manager (err={})", GetLastError()));
        return 1;
    }

    SC_HANDLE svc = OpenServiceW(scm, wide_name.c_str(), SERVICE_CHANGE_CONFIG);
    if (!svc) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) {
            ctx.write_output(std::format("error|service '{}' not found", name));
        } else if (err == ERROR_ACCESS_DENIED) {
            ctx.write_output(std::format("error|access denied changing service '{}'", name));
        } else {
            ctx.write_output(std::format("error|failed to open service '{}' (err={})", name, err));
        }
        return 1;
    }

    BOOL ok = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, start_type, SERVICE_NO_CHANGE, nullptr,
                                   nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    DWORD err = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    if (!ok) {
        ctx.write_output(
            std::format("error|ChangeServiceConfig failed for '{}' (err={})", name, err));
        return 1;
    }

    ctx.write_output("status|ok");
    ctx.write_output(std::format("service|{}", name));
    ctx.write_output(std::format("mode|{}", mode));
    return 0;
}

#elif defined(__linux__)

int do_set_start_mode_linux(yuzu::CommandContext& ctx, std::string_view name,
                            std::string_view mode) {
    auto systemctl_path = yuzu::agent::probe_tool_path({"/usr/bin/systemctl", "/bin/systemctl"});
    if (systemctl_path.empty()) {
        ctx.write_output("error|systemctl not found on this system");
        return 1;
    }

    // services/set_start_mode_linux#1 (docs/agent-spawn-sink-manifest.md)
    // Privileged mutation, Decision-8 canonical form (ADR-3002, sudo_argv.hpp). A non-root agent
    // does not run systemctl itself: scripts/install-agent-user.sh grants it exactly one program
    // as root for this, the helper yuzu-svc-helper (no argument, no wildcard in sudoers), and
    // systemctl_set_start_mode_argv (services_parsers.hpp) builds the argv that has the helper
    // run `systemctl <verb> -- <name>` under `sudo -n --`. The helper checks the name against
    // the same character class as is_safe_service_name and runs systemctl with an argument list
    // it builds itself. A root agent has no grant to bound and runs systemctl directly, with the
    // same `--`: is_safe_service_name allows a LEADING '-' in `name` (needed for e.g.
    // "-foo"-shaped unit names to reach the pipe-delimited protocol unmangled), so without "--"
    // a crafted name could still be parsed as a systemctl flag even though there is no shell
    // involved. The choice is the euid alone, the static decision sudo_wrap makes; there is no
    // probe for the helper and no fallback to the old form, so a host provisioned without this
    // build's installer fails with sudo's own message (docs/agent-privilege-model.md).
    //
    // Mode -> systemctl verb:
    //   automatic -> enable  (starts at boot)
    //   manual    -> disable (available but not started at boot)
    //   disabled  -> mask    (cannot be started at all)
    const bool euid_is_root = ::geteuid() == 0;
    return yuzu::services::set_start_mode_linux(
        ctx,
        [](const std::vector<std::string>& a, bool merge_stderr = true) {
            return run_command(a, merge_stderr);
        },
        [&ctx](const yuzu::agent::SubprocessResult& r) { yuzu::agent::forward_runner_failure(ctx, r); },
        systemctl_path, name, mode, euid_is_root);
}

#elif defined(__APPLE__)

int do_set_start_mode_macos(yuzu::CommandContext& ctx, std::string_view name,
                            std::string_view mode) {
    // launchctl enable/disable operates on service targets.
    // We target the system domain: system/<label>.
    //
    // launchd has no third "manual" (start-on-demand-only) state -- it is a
    // binary enabled/disabled, which is exactly why "list"/"running" only
    // ever report startup_type as automatic|disabled|unknown (C-1.12, see
    // file header). Silently mapping "manual" onto "disabled" here while
    // echoing back the requested "manual" mode would report a value that a
    // subsequent "list" can never confirm (BR-03: state-changing action
    // reporting a mode the platform cannot actually represent). Reject it
    // honestly instead of misrepresenting the effective state.
    auto launchctl_path = yuzu::agent::probe_tool_path({"/bin/launchctl"});
    if (launchctl_path.empty()) {
        ctx.write_output("error|launchctl not found on this system");
        return 1;
    }

    // services/set_start_mode_macos#1 (docs/agent-spawn-sink-manifest.md)
    // Privileged mutation, Decision-8 canonical form (ADR-3002, sudo_argv.hpp). A non-root agent
    // does not run launchctl itself: scripts/install-agent-user.sh grants it exactly one program
    // as root for this, the helper yuzu-svc-helper (no argument, no wildcard in sudoers), and
    // launchctl_set_start_mode_argv (services_parsers.hpp) builds the argv that has the helper
    // run `launchctl <verb> system/<name>` under `sudo -n --`. The helper checks the name against
    // the same character class as is_safe_service_name and runs launchctl with an argument list
    // it builds itself. A root agent has no grant to bound and runs launchctl directly. No
    // systemctl-style "--" is needed: "system/<name>" is never itself leading-hyphen (it always
    // starts with the literal "system/" prefix), so launchctl can never mistake it for a flag
    // regardless of what `name` contains. The choice is the euid alone, the static decision
    // sudo_wrap makes; there is no probe for the helper and no fallback to the old form, so a
    // host provisioned without this build's installer fails with sudo's own message
    // (docs/agent-privilege-model.md). The plugin runs no launchctl bootstrap or bootout.
    const bool euid_is_root = ::geteuid() == 0;
    std::vector<std::string> argv;
    if (mode == "automatic") {
        argv = yuzu::services::launchctl_set_start_mode_argv(launchctl_path, "enable", name,
                                                             euid_is_root);
    } else if (mode == "disabled") {
        argv = yuzu::services::launchctl_set_start_mode_argv(launchctl_path, "disable", name,
                                                             euid_is_root);
    } else if (mode == "manual") {
        ctx.write_output(
            "error|mode 'manual' is not supported on macOS: launchd has no manual/auto "
            "distinction, only enabled (automatic) and disabled -- use 'automatic' or "
            "'disabled'");
        return 1;
    } else {
        ctx.write_output(
            std::format("error|invalid mode '{}': must be automatic, manual, or disabled", mode));
        return 1;
    }

    auto res = run_command(argv);
    // Same distinguishable-status discipline as the Linux leg above: a
    // deadline-killed/cancelled/spawn-failed launchctl invocation must
    // report a real CONSTRAINED/UNAVAILABLE status, not a bare "exit=-1".
    auto outcome = yuzu::services::decide_set_start_mode_outcome("launchctl", name, res);
    if (outcome.runner_failed) {
        yuzu::agent::forward_runner_failure(ctx, res);
    }
    if (!outcome.ok) {
        ctx.write_output(outcome.message);
        return 1;
    }

    ctx.write_output("status|ok");
    ctx.write_output(std::format("service|{}", name));
    ctx.write_output(std::format("mode|{}", mode));
    return 0;
}

#endif

// ── ABI4 capability declarations (#2204) ────────────────────────────────────
//
// windows: EnumServicesStatusExW/QueryServiceConfigW/ChangeServiceConfigW --
// native Win32 Service Control Manager API throughout, rung 1.
// linux: systemctl (list-units / enable|disable|mask|unmask) via
// run_bounded_subprocess(argv, ...) -- shell-free, direct argv[0] exec, no
// `/bin/sh -c` hop. The read-only list-units enumeration is rung 2 (ADR-3002).
// enable/disable/mask/unmask run through the root-owned yuzu-svc-helper under
// sudo (matching the installed sudoers grant; a root agent runs systemctl
// itself). The helper is a `#!/bin/sh` script, and a site's rung is set by the
// deepest interpreter intentionally invoked (ADR-3002 Decision 5), so
// set_start_mode is a governed rung-3 interpreter site, registered in
// docs/agent-spawn-sink-manifest.md.
// macos: launchctl (list, print-disabled, enable|disable) via the same
// shell-free runner path -- rung 2 for the reads, rung 3 for enable|disable
// through yuzu-svc-helper under sudo, as on linux; the macOS startup_type
// leg specifically is the bulk `launchctl print-disabled system` parse in
// services_macos_launchd.hpp.
const YuzuActionDescriptor kActionDescriptors[] = {
    {"list",
     /* linux   = */
     {YUZU_SUPPORT_SUPPORTED, 2,
      "runner argv 'systemctl list-units', plus 'systemctl show --property=Id,Names' with resolve",
      nullptr},
     /* macos   = */ {YUZU_SUPPORT_SUPPORTED, 2, "runner argv 'launchctl list'", nullptr},
     /* windows = */ {YUZU_SUPPORT_SUPPORTED, 1, "win32_service_api", nullptr}},
    {"running",
     /* linux   = */ {YUZU_SUPPORT_SUPPORTED, 2, "runner argv 'systemctl list-units'", nullptr},
     /* macos   = */ {YUZU_SUPPORT_SUPPORTED, 2, "runner argv 'launchctl list'", nullptr},
     /* windows = */ {YUZU_SUPPORT_SUPPORTED, 1, "win32_service_api", nullptr}},
    {"set_start_mode",
     /* linux   = */
     {YUZU_SUPPORT_SUPPORTED, 3,
      "sh: the root-owned yuzu-svc-helper, runner argv 'sudo -n -- yuzu-svc-helper systemctl "
      "enable|disable|mask|unmask' (a root agent runs systemctl directly)",
      "CONSTRAINED/PARTIAL (services:start_mode_unchangeable) for static, indirect, alias or "
      "generated units; CONSTRAINED/PARTIAL (services:start_mode_runtime_mask) for a unit masked "
      "for this boot only; CONSTRAINED/PARTIAL (services:start_mode_prior_unreadable) when the unit's prior state cannot be read"},
     /* macos   = */
     {YUZU_SUPPORT_SUPPORTED, 3,
      "sh: the root-owned yuzu-svc-helper, runner argv 'sudo -n -- yuzu-svc-helper launchctl "
      "enable|disable' (a root agent runs launchctl directly)",
      nullptr},
     /* windows = */ {YUZU_SUPPORT_SUPPORTED, 1, "win32_service_api", nullptr}},
};

} // namespace

class ServicesPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "services"; }
    std::string_view version() const noexcept override { return "0.2.0"; }
    std::string_view description() const noexcept override {
        return "System services — enumerate, query, and configure service startup types";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"list", "running", "set_start_mode", nullptr};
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

    int execute(yuzu::CommandContext& ctx, std::string_view action, yuzu::Params params) override {
        if (action == "list") {
            return do_list(ctx, false, params.get("resolve"));
        }
        if (action == "running") {
            return do_list(ctx, true);
        }
        if (action == "set_start_mode") {
            return do_set_start_mode(ctx, params);
        }

        ctx.write_output(std::format("unknown action: {}", action));
        return 1;
    }

private:
    int do_set_start_mode(yuzu::CommandContext& ctx, yuzu::Params params) {
        auto name = params.get("name");
        auto mode = params.get("mode");

        if (name.empty()) {
            ctx.write_output("error|missing required parameter: name");
            return 1;
        }
        if (mode.empty()) {
            ctx.write_output("error|missing required parameter: mode");
            return 1;
        }
        if (!is_safe_service_name(name)) {
            ctx.write_output("error|invalid service name: only alphanumeric, hyphens, "
                             "underscores, dots, and @ are allowed");
            return 1;
        }
        if (mode != "automatic" && mode != "manual" && mode != "disabled") {
            ctx.write_output(
                std::format("error|invalid mode '{}': must be automatic, manual, or disabled",
                            mode));
            return 1;
        }

#ifdef _WIN32
        return do_set_start_mode_win(ctx, name, mode);
#elif defined(__linux__)
        return do_set_start_mode_linux(ctx, name, mode);
#elif defined(__APPLE__)
        return do_set_start_mode_macos(ctx, name, mode);
#else
        ctx.write_output("error|unsupported platform");
        return 1;
#endif
    }

    // `resolve` carries the watched names: Linux asks systemd about each, Windows opens each one
    // the enumeration left out, macOS lists a watched label outside the label allowlist.
    int do_list(yuzu::CommandContext& ctx, bool running_only,
                [[maybe_unused]] std::string_view resolve = {}) {
#ifdef _WIN32
        bool complete = false;
        auto services = enumerate_services_win(running_only, complete);
        if (!complete) {
            ctx.set_result_status(YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_PARTIAL,
                                  "services:enumeration_failed");
            return 1;
        }
        for (const auto& s : services) {
            ctx.write_output(yuzu::services::windows_service_row(s.name, s.display_name, s.status,
                                                                 s.startup_type));
        }
        if (!write_unlisted_rows(ctx, resolve, services))
            return 1;
#elif defined(__linux__)
        yuzu::agent::SubprocessResult list_res;
        bool whole = true;
        auto services = enumerate_services_linux(running_only, list_res, whole);
        // A timed-out/spawn-failed/truncated systemctl run must not be
        // reported as a clean empty/partial success -- forward the honest
        // degrade status before writing whatever rows were parsed.
        bool degraded = forward_list_degrade(ctx, list_res);
        if (!degraded && !whole) {
            ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                                  "services:malformed_unit_list");
            degraded = true;
            spdlog::warn("services: damaged row in the systemctl list-units output");
        }
        for (const auto& s : services) {
            ctx.write_output(
                yuzu::services::systemd_service_row(s.name, s.status, s.description));
        }
        if (!degraded)
            degraded = !write_alias_rows(ctx, resolve, services);
        if (degraded)
            return 1;
#elif defined(__APPLE__)
        std::size_t total_seen = 0;
        bool malformed = false;
        yuzu::agent::SubprocessResult list_res, disabled_res;
        auto services =
            enumerate_services_macos(running_only, resolve, total_seen, list_res, disabled_res,
                                     malformed);
        // Same honest-degrade discipline as Linux above, across BOTH
        // launchctl calls (list + print-disabled) -- never let the second
        // check overwrite an earlier degrade (status_forwarded discipline).
        // A structurally malformed capture (CA-1, governance A0 round-4) is
        // checked right after the list_res degrade check, before
        // disabled_res: `launchctl list` itself ran and exited cleanly in
        // this case (list_res carries no runner-level failure), so only the
        // parser's own malformed verdict can catch it.
        bool degraded = forward_list_degrade(ctx, list_res);
        if (!degraded && malformed) {
            ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                                  "services:malformed_launchctl_capture");
            degraded = true;
            spdlog::warn("services: damaged launchctl list output");
        }
        if (!degraded)
            degraded = forward_list_degrade(ctx, disabled_res);
        for (const auto& s : services) {
            ctx.write_output(
                yuzu::services::launchd_service_row(s.label, s.pid, s.status, s.startup_type));
        }
        if (total_seen > yuzu::services::kMaxServiceRows) {
            // Honest truncation sentinel: more services qualified than the row
            // cap kept, so the list above is incomplete. A job may be labelled
            // "__truncated__": the cap row is told apart by its `-` startup column.
            // total_seen rides in the status slot.
            ctx.write_output(yuzu::services::launchd_service_row("__truncated__", "-",
                                                                 std::to_string(total_seen), "-"));
        }
        if (degraded)
            return 1;
        if (total_seen > yuzu::services::kMaxServiceRows) {
            ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                                  "services:row_cap");
            return 0;
        }
#else
        ctx.write_output("error|unsupported platform");
        return 1;
#endif
        // A clean, complete read is declared: a service is absent only from such a list.
        ctx.set_result_status(YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, "");
        return 0;
    }
};

YUZU_PLUGIN_EXPORT(ServicesPlugin)
