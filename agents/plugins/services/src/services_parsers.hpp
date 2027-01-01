/**
 * services_parsers.hpp — pure output parsers for the services plugin's
 * Linux (`systemctl list-units`) and macOS (`launchctl list`) enumeration
 * paths (Wave-2 PR2.2a, ADR-3002 acquisition-ladder migration, rung 2/3).
 *
 * Header-only, no I/O: services_plugin.cpp owns running systemctl/launchctl
 * through the bounded, shell-free runner (yuzu::agent::run_bounded_subprocess)
 * and hands this header the captured stdout, so every parser here is
 * unit-testable directly against fixture text with no live systemctl/
 * launchctl dependency (see tests/unit/test_services_parsers.cpp).
 *
 * The fixtures in that test file are hand-constructed-but-format-accurate —
 * built from the documented `systemctl list-units --no-legend` and
 * `launchctl list` column layouts, not a live capture from a running host.
 *
 * Mirrors the split services_macos_launchd.hpp already established in this
 * package (parse_print_disabled / startup_type_for): a pure parser header
 * the plugin .cpp includes and feeds captured text, kept independent of the
 * .cpp's anonymous namespace so it stays separately includable/testable.
 *
 * macOS's parse_launchctl_list() (governance A0 round-4, CA-1/pd-6) no
 * longer runs its own independent tab-split/header-skip loop: it converges
 * onto the shared raw row decoder + structural validator
 * (agents/shared/launchctl_list.hpp, the same A0 lift Echo's
 * echo_service_parsers.hpp already converged onto), which is the ONLY thing
 * this file's former copy was missing -- a header-shape check and an
 * empty-input check. Without either, a truncated/zero-line `launchctl list`
 * capture parsed as a clean "0 services" success, the identical defect class
 * UP2-2 (round 2) fixed for Echo at HIGH. See parse_launchctl_list's own doc
 * comment below for the mapping details.
 */
#pragma once

#include <launchctl_list.hpp> // yuzu::shared::{LaunchctlRow,LaunchctlParseResult,parse_launchctl_list}
#include <protection_row_schema.hpp> // yuzu::shared::protection_service_name_ok
#include <sudo_argv.hpp>      // yuzu::shared::sudo_wrap (the portable two-argument form)

#include <yuzu/agent/runner_status.hpp>     // yuzu::agent::classify_runner_failure
#include <yuzu/agent/subprocess_runner.hpp> // yuzu::agent::SubprocessResult

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <utility> // std::move
#include <vector>

namespace yuzu::services {

/// Validate a service name / launchd label before trusting it into the
/// pipe-delimited plugin protocol, into a shell-free argv element, or as a
/// startup_type_for() join key. Allows alphanumeric, hyphens, underscores,
/// dots, and '@' (systemd template instances like getty@tty1.service).
///
/// Own copy, independent of services_macos_launchd.hpp's
/// is_safe_launchd_label (identical character class) — same rationale as
/// that header's own comment: each header stays self-contained and
/// independently testable rather than depending on the other.
///
/// NOTE: this allowlist permits a LEADING '-' (e.g. "-foo"), which is safe
/// for the pipe-delimited protocol but NOT safe as a bare argv element to a
/// tool that parses leading-hyphen arguments as flags — callers passing a
/// validated name into systemctl/launchctl argv must still separate it with
/// an explicit "--" argv element (see services_plugin.cpp's set_start_mode
/// argv construction).
inline bool is_safe_service_name(std::string_view name) {
    if (name.empty() || name.size() > 256)
        return false;
    for (char c : name) {
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-' && c != '_' && c != '.' &&
            c != '@') {
            return false;
        }
    }
    return true;
}

// ── Linux set_start_mode: the start-mode readback (WP13 / UP11) ──────────

/// Does `systemctl is-enabled`'s first output line show that the requested start mode took
/// effect (WP13 governance UP11)? A privileged helper that exits 0 without acting (an empty or
/// replaced file) must not be reported as success, so the state must be a member of a CLOSED set
/// per requested mode; anything else (empty, `not-found`, `bad`, `transient`, `linked`, or
/// diagnostic text such as "Failed to connect to bus") is NOT a match (fail closed).
///
/// Derivation from systemctl's documented `is-enabled` states (systemctl(1)): `enabled`,
/// `enabled-runtime`, `linked`, `linked-runtime`, `alias`, `masked`, `masked-runtime`, `static`,
/// `indirect`, `disabled`, `generated`, `transient`, `bad`, `not-found`. `static`, `indirect`,
/// `alias` and `generated` units have no [Install] enablement a verb can change, and
/// `systemctl enable|disable` exits 0 for them, so they are the legitimate end state of either
/// verb. The verbs the helper runs (`enable`, `disable`, `mask`) are PERSISTENT, so after a real
/// one the state is `enabled` / `disabled` / `masked`; a `-runtime` state (`enabled-runtime`,
/// `masked-runtime`) lives under /run and means the helper did NOT act, so it never matches.
/// `linked*` and `transient` are not end states of enable, disable or mask.
///   automatic -> enabled, static, indirect, alias, generated
///   manual    -> disabled, static, indirect, alias, generated
///   disabled  -> masked
[[nodiscard]] inline bool start_mode_took_effect(std::string_view mode, std::string_view state) {
    while (!state.empty() && (state.back() == '\n' || state.back() == '\r' || state.back() == ' '))
        state.remove_suffix(1);
    if (const auto nl = state.find('\n'); nl != std::string_view::npos)
        state = state.substr(0, nl);
    if (state.empty())
        return false;
    const bool unchangeable = state == "static" || state == "indirect" || state == "alias" ||
                              state == "generated";
    if (mode == "automatic")
        return unchangeable || state == "enabled";
    if (mode == "manual")
        return unchangeable || state == "disabled";
    if (mode == "disabled")
        return state == "masked";
    return false;
}

/// True for the states no verb can change (`static`, `indirect`, `alias`, `generated`): a unit
/// there is accepted for either mode but does NOT auto-start because of it, so the action
/// reports the state back to the caller.
[[nodiscard]] inline bool start_state_is_unchangeable(std::string_view state) {
    while (!state.empty() && (state.back() == '\n' || state.back() == '\r' || state.back() == ' '))
        state.remove_suffix(1);
    if (const auto nl = state.find('\n'); nl != std::string_view::npos)
        state = state.substr(0, nl);
    return state == "static" || state == "indirect" || state == "alias" || state == "generated";
}

/// The read-back as a whole: the `is-enabled` command itself must have RUN to completion (a
/// spawn failure, deadline, cancel or signal is not a match) and its state must match. Its exit
/// code is not required to be 0: `is-enabled` exits non-zero for `disabled` and `masked`.
[[nodiscard]] inline bool start_mode_readback_matches(std::string_view mode,
                                                      const yuzu::agent::SubprocessResult& res) {
    if (!res.tool_ran || res.timed_out || yuzu::agent::classify_runner_failure(res).has_value())
        return false;
    return start_mode_took_effect(mode, res.output);
}

/// The plan for `automatic` and `manual`: `enable` and `disable` both fail on a masked unit, so a
/// best-effort `unmask` runs first. `disabled` (mask) never unmasks.
[[nodiscard]] inline bool start_mode_needs_unmask(std::string_view mode) {
    return mode == "automatic" || mode == "manual";
}

/// A prior `is-enabled` first line that shows the unit was masked PERSISTENTLY (exactly
/// `masked`): the one state a failed change may restore with the helper's `mask`.
[[nodiscard]] inline bool start_state_is_masked(std::string_view state) {
    while (!state.empty() && (state.back() == '\n' || state.back() == '\r' || state.back() == ' '))
        state.remove_suffix(1);
    if (const auto nl = state.find('\n'); nl != std::string_view::npos)
        state = state.substr(0, nl);
    return state == "masked";
}

/// The prior `is-enabled` read of a change that unmasks first: it must have RUN to completion (no
/// spawn failure, deadline, cancel or signal) and its first line must be one of systemctl's
/// documented states (systemctl(1): enabled, enabled-runtime, linked, linked-runtime, alias,
/// masked, masked-runtime, static, indirect, disabled, generated, transient, bad, not-found).
/// Its exit status is not required to be 0 (`is-enabled` exits non-zero for most states). Anything
/// else leaves "is the unit masked?" unknown.
[[nodiscard]] inline bool start_prior_state_known(const yuzu::agent::SubprocessResult& res) {
    if (!res.tool_ran || res.timed_out || yuzu::agent::classify_runner_failure(res).has_value())
        return false;
    std::string_view state = res.output;
    while (!state.empty() && (state.back() == '\n' || state.back() == '\r' || state.back() == ' '))
        state.remove_suffix(1);
    if (const auto nl = state.find('\n'); nl != std::string_view::npos)
        state = state.substr(0, nl);
    for (std::string_view k :
         {"enabled", "enabled-runtime", "linked", "linked-runtime", "alias", "masked", "masked-runtime",
          "static", "indirect", "disabled", "generated", "transient", "bad", "not-found"})
        if (state == k)
            return true;
    return false;
}

/// A prior state of `masked-runtime`: masked under /run for this boot only. The helper's `unmask`
/// removes a PERSISTENT mask only, so `enable`/`disable` would fail on such a unit and a re-mask
/// would write a persistent mask the unit never had; `automatic` and `manual` are refused up front
/// (nothing is unmasked or re-masked) with a typed CONSTRAINED status.
[[nodiscard]] inline bool start_state_is_runtime_masked(std::string_view state) {
    while (!state.empty() && (state.back() == '\n' || state.back() == '\r' || state.back() == ' '))
        state.remove_suffix(1);
    if (const auto nl = state.find('\n'); nl != std::string_view::npos)
        state = state.substr(0, nl);
    return state == "masked-runtime";
}

/// Re-mask after a failed change: the unmask before `enable`/`disable` removed a restriction, so
/// when the change then fails the unit must not be left LESS restricted than it was found. Only
/// when this call unmasked a unit it saw masked (`was_masked` comes from a readback taken before
/// the unmask; an unreadable prior state is not masked, never guessed) and the change did not
/// take effect.
[[nodiscard]] inline bool start_mode_should_remask(std::string_view mode, bool was_masked,
                                                   bool change_succeeded) {
    return start_mode_needs_unmask(mode) && was_masked && !change_succeeded;
}

/// Why the subprocess read behind `list` or `running` is not the whole answer, or nullopt when it
/// is: the runner's own failure, then output cut at the runner's byte cap, then a non-zero exit.
[[nodiscard]] inline std::optional<yuzu::agent::RunnerFailureStatus>
list_read_failure(const yuzu::agent::SubprocessResult& res) {
    if (const auto f = yuzu::agent::classify_runner_failure(res))
        return f;
    if (res.output_truncated)
        return yuzu::agent::RunnerFailureStatus{YUZU_RESULT_STATUS_CONSTRAINED,
                                                YUZU_RESULT_COMPLETENESS_PARTIAL,
                                                "services:output_truncated"};
    if (res.exit_code != 0)
        return yuzu::agent::RunnerFailureStatus{YUZU_RESULT_STATUS_UNAVAILABLE,
                                                YUZU_RESULT_COMPLETENESS_PARTIAL,
                                                "services:tool_failed"};
    return std::nullopt;
}

// The `svc|` row of `list` and `running`, one function per OS. The reader on the other side is
// watched_service_rows (agents/core/src/sync_source_protection.cpp), the `protection` daily-sync
// source: it splits at every '|', takes the name from column 1 (the `svc` tag is column 0) and
// whether the service runs from the column before the last (Windows, status), column 2 (systemd,
// SUB state) or column 2 (launchd, pid).

/// A '|', CR or LF in the name or the display name is written as '?', so one service is one
/// line of five columns. '?' is outside the watched-name grammar.
[[nodiscard]] inline std::string windows_service_row(std::string_view name,
                                                     std::string_view display_name,
                                                     std::string_view status,
                                                     std::string_view startup_type) {
    const auto column = [](std::string_view in) {
        std::string out{in};
        std::ranges::replace_if(
            out, [](char c) { return c == '|' || c == '\r' || c == '\n'; }, '?');
        return out;
    };
    return std::format("svc|{}|{}|{}|{}", column(name), column(display_name), status, startup_type);
}

[[nodiscard]] inline std::string systemd_service_row(std::string_view unit,
                                                     std::string_view sub_state,
                                                     std::string_view description) {
    return std::format("svc|{}|{}|{}", unit, sub_state, description);
}

[[nodiscard]] inline std::string launchd_service_row(std::string_view label, std::string_view pid,
                                                     std::string_view status,
                                                     std::string_view startup_type) {
    return std::format("svc|{}|{}|{}|{}", label, pid, status, startup_type);
}

/// One row of `systemctl list-units --type=service [--all|--state=running]
/// --no-pager --no-legend --plain` output: "UNIT LOAD ACTIVE SUB DESCRIPTION...".
struct SystemdUnitEntry {
    std::string name;        // UNIT
    std::string status;      // SUB (e.g. "running", "dead", "exited")
    std::string description; // remainder of the line
};

/// Parse the captured stdout of `systemctl list-units`. Tolerant of CRLF
/// line endings, a leading whitespace/bullet column (systemctl marks a
/// failed unit with "*"), and short/blank lines (skipped, never thrown).
/// `--no-legend` means there is no header row to skip. A row whose LOAD is `not-found` and whose
/// ACTIVE is `inactive` is left out: `--all` lists a unit that another unit only names, which is
/// not installed and not running. A line without the four columns, or whose UNIT is not a
/// `.service`, is damaged output: it is left out and `whole`, when given, is set false, so the
/// caller never declares that list complete.
inline std::vector<SystemdUnitEntry> parse_systemctl_list_units(std::string_view output,
                                                                bool* whole = nullptr) {
    std::vector<SystemdUnitEntry> services;

    for (std::size_t scan = 0; scan < output.size();) {
        const std::size_t nl = output.find('\n', scan);
        const std::size_t end = (nl == std::string_view::npos) ? output.size() : nl;
        std::string line{output.substr(scan, end - scan)};
        scan = (nl == std::string_view::npos) ? output.size() : nl + 1;
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) {
            line.pop_back();
        }
        if (line.empty())
            continue;

        // Trim leading whitespace and the bullet systemctl marks a failed
        // unit with.
        auto start = line.find_first_not_of(" *");
        if (start == std::string::npos)
            continue;
        line = line.substr(start);

        SystemdUnitEntry entry;
        std::size_t pos = 0;
        auto next_token = [&]() -> std::string {
            auto s = line.find_first_not_of(' ', pos);
            if (s == std::string::npos)
                return {};
            auto e = line.find(' ', s);
            if (e == std::string::npos)
                e = line.size();
            pos = e;
            return line.substr(s, e - s);
        };

        entry.name = next_token();   // UNIT
        const std::string load = next_token();
        const std::string active = next_token();
        entry.status = next_token(); // SUB
        if (entry.status.empty() || !entry.name.ends_with(".service")) {
            if (whole)
                *whole = false;
            continue;
        }
        if (load == "not-found" && active == "inactive")
            continue;
        auto desc_start = line.find_first_not_of(' ', pos);
        if (desc_start != std::string::npos) {
            entry.description = line.substr(desc_start);
        }

        services.push_back(std::move(entry));
    }

    return services;
}

// ── Linux `list` with `resolve`: the other names systemd gives a unit ────

/// The most names of one `resolve` parameter that are acted on.
inline constexpr std::size_t kMaxResolveUnits = 32;

/// The names of a `resolve` parameter, which joins them with ','.
[[nodiscard]] inline std::vector<std::string_view> split_resolve(std::string_view resolve) {
    std::vector<std::string_view> names;
    while (!resolve.empty()) {
        const std::size_t comma = std::min(resolve.find(','), resolve.size());
        names.push_back(resolve.substr(0, comma));
        resolve.remove_prefix(std::min(comma + 1, resolve.size()));
    }
    return names;
}

// ── Windows `list` with `resolve`: watched names the enumeration left out ─

/// The names of `resolve` that no listed service has, without regard to ASCII case. A name outside
/// the watched-name grammar is left out, and so is every name past kMaxResolveUnits.
[[nodiscard]] inline std::vector<std::string>
windows_unlisted_names(std::string_view resolve, const std::vector<std::string>& listed) {
    const auto lower = [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    };
    std::vector<std::string> out;
    for (const std::string_view name : split_resolve(resolve)) {
        if (out.size() >= kMaxResolveUnits)
            break;
        if (yuzu::shared::protection_service_name_ok(name) &&
            std::ranges::none_of(listed, [&](const std::string& have) {
                return std::ranges::equal(have, name, {}, lower, lower);
            }))
            out.emplace_back(name);
    }
    return out;
}

/// The two Win32 values the verdict below reads (services_plugin.cpp asserts them against
/// windows.h).
inline constexpr unsigned long kWinErrorServiceDoesNotExist = 1060;
inline constexpr unsigned long kWinServiceWin32 = 0x30;

enum class WinUnlisted {
    absent, ///< no Win32 service of that name: `list` writes no row
    listed, ///< a Win32 service the enumeration did not print: `list` writes its row
    unread, ///< it cannot be told: the list is not complete
};

/// EnumServicesStatusExW leaves out a service the agent may not query, so a name it did not print
/// is absent only when opening it says the service does not exist, or it is a driver, which the
/// list never holds. `open_error` is 0 for a successful open.
[[nodiscard]] inline WinUnlisted windows_unlisted_verdict(unsigned long open_error,
                                                          bool status_read,
                                                          unsigned long service_type) {
    if (open_error == kWinErrorServiceDoesNotExist)
        return WinUnlisted::absent;
    if (open_error != 0 || !status_read)
        return WinUnlisted::unread;
    return (service_type & kWinServiceWin32) != 0 ? WinUnlisted::listed : WinUnlisted::absent;
}

/// The units to ask `systemctl show` about for a `resolve` parameter (names joined by ','). A name
/// reaches argv only if is_safe_service_name accepts it, ':' (a unit name character, and one a
/// watched name may hold) allowed as well; it stands for the unit
/// protection_systemd_unit gives. A name systemd cannot be asked about (a unit of another type, a
/// template, a leading '@', nothing before `.service`, over its 255-byte limit) is left out rather
/// than refused, and so is every name past kMaxResolveUnits.
[[nodiscard]] inline std::vector<std::string> systemd_resolve_units(std::string_view resolve) {
    std::vector<std::string> units;
    for (const std::string_view name : split_resolve(resolve)) {
        if (units.size() >= kMaxResolveUnits)
            break;
        if (name.size() > 255 || !std::ranges::all_of(name, [](char c) {
                return c == ':' || is_safe_service_name({&c, 1});
            }))
            continue;
        std::string unit = yuzu::shared::protection_systemd_unit(name);
        if (unit.ends_with(".service") && unit != ".service" && unit.front() != '@' &&
            !unit.ends_with("@.service") && unit.size() <= 255)
            units.push_back(std::move(unit));
    }
    return units;
}

/// `systemctl show` of the names and state of `units` (from systemd_resolve_units), after `--`.
[[nodiscard]] inline std::vector<std::string>
systemctl_show_names_argv(std::string_view systemctl_path, const std::vector<std::string>& units) {
    std::vector<std::string> argv{std::string{systemctl_path}, "show", "--no-pager",
                                  "--property=Id,Names", "--property=LoadState,SubState,Description", "--"};
    argv.insert(argv.end(), units.begin(), units.end());
    return argv;
}

/// A name a unit answers to besides its Id.
struct SystemdAlias {
    std::string name;
    std::string unit; // the Id, the name `list-units` prints
};

/// What `systemctl show` says about the units asked.
struct SystemdShow {
    std::vector<SystemdAlias> aliases;
    /// Each answer whose LoadState is not `not-found`: an installed unit, which `show` loads even
    /// when `list-units` holds none of it (disabled and stopped, for one).
    std::vector<SystemdUnitEntry> installed;
};

/// Parse that `systemctl show` answer: one block of `Key=value` lines per unit, an empty
/// line between blocks, Names separated by spaces. nullopt when the answer is not whole: a block
/// without Id, Names, LoadState or SubState, a key twice in one block (a lost block boundary), a
/// line that is none of the five keys, or an asked unit that no block's Names holds. A missing
/// answer is never read as "no alias" or "not installed".
[[nodiscard]] inline std::optional<SystemdShow>
parse_systemctl_show_names(std::string_view output, const std::vector<std::string>& asked) {
    SystemdShow show;
    std::vector<std::string_view> answered;
    std::string_view id;
    std::string_view names;
    std::string_view load;
    std::string_view sub;
    std::string_view description;
    bool whole = true;
    bool lines_in_block = false;
    // An unset field is a null view; `Description=` with no text is an empty one.
    const auto set = [&whole](std::string_view& field, std::string_view value) {
        whole = whole && field.data() == nullptr;
        field = value;
    };
    const auto end_block = [&] {
        if (!lines_in_block)
            return;
        whole = whole && !id.empty() && !names.empty() && !load.empty() && !sub.empty();
        if (load != "not-found")
            show.installed.push_back(
                {std::string{id}, std::string{sub}, std::string{description}});
        for (std::size_t from = 0; from < names.size();) {
            const std::size_t space = std::min(names.find(' ', from), names.size());
            const std::string_view name = names.substr(from, space - from);
            from = space + 1;
            answered.push_back(name);
            if (name != id)
                show.aliases.push_back({std::string{name}, std::string{id}});
        }
        id = {};
        names = {};
        load = {};
        sub = {};
        description = {};
        lines_in_block = false;
    };
    for (std::size_t pos = 0; pos < output.size();) {
        const std::size_t eol = std::min(output.find('\n', pos), output.size());
        std::string_view line = output.substr(pos, eol - pos);
        pos = eol + 1;
        while (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        if (line.empty()) {
            end_block();
            continue;
        }
        lines_in_block = true;
        if (line.starts_with("Id="))
            set(id, line.substr(3));
        else if (line.starts_with("Names="))
            set(names, line.substr(6));
        else if (line.starts_with("LoadState="))
            set(load, line.substr(10));
        else if (line.starts_with("SubState="))
            set(sub, line.substr(9));
        else if (line.starts_with("Description="))
            set(description, line.substr(12));
        else
            whole = false;
    }
    end_block();
    for (const auto& unit : asked)
        if (std::ranges::find(answered, std::string_view{unit}) == answered.end())
            return std::nullopt;
    if (!whole)
        return std::nullopt;
    return show;
}

/// The installed units `list-units` did not print, one each: `list` writes them as further `svc|`
/// rows, so a watched service that systemd does not hold loaded is not read as absent.
[[nodiscard]] inline std::vector<SystemdUnitEntry>
systemd_unlisted_units(const std::vector<SystemdUnitEntry>& installed,
                       const std::vector<SystemdUnitEntry>& listed) {
    std::vector<SystemdUnitEntry> units;
    for (const auto& unit : installed)
        if (std::ranges::find(listed, unit.name, &SystemdUnitEntry::name) == listed.end() &&
            std::ranges::find(units, unit.name, &SystemdUnitEntry::name) == units.end())
            units.push_back(unit);
    return units;
}

/// The `alias|` row of `list`, written after the `svc|` rows; watched_service_rows reads it.
[[nodiscard]] inline std::string systemd_alias_row(std::string_view name, std::string_view unit) {
    return std::format("alias|{}|{}", name, unit);
}

/// One row of `launchctl list` output: "PID\tStatus\tLabel".
struct LaunchdEntry {
    std::string label;
    std::string pid;
    std::string status;
};

/// Defensive row cap mirroring the C-8 row_cap precedent (licensing_wmi.hpp):
/// real macOS systems run in the low hundreds of launchd services, so this
/// bounds worst-case memory/output size without affecting normal
/// enumeration. Rows beyond the cap are still counted in total_seen below.
inline constexpr std::size_t kMaxServiceRows = 512;

struct LaunchdListResult {
    std::vector<LaunchdEntry> services;
    // Count of every entry that passed the label-safety + running_only
    // filters BEFORE the row_cap, so the caller can emit an honest
    // truncation sentinel when rows were dropped.
    std::size_t total_seen = 0;
    // True iff yuzu::shared::parse_launchctl_list judged the capture
    // structurally untrustworthy (a missing/garbled header row, or zero
    // lines at all despite a clean exit) -- governance A0 round-4, CA-1: a
    // truncated/corrupted `launchctl list` capture must never be reported as
    // a genuine "0 services" answer. Also true for a damaged row (no label, a
    // tab in it, or a PID that is neither "-" nor a number): the other rows
    // stay in `services`, and a header failure leaves it empty. The CALLER (services_plugin.cpp's do_list) must
    // check this and report a degraded status, the same discipline as the
    // existing runner-failure path (forward_list_degrade).
    bool malformed{false};
};

/// Parse the captured stdout of `launchctl list`. `running_only` drops rows
/// whose pid is "-" (not currently running); launchctl has no CLI flag for
/// this, so the filter happens here, mirroring the original inline check.
/// Every label is validated via is_safe_service_name before being trusted
/// into the result -- an unsafe label (e.g. containing '|') would otherwise
/// corrupt the pipe-delimited protocol the caller emits it into, or a
/// startup_type_for() join key. A label outside that set is listed too when `resolve` names it
/// exactly and it is a watched name (which may hold a space, ':' or '$' and never a '|'), so a
/// loaded watched job is never left out.
///
/// Converged onto the shared raw-row decoder + structural validator
/// (agents/shared/launchctl_list.hpp) rather than this file's own former
/// independent tab-split/header-skip loop (governance A0 round-4, CA-1/pd-6)
/// -- mirrors echo_service_parsers.hpp's launchctl_rows_to_services(): a thin
/// mapper from yuzu::shared::LaunchctlRow's raw pid/status facts onto this
/// file's LaunchdEntry (string) vocabulary, not a second parse. pid/status
/// round-trip through the shared decoder's std::from_chars pass -- byte-
/// identical to the old raw-substring fields for every real capture (every
/// fixture/sample in this tree shows status as a clean base-10 integer; "-"
/// only ever appears in the PID column, which round-trips via
/// nullopt -> "-" below).
inline LaunchdListResult parse_launchctl_list(std::string_view output, bool running_only,
                                              std::size_t row_cap = kMaxServiceRows,
                                              std::string_view resolve = {}) {
    LaunchdListResult result;
    const auto watched = split_resolve(resolve);

    // Split into lines matching yuzu::agent::SubprocessResult::lines' own
    // contract (blank lines dropped, a trailing '\r' stripped) so behaviour
    // is identical whether fed a live SubprocessResult::output blob
    // (services_plugin.cpp's production call) or a fixture string
    // (tests/unit/test_services_parsers.cpp).
    std::vector<std::string> lines;
    for (std::size_t pos = 0; pos < output.size();) {
        auto nl = output.find('\n', pos);
        std::string_view line =
            (nl == std::string_view::npos) ? output.substr(pos) : output.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? output.size() : nl + 1;
        while (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        if (!line.empty())
            lines.emplace_back(line);
    }

    auto raw = yuzu::shared::parse_launchctl_list(lines);
    result.malformed = raw.malformed;
    if (raw.malformed)
        return result; // caller must report a degraded status, never "0 services"

    for (std::size_t i = 0; i < raw.rows.size(); ++i) {
        auto& row = raw.rows[i];
        // A damaged row may be the job a caller is looking for, so the list is not complete.
        if (row.label.empty() || row.label.find('\t') != std::string::npos ||
            (!row.pid && !lines[i + 1].starts_with("-\t"))) {
            result.malformed = true;
            continue;
        }
        // Guard the label before it is ever trusted into the pipe-delimited
        // protocol or used as a startup_type_for() join key.
        if (!is_safe_service_name(row.label) &&
            !(yuzu::shared::protection_service_name_ok(row.label) &&
              std::ranges::find(watched, std::string_view{row.label}) != watched.end()))
            continue;
        if (running_only && !row.pid.has_value())
            continue;

        // Count every qualifying service BEFORE the cap so the caller can
        // tell a truncated inventory from a complete one.
        ++result.total_seen;
        if (result.services.size() < row_cap) {
            result.services.push_back(LaunchdEntry{
                std::move(row.label), row.pid.has_value() ? std::to_string(*row.pid) : "-",
                std::to_string(row.status)});
        }
    }

    return result;
}

// ── set_start_mode privileged argv ───────────────────────────────────────

/// The root-owned helper the sudoers file grants for services.set_start_mode, in place of any
/// systemctl or launchctl line: `scripts/install-agent-user.sh` writes it (root-owned 0755) and
/// names its path in sudoers with no argument and no wildcard. A non-root agent runs
/// `yuzu-svc-helper systemctl <verb> <name>` (Linux) or `yuzu-svc-helper launchctl <verb> <name>`
/// (macOS); the helper checks the name against the same character class as is_safe_service_name
/// (1 to 256 of letters, digits and - _ . @) and builds the tool's argument list itself. The two
/// strings are the installer's SVC_HELPER_PATH on each platform;
/// tests/test_legacy_quarantine_plugin_removed_lexical.py checks them against it.
inline constexpr std::string_view kSvcHelperPathLinux = "/usr/local/sbin/yuzu-svc-helper";
inline constexpr std::string_view kSvcHelperPathMacos =
    "/Library/PrivilegedHelperTools/yuzu-svc-helper";

/// The argv that runs `systemctl <verb> -- <name>` for set_start_mode. `verb` is one of enable,
/// disable, mask, unmask; `name` has passed is_safe_service_name (a leading '-' is allowed there,
/// which is why `--` precedes it). A root agent (euid_is_root) has no sudoers grant to bound and
/// runs systemctl itself, at `systemctl_path`; any other agent goes through the helper, under the
/// canonical `sudo -n --` form. The decision is the euid alone, the one sudo_wrap makes: there is
/// no probe for the helper and no fallback to the tool when it is missing (a host provisioned
/// without this build's installer fails with sudo's own message).
[[nodiscard]] inline std::vector<std::string>
systemctl_set_start_mode_argv(std::string_view systemctl_path, std::string_view verb,
                              std::string_view name, bool euid_is_root) {
    if (euid_is_root)
        return {std::string{systemctl_path}, std::string{verb}, "--", std::string{name}};
    return yuzu::shared::sudo_wrap(
        {std::string{kSvcHelperPathLinux}, "systemctl", std::string{verb}, std::string{name}},
        /*euid_is_root=*/false);
}

/// The macOS twin: `launchctl <verb> system/<name>` for a root agent, at `launchctl_path`; the
/// helper's `launchctl <verb> <name>` (which adds the `system/` itself) under `sudo -n --` for any
/// other. `verb` is enable or disable.
[[nodiscard]] inline std::vector<std::string>
launchctl_set_start_mode_argv(std::string_view launchctl_path, std::string_view verb,
                              std::string_view name, bool euid_is_root) {
    if (euid_is_root)
        return {std::string{launchctl_path}, std::string{verb}, std::format("system/{}", name)};
    return yuzu::shared::sudo_wrap(
        {std::string{kSvcHelperPathMacos}, "launchctl", std::string{verb}, std::string{name}},
        /*euid_is_root=*/false);
}

// ── set_start_mode call-site decision ────────────────────────────────────

/// Outcome of a `set_start_mode` mutation call (systemctl enable/disable/
/// mask on Linux, launchctl enable/disable on macOS), decided from the raw
/// SubprocessResult -- the exact logic do_set_start_mode_linux/_macos apply
/// after run_command() returns, extracted here so it is fixture-testable
/// without a live systemctl/launchctl/sudo dependency (services_plugin.cpp
/// keeps the actual run_bounded_subprocess call; only this decision moves).
struct SetStartModeOutcome {
    bool ok{false};
    // True iff the runner itself never produced a real exit (spawn error /
    // deadline / cancelled / signaled) -- the caller must forward this
    // through the ABI4 result-status seam (yuzu::agent::forward_runner_
    // failure) BEFORE emitting `message` below, so the operator sees a
    // distinguishable CONSTRAINED/UNAVAILABLE status rather than a bare
    // "exit=-1".
    bool runner_failed{false};
    // Populated only when !ok -- ready to hand straight to write_output().
    // Empty when ok (the caller emits its own status|ok/service|/mode|
    // rows).
    std::string message;
};

/// tool_label names the failing tool in the emitted error string
/// ("systemctl" or "launchctl"). `res.output` (captured via merge_stderr,
/// see run_command in services_plugin.cpp) is threaded into the message so
/// a sudo denial ("sudo: a password is required") is diagnosable instead of
/// discarded.
inline SetStartModeOutcome decide_set_start_mode_outcome(
    std::string_view tool_label, std::string_view name,
    const yuzu::agent::SubprocessResult& res) {
    if (yuzu::agent::classify_runner_failure(res).has_value()) {
        return SetStartModeOutcome{
            /*ok=*/false, /*runner_failed=*/true,
            std::format("error|{} command failed for '{}' (runner did not complete)", tool_label,
                        name)};
    }
    if (!res.tool_ran || res.exit_code != 0) {
        const std::string detail = res.output.empty() ? std::string{}
                                                       : std::format(": {}", res.output);
        return SetStartModeOutcome{
            /*ok=*/false, /*runner_failed=*/false,
            std::format("error|{} command failed for '{}' (exit={}){}", tool_label, name,
                        res.tool_ran ? res.exit_code : -1, detail)};
    }
    return SetStartModeOutcome{/*ok=*/true, /*runner_failed=*/false, {}};
}

} // namespace yuzu::services
