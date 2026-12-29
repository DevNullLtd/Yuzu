/**
 * bitlocker_macos_leg.hpp -- the bitlocker plugin's macOS leg as a function of an injected runner.
 *
 * The leg runs two tools, in order:
 *   1. `fdesetup status`        the machine-wide FileVault verdict, judged by its exact lines
 *   2. `diskutil apfs list`     one AM-12 `encryption` row per APFS volume
 *
 * The runner is a parameter (the plugin passes the bounded subprocess runner), so a test drives
 * the whole leg with fixture output and every way a tool can fail, and never spawns a process.
 *
 * A runner outcome that cut a tool short (a deadline, a cancel, a signal, a spawn error) ends the
 * leg at once: the second tool is not run, no rows are returned, and the outcome is handed back
 * unchanged for the plugin to forward as the typed result. A later tool's result can therefore
 * never replace an earlier tool's deadline.
 */
#pragma once

#include <optional>
#include <string>
#include <vector>

#include <yuzu/agent/runner_status.hpp>
#include <yuzu/agent/subprocess_runner.hpp>

#include <constraint_accumulator.hpp>
#include <protection_row_schema.hpp>

#include "bitlocker_macos_apfs.hpp"

namespace yuzu::bitlocker::macos {

/// What the leg read. `constraint` is empty when both tools ran to completion and every volume
/// was reported; `failure` is set when a tool was cut short (and then `rows` is empty).
struct LegResult {
    std::vector<std::string> rows;
    yuzu::shared::ConstraintAccumulator constraint;
    std::optional<yuzu::agent::RunnerFailureStatus> failure;
};

/// `run(argv)` returns the yuzu::agent::SubprocessResult of one tool.
template <typename Runner>
[[nodiscard]] LegResult run_state_leg(Runner&& run) {
    LegResult out;
    const auto cut_short = [&](const yuzu::agent::SubprocessResult& res) {
        out.failure = yuzu::agent::classify_runner_failure(res);
        if (out.failure)
            out.constraint.add_failure(out.failure->provenance);
        return out.failure.has_value();
    };

    const auto fdesetup = run(std::vector<std::string>{"/usr/bin/fdesetup", "status"});
    if (cut_short(fdesetup))
        return out;
    // A cut-off output is not a whole answer.
    if (fdesetup.output_truncated)
        out.constraint.add_failure("fdesetup:output_truncated");
    const auto verdict = classify_fdesetup_status(fdesetup.output);
    // A settled line counts only with the exit code that goes with it: 0, or 1 for
    // `FileVault is Off.`.
    if ((verdict == FdesetupStatus::settled_on && fdesetup.exit_code != 0) ||
        (verdict == FdesetupStatus::settled_off && fdesetup.exit_code != 0 &&
         fdesetup.exit_code != 1))
        out.constraint.add_failure("fdesetup:exit_nonzero");
    switch (verdict) {
    case FdesetupStatus::changing:
        out.constraint.add_failure("filevault:change_in_progress");
        break;
    case FdesetupStatus::unreadable:
        out.constraint.add_failure("filevault:status_unreadable");
        break;
    case FdesetupStatus::settled_on:
    case FdesetupStatus::settled_off:
        break;
    }

    const auto diskutil = run(std::vector<std::string>{"/usr/sbin/diskutil", "apfs", "list"});
    if (cut_short(diskutil))
        return out;
    if (diskutil.exit_code != 0)
        out.constraint.add_failure("diskutil:exit_nonzero");
    if (diskutil.output_truncated)
        out.constraint.add_failure("diskutil:output_truncated");
    const auto volumes = parse_diskutil_apfs_list(diskutil.output);
    if (volumes.empty())
        out.constraint.add_failure("diskutil:no_volumes_parsed");
    for (const auto& vol : volumes) {
        if (vol.unreadable)
            out.constraint.add_failure("diskutil:volume_unreadable");
        if (is_support_volume(vol))
            continue;
        if (out.rows.size() >= yuzu::shared::kProtectionMaxVolumes) {
            out.constraint.add_failure("bitlocker:volume_rows_capped");
            break;
        }
        auto row = format_state_row(vol);
        if (!row) {
            out.constraint.add_failure("bitlocker:volume_id_unreadable");
            continue;
        }
        out.rows.push_back(std::move(*row));
    }
    return out;
}

} // namespace yuzu::bitlocker::macos
