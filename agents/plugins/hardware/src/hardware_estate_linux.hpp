/**
 * hardware_estate_linux.hpp -- declaration of the Linux leg of the four estate actions, and the
 * untrusted snapshot reader it shares with the `memory` and `processors` reads.
 *
 * run_linux and read_system_dmi_table are defined in hardware_estate_linux.cpp (Linux builds only);
 * hardware_plugin.cpp calls them from the dispatch. read_dmi_snapshot is an inline POSIX function so
 * the unit suite exercises its refusals on Linux and macOS alike.
 */
#pragma once

#include "hardware_estate_legs.hpp"
#include "hardware_linux_estate.hpp"

#include <yuzu/plugin.hpp>

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>

#if !defined(_WIN32)
#include <posix_secure_read.hpp>
#endif

namespace yuzu::hardware::linuxestate {

/// The most bytes of one SMBIOS table file read: the walker's own 1 MiB table bound.
inline constexpr std::size_t kTableCap = 1024 * 1024;

#if !defined(_WIN32)
/// The start-up snapshot `<data_dir>/dmi/DMI` that the packaged unit writes (deploy/systemd/
/// yuzu-agent-dmi-snapshot.sh) so a service without the capability still has the table. It is read as
/// UNTRUSTED (#6782): the directory is opened without following a link, the file is opened relative to
/// it without following a link, only a regular file is read, and at most kTableCap bytes. A refusal
/// of any kind is nullopt ("no snapshot"), never a partial read.
[[nodiscard]] inline TableBytes read_dmi_snapshot(std::string_view data_dir) {
    std::string dir{data_dir};
    while (dir.size() > 1 && dir.back() == '/')
        dir.pop_back(); // a trailing separator would defeat the no-follow open
    const auto opened = yuzu::shared::open_dir_no_follow(dir + "/dmi");
    if (!opened.opened())
        return std::nullopt;
    auto file = yuzu::shared::read_file_no_follow_at(opened.dir.fd(), "DMI", kTableCap);
    if (!file.ok())
        return std::nullopt;
    return std::move(file.data);
}
#endif

#ifdef __linux__
/// Answers `kind` on this Linux host through emit_report. Never throws across the plugin boundary.
/// Returns 0 for every outcome, degraded reads included; the one exception is rc 1 when the report
/// itself cannot be written (the device record then stores the section as unavailable, not "ok").
/// `data_dir` is agent.data_dir ("" when the host sets none: no snapshot is then consulted).
int run_linux(yuzu::CommandContext& ctx, yuzu::hardware::estate::Kind kind, std::string_view data_dir) noexcept;

/// The live SMBIOS table (under CAP_DAC_READ_SEARCH when permitted), else the start-up snapshot.
[[nodiscard]] std::optional<TableRead> read_system_dmi_table(std::string_view data_dir);
#endif

} // namespace yuzu::hardware::linuxestate
