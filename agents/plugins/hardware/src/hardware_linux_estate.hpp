/**
 * hardware_linux_estate.hpp -- the pure half of the Linux legs of the hardware-estate actions
 * (chassis, baseboard, swap, machine_id, model_name) and of the Linux `memory` / `processors`
 * identity columns.
 *
 * Everything here is data in, an estate::Report (hardware_estate_parsers.hpp: the one outcome
 * contract every OS leg shares) out. No OS call, no file read: the reads happen in
 * hardware_estate_linux.{hpp,cpp} and are handed over as plain values or as injected readers, so
 * the order of every ladder and every token is tested on every host
 * (tests/unit/test_hardware_linux_estate.cpp).
 *
 * WHAT EACH ACTION READS (the order is the ladder; the first rung that answers wins)
 *
 *   chassis, baseboard  1. /sys/class/dmi/id/{chassis_type,chassis_serial,chassis_asset_tag}
 *                          /{board_vendor,board_name,board_serial}; source "/sys/class/dmi/id".
 *                       2. only when a SERIAL read was refused (EACCES / EPERM) and the SMBIOS table
 *                          has a decoded structure of that kind: the table (read_dmi_table), through
 *                          the shared chassis_report / baseboard_report; source "smbios" (live) or
 *                          "smbios_snapshot" (the start-up copy the packaged unit writes).
 *                       3. the sysfs fields that WERE readable, serial "-", `constrained`,
 *                          linux:dmi:serial_denied.
 *                       No /sys/class/dmi/id at all: `unavailable`, linux:dmi:absent.
 *   model_name          /sys/class/dmi/id/{sys_vendor,product_name,product_version}, all world-readable;
 *                       source "/sys/class/dmi/id". No directory: `unavailable`, linux:dmi:absent.
 *   memory              type 17 structures of the table (dimm_rows_from_table: ALL OR NOTHING), else
 *                       the existing dmidecode rung, else the /proc/meminfo total row.
 *   machine_id          /etc/machine-id, hashed with the fixed-label HMAC; the raw id goes no further.
 *   swap                /proc/swaps.
 *   processors          socket designation from the type 4 structures (socket_designations).
 *
 * "-" is ABSENT: firmware filler ("To Be Filled By O.E.M.", an empty string) is a definitive answer
 * and leaves the section `ok` (hardware_estate_parsers.hpp, THE OUTCOME CONTRACT).
 */
#pragma once

#include "hardware_drivers_inventory.hpp" // SysRead: one attribute read and how it ended
#include "hardware_estate_parsers.hpp"
#include "hardware_linux_parsers.hpp"     // detail::parse_uint

#include <machine_id_hash.hpp>
#include <network_fstype.hpp> // unescape_mountinfo: the kernel's octal path escapes
#include <smbios_parsers.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>
#include <functional>
#include <initializer_list>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::hardware::linuxestate {

namespace est = yuzu::hardware::estate;
namespace smbios = yuzu::shared::smbios;
using yuzu::hardware::drivers_inventory::SysRead;

// -- source and reason tokens ---------------------------------------------------------------

inline constexpr std::string_view kSourceSysfsDmi = "/sys/class/dmi/id";
inline constexpr std::string_view kSourceSmbiosSnapshot = "smbios_snapshot";
inline constexpr std::string_view kSourceProcSwaps = "/proc/swaps";
inline constexpr std::string_view kSourceMachineId = "/etc/machine-id";

inline constexpr std::string_view kTokDmiAbsent = "linux:dmi:absent";
inline constexpr std::string_view kTokDmiSerialDenied = "linux:dmi:serial_denied";
inline constexpr std::string_view kTokDmiReadFailed = "linux:dmi:read_failed";
inline constexpr std::string_view kTokDmiModelNameAbsent = "linux:dmi:model_name_absent";
inline constexpr std::string_view kTokMachineIdAbsent = "linux:machine_id:absent";
inline constexpr std::string_view kTokMachineIdDenied = "linux:machine_id:denied";
inline constexpr std::string_view kTokMachineIdEmpty = "linux:machine_id:empty";
inline constexpr std::string_view kTokMachineIdInvalid = "linux:machine_id:invalid";
inline constexpr std::string_view kTokMachineIdReadFailed = "linux:machine_id:read_failed";
inline constexpr std::string_view kTokSwapAbsent = "linux:swap:absent";
inline constexpr std::string_view kTokSwapUnrecognised = "linux:swap:unrecognised";
inline constexpr std::string_view kTokSwapMalformedRows = "linux:swap:malformed_rows";
inline constexpr std::string_view kTokSwapReadFailed = "linux:swap:read_failed";
inline constexpr std::string_view kTokSwapDenied = "linux:swap:denied";

// -- the SMBIOS table ladder -----------------------------------------------------------------

/// A decoded table and where its bytes came from.
struct TableRead {
    smbios::SmbiosTable table;
    std::string_view source; ///< est::kSourceSmbios or kSourceSmbiosSnapshot
};

/// The raw bytes of one table file, or nullopt when the read was refused or failed.
using TableBytes = std::optional<std::string>;

/// The live table, else the start-up snapshot. Both readers are injected so the order and the source
/// token are tested on every host. A rung counts only when its bytes walk to the end: a walk fault
/// (`SmbiosTable::error`) is "no table" for that rung and the next is tried, never a partial parse. An
/// empty `data_dir` means no snapshot location is configured: the snapshot reader is never called (no
/// guessed path).
[[nodiscard]] inline std::optional<TableRead>
read_dmi_table(const std::function<TableBytes()>& live,
               const std::function<TableBytes(std::string_view data_dir)>& snapshot,
               std::string_view data_dir) {
    const auto walk = [](const TableBytes& bytes, std::string_view source) -> std::optional<TableRead> {
        if (!bytes)
            return std::nullopt;
        auto table = smbios::parse_table(std::span<const std::uint8_t>{
            reinterpret_cast<const std::uint8_t*>(bytes->data()), bytes->size()});
        if (table.error)
            return std::nullopt;
        return TableRead{std::move(table), source};
    };
    if (auto t = walk(live(), est::kSourceSmbios))
        return t;
    if (!data_dir.empty())
        return walk(snapshot(data_dir), kSourceSmbiosSnapshot);
    return std::nullopt;
}

// -- chassis and baseboard -------------------------------------------------------------------

/// The nine /sys/class/dmi/id attributes. `present` is false when the directory itself is absent.
struct SysfsDmi {
    bool present = false;
    SysRead chassis_type, chassis_serial, chassis_asset_tag;
    SysRead board_vendor, board_name, board_serial;
    SysRead sys_vendor, product_name, product_version;
};

namespace detail {

[[nodiscard]] inline std::string field(const SysRead& r) {
    return r.status == SysRead::Status::ok ? est::clean_identity(r.data) : std::string{"-"};
}

/// The outcome of a sysfs-built row: a refused serial is the named token, any other refused or failed
/// attribute is a generic read failure (an absent attribute is "-" and fine).
[[nodiscard]] inline est::Report sysfs_row(std::string row, const SysRead& serial,
                                           std::initializer_list<const SysRead*> others) {
    est::Report r;
    r.rows.push_back(std::move(row));
    const auto bad = [](const SysRead& s) {
        return s.status == SysRead::Status::denied || s.status == SysRead::Status::failed;
    };
    if (serial.status == SysRead::Status::denied) {
        r.outcome = est::Outcome::constrained;
        r.token = std::string{kTokDmiSerialDenied};
    } else if (bad(serial) || std::ranges::any_of(others, [&](const SysRead* s) { return bad(*s); })) {
        r.outcome = est::Outcome::constrained;
        r.token = std::string{kTokDmiReadFailed};
    }
    return r;
}

} // namespace detail

/// chassis|<type>|<serial>|<asset_tag>|<source>. `table` is consulted only when the serial read was
/// refused (the caller reads it lazily for that reason).
[[nodiscard]] inline est::Report chassis_report_linux(const SysfsDmi& d, const std::optional<TableRead>& table) {
    if (!d.present)
        return est::Report::failure(est::Outcome::unavailable, std::string{kTokDmiAbsent});
    if (d.chassis_serial.status == SysRead::Status::denied && table &&
        table->table.chassis.status == smbios::Status::ok)
        return est::chassis_report(table->table, table->source);
    std::string type = "-";
    if (d.chassis_type.status == SysRead::Status::ok) {
        const auto n = linuxutil::detail::parse_uint(d.chassis_type.data);
        if (n && *n <= 0xFF) {
            if (const auto name = smbios::chassis_type_name(static_cast<unsigned>(*n)))
                type = std::string{*name};
        }
    }
    return detail::sysfs_row("chassis|" + type + "|" + detail::field(d.chassis_serial) + "|" +
                                 detail::field(d.chassis_asset_tag) + "|" + std::string{kSourceSysfsDmi},
                             d.chassis_serial, {&d.chassis_type, &d.chassis_asset_tag});
}

/// baseboard|<vendor>|<product>|<serial>|<source>; the ladder is chassis_report_linux's.
[[nodiscard]] inline est::Report baseboard_report_linux(const SysfsDmi& d, const std::optional<TableRead>& table) {
    if (!d.present)
        return est::Report::failure(est::Outcome::unavailable, std::string{kTokDmiAbsent});
    if (d.board_serial.status == SysRead::Status::denied && table &&
        table->table.baseboard.status == smbios::Status::ok)
        return est::baseboard_report(table->table, table->source);
    return detail::sysfs_row("baseboard|" + detail::field(d.board_vendor) + "|" + detail::field(d.board_name) +
                                 "|" + detail::field(d.board_serial) + "|" + std::string{kSourceSysfsDmi},
                             d.board_serial, {&d.board_vendor, &d.board_name});
}

/// model_name|<name>|/sys/class/dmi/id from the three system attributes (all world-readable). A directory that is
/// absent is the dmi:absent report; a name that cleans to `-` is unavailable, or constrained when an
/// attribute could not be read (the missing read, not the firmware, may be why).
[[nodiscard]] inline est::Report model_name_report_linux(const SysfsDmi& d) {
    if (!d.present)
        return est::Report::failure(est::Outcome::unavailable, std::string{kTokDmiAbsent});
    const auto bad = [](const SysRead& s) {
        return s.status == SysRead::Status::denied || s.status == SysRead::Status::failed;
    };
    const auto raw = [](const SysRead& s) {
        return s.status == SysRead::Status::ok ? std::string_view{s.data} : std::string_view{};
    };
    est::Report r = est::model_name_report(
        est::model_name_from_system(raw(d.sys_vendor), raw(d.product_name), raw(d.product_version)),
        kSourceSysfsDmi, kTokDmiModelNameAbsent);
    if (bad(d.sys_vendor) || bad(d.product_name) || bad(d.product_version)) {
        r.outcome = est::Outcome::constrained;
        r.token = std::string{kTokDmiReadFailed};
    }
    return r;
}

// -- memory (type 17) and processors (type 4) -------------------------------------------------

/// One dimm row per populated type 17 device, or nullopt when the table cannot give a COMPLETE list.
/// The memory action carries no status row, so a partial list would read as a smaller RAM total: the
/// rung is all or nothing (the dmidecode rung applies the same rule to a cut-short run). Incomplete =
/// the walk faulted, an entry cap was hit, a type 17 structure is malformed, there is no type 17
/// structure or no populated device, or a populated device has an unknown size.
[[nodiscard]] inline std::optional<std::vector<std::string>> dimm_rows_from_table(const smbios::SmbiosTable& t) {
    if (t.error || t.entry_cap_hit || t.memory_devices.empty())
        return std::nullopt;
    std::vector<std::string> rows;
    for (const auto& e : t.memory_devices) {
        if (e.status != smbios::Status::ok)
            return std::nullopt;
        const smbios::Type17& d = e.data;
        if (!d.populated)
            continue;
        if (!d.size_bytes)
            return std::nullopt;
        const auto& slot = d.locator ? d.locator : d.bank_locator;
        const auto id = [](const std::optional<std::string>& v) {
            return v ? est::dimm_identity_field(*v) : std::string{"-"};
        };
        rows.push_back(est::format_dimm_row(slot ? std::string_view{*slot} : std::string_view{"-"},
                                            *d.size_bytes / (1024 * 1024), est::dimm_type_name(d.memory_type),
                                            d.speed_mts.value_or(0), id(d.manufacturer), id(d.part_number),
                                            id(d.serial)));
    }
    if (rows.empty())
        return std::nullopt;
    return rows;
}

/// The socket designation of each populated type 4 structure, in table order, or {} when the join is
/// not safe: the lists are paired by ordinal, so they must have the same length and every entry must
/// have decoded. A mismatch (an unpopulated socket, a cap, a malformed structure) gives "-" for every
/// package rather than a designation that may belong to another one.
// ponytail: ordinal pairing assumes the firmware lists sockets in physical-id order; a platform that
// does not would need the APIC id join (type 4 processor_id), which no captured host has needed.
[[nodiscard]] inline std::vector<std::string> socket_designations(const smbios::SmbiosTable& t,
                                                                  std::size_t package_count) {
    if (t.error || t.entry_cap_hit)
        return {};
    std::vector<std::string> out;
    for (const auto& e : t.processors) {
        if (e.status == smbios::Status::malformed)
            return {};
        if (e.status == smbios::Status::ok && e.data.populated)
            out.push_back(e.data.socket_designation.value_or(std::string{}));
    }
    if (out.size() != package_count)
        return {};
    return out;
}

// -- the memory and processors ladders --------------------------------------------------------

/// One rung that gave no answer, and why. The reason is a closed token (no host data), logged once
/// per skipped rung so an empty or reduced list is explained.
struct Skip {
    std::string_view rung;
    std::string reason;
};

inline constexpr std::string_view kRungTable = "table";
inline constexpr std::string_view kRungDmidecode = "dmidecode";
inline constexpr std::string_view kRungMeminfo = "meminfo";

inline constexpr std::string_view kSkipTableUnread = "table_unread";
inline constexpr std::string_view kSkipTableIncomplete = "table_incomplete";
inline constexpr std::string_view kSkipNoDimmRows = "no_dimm_rows";
inline constexpr std::string_view kSkipToolAbsent = "tool_absent";
inline constexpr std::string_view kSkipTotalUnread = "total_unread";
inline constexpr std::string_view kSkipSocketsUnmatched = "sockets_unmatched";

/// What the dmidecode rung answers. `cause` is the one failure token of the run (empty for a run that
/// exited 0 with its whole output): a cut-short run is never parsed.
struct DmidecodeRun {
    bool tool_absent = false;
    std::string cause;
    std::string output;
};

struct MemoryLadder {
    std::vector<std::string> rows;
    std::string_view rung; ///< the rung that answered; empty when none did
    std::vector<Skip> skipped;
};

/// The MemTotal line of /proc/meminfo as megabytes. Never throws; nullopt when the line is absent or
/// its number does not parse.
[[nodiscard]] inline std::optional<std::uint64_t> parse_meminfo_total_mb(std::string_view text) {
    constexpr std::string_view kKey = "MemTotal:";
    std::size_t pos = 0;
    while (pos < text.size()) {
        auto eol = text.find('\n', pos);
        if (eol == std::string_view::npos)
            eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (!line.starts_with(kKey))
            continue;
        line.remove_prefix(kKey.size());
        const auto kb = line.ends_with(" kB") ? line.substr(0, line.size() - 3) : line;
        const auto v = yuzu::hardware::linuxutil::detail::parse_uint(kb);
        return v ? std::optional<std::uint64_t>{*v / 1024} : std::nullopt;
    }
    return std::nullopt;
}

/// The Linux `memory` ladder over three injected rungs; the first to answer wins and the later ones
/// are never called. 1. the SMBIOS type 17 structures (all or nothing). 2. dmidecode. 3. the
/// /proc/meminfo total. A rung that gave nothing is named in `skipped` with its reason.
[[nodiscard]] inline MemoryLadder
memory_rows_linux(const std::function<std::optional<TableRead>()>& table_fn,
                  const std::function<DmidecodeRun()>& dmidecode_fn,
                  const std::function<std::optional<std::string>()>& meminfo_fn) {
    MemoryLadder out;
    if (const auto table = table_fn()) {
        if (auto rows = dimm_rows_from_table(table->table)) {
            out.rows = std::move(*rows);
            out.rung = kRungTable;
            return out;
        }
        out.skipped.push_back({kRungTable, std::string{kSkipTableIncomplete}});
    } else {
        out.skipped.push_back({kRungTable, std::string{kSkipTableUnread}});
    }
    const DmidecodeRun run = dmidecode_fn();
    if (run.tool_absent) {
        out.skipped.push_back({kRungDmidecode, std::string{kSkipToolAbsent}});
    } else if (!run.cause.empty()) {
        out.skipped.push_back({kRungDmidecode, run.cause});
    } else if (auto rows = yuzu::hardware::linuxutil::parse_dmidecode_memory(run.output); !rows.empty()) {
        out.rows = std::move(rows);
        out.rung = kRungDmidecode;
        return out;
    } else {
        out.skipped.push_back({kRungDmidecode, std::string{kSkipNoDimmRows}});
    }
    const auto text = meminfo_fn();
    if (const auto mb = text ? parse_meminfo_total_mb(*text) : std::nullopt) {
        out.rows.push_back(std::format("dimm|total|{}|unknown|0|-|-|-", *mb));
        out.rung = kRungMeminfo;
    } else {
        out.skipped.push_back({kRungMeminfo, std::string{kSkipTotalUnread}});
    }
    return out;
}

struct CpuLadder {
    std::vector<std::string> rows;
    std::vector<Skip> skipped;
};

/// The Linux `processors` rows. The SMBIOS table is read once, and only when /proc/cpuinfo gave a
/// package; the socket column is filled when the table's type 4 list agrees with the packages, else
/// it is '-' and the skip names why.
[[nodiscard]] inline CpuLadder
cpu_rows_linux(std::string_view cpuinfo, const yuzu::hardware::linuxutil::ReadFileFn& read_file,
               const std::function<std::optional<TableRead>()>& table_fn) {
    CpuLadder out;
    std::vector<std::string> sockets;
    const std::size_t packages = yuzu::hardware::linuxutil::parse_cpuinfo(cpuinfo).size();
    if (packages != 0) {
        if (const auto table = table_fn()) {
            sockets = socket_designations(table->table, packages);
            if (sockets.empty())
                out.skipped.push_back({kRungTable, std::string{kSkipSocketsUnmatched}});
        } else {
            out.skipped.push_back({kRungTable, std::string{kSkipTableUnread}});
        }
    }
    out.rows = yuzu::hardware::linuxutil::build_cpu_rows(cpuinfo, read_file, sockets);
    return out;
}

// -- machine_id -------------------------------------------------------------------------------

/// machine_id|<hash>|<algorithm>|/etc/machine-id. The file holds 32 lowercase hex digits (machine-id(5));
/// anything else, and the all-zero id, is not an identifier and is refused rather than hashed (every
/// such host would otherwise share one "identity"). The raw id is hashed here and goes no further:
/// it appears in no token, row or log line.
[[nodiscard]] inline est::Report machine_id_report_linux(const SysRead& file) {
    using S = SysRead::Status;
    switch (file.status) {
    case S::absent:
        return est::Report::failure(est::Outcome::unavailable, std::string{kTokMachineIdAbsent});
    case S::denied:
        return est::Report::failure(est::Outcome::denied, std::string{kTokMachineIdDenied});
    case S::failed:
        return est::Report::failure(est::Outcome::constrained, std::string{kTokMachineIdReadFailed});
    case S::ok:
        break;
    }
    const std::string id = yuzu::shared::normalise_machine_id(file.data);
    if (id.empty())
        return est::Report::failure(est::Outcome::unavailable, std::string{kTokMachineIdEmpty});
    const bool hex32 = id.size() == 32 && std::ranges::all_of(id, [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
    if (!hex32 || std::ranges::all_of(id, [](char c) { return c == '0'; }))
        return est::Report::failure(est::Outcome::unavailable, std::string{kTokMachineIdInvalid});
    return est::machine_id_report(est::MachineIdRead{id, 0}, kSourceMachineId);
}

// -- swap -------------------------------------------------------------------------------------

struct SwapParse {
    std::vector<est::PageFile> files;
    std::size_t malformed_rows = 0; ///< data lines that gave no row
    bool header_ok = false;         ///< the first line is the kernel's "Filename ..." header
};

/// Parses /proc/swaps text. Never throws. Sizes are KiB in the file and megabytes in the row. A data
/// line with fewer than five fields or a non-numeric Size or Used gives no row and is counted.
[[nodiscard]] inline SwapParse parse_proc_swaps(std::string_view text) {
    SwapParse out;
    bool first = true;
    std::size_t pos = 0;
    while (pos < text.size()) {
        auto eol = text.find('\n', pos);
        if (eol == std::string_view::npos)
            eol = text.size();
        const std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (first) {
            first = false;
            out.header_ok = line.starts_with("Filename");
            if (!out.header_ok)
                return out;
            continue;
        }
        std::vector<std::string_view> f;
        for (std::size_t i = 0; i < line.size();) {
            const auto start = line.find_first_not_of(" \t\r", i);
            if (start == std::string_view::npos)
                break;
            const auto end = line.find_first_of(" \t\r", start);
            f.push_back(line.substr(start, end == std::string_view::npos ? end : end - start));
            i = end == std::string_view::npos ? line.size() : end;
        }
        if (f.empty())
            continue; // a blank line is not a data line
        const auto size = f.size() >= 5 ? linuxutil::detail::parse_uint(f[2]) : std::nullopt;
        const auto used = f.size() >= 5 ? linuxutil::detail::parse_uint(f[3]) : std::nullopt;
        if (!size || !used) {
            ++out.malformed_rows;
            continue;
        }
        out.files.push_back({yuzu::shared::unescape_mountinfo(f[0]), *size / 1024, *used / 1024});
    }
    return out;
}

/// swap|<device>|<total_mb>|<used_mb>|/proc/swaps. A validated header-only file is zero rows and `ok`
/// (no swap is a definitive answer); a malformed data line constrains the section and keeps the valid
/// rows; a file that is not /proc/swaps (empty, or no header) is `unavailable`, never an empty `ok`.
[[nodiscard]] inline est::Report swap_report_linux(const SysRead& file) {
    using S = SysRead::Status;
    if (file.status == S::absent)
        return est::Report::failure(est::Outcome::unavailable, std::string{kTokSwapAbsent});
    if (file.status == S::denied)
        return est::Report::failure(est::Outcome::denied, std::string{kTokSwapDenied});
    if (file.status != S::ok)
        return est::Report::failure(est::Outcome::unavailable, std::string{kTokSwapReadFailed});
    const auto p = parse_proc_swaps(file.data);
    if (!p.header_ok)
        return est::Report::failure(est::Outcome::unavailable, std::string{kTokSwapUnrecognised});
    return est::swap_report(p.files, {}, p.malformed_rows > 0 ? kTokSwapMalformedRows : std::string_view{},
                            kSourceProcSwaps);
}

} // namespace yuzu::hardware::linuxestate
