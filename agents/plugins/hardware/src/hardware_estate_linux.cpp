/**
 * hardware_estate_linux.cpp -- the Linux leg of chassis / baseboard / swap / machine_id / model_name.
 *
 * Thin I/O only: every decision (the sysfs-then-table ladder, field hygiene, the machine-id and swap
 * mappings, the outcome and its token) is in hardware_linux_estate.hpp and is unit-tested on every
 * host. This file reads and hands over, then answers through emit_report exactly once.
 *
 *   chassis, baseboard  /sys/class/dmi/id attributes; the SMBIOS table only when a serial read is
 *                       refused (see hardware_linux_estate.hpp for the ladder).
 *   model_name          the sys_vendor, product_name and product_version attributes of the same
 *                       directory.
 *   machine_id          /etc/machine-id, hashed with the fixed-label HMAC (machine_id_hash.hpp).
 *   swap                /proc/swaps.
 *
 * BOUNDEDNESS. Every read is one no-follow, size-capped read of a kernel or state file
 * (posix_secure_read.hpp); none spawns a process. Like every plugin read it carries no deadline of its
 * own: sysfs, procfs and /etc are local.
 *
 * PRIVILEGE. The two serials and the live DMI table are root-only (mode 0400). The packaged unit
 * grants CAP_DAC_READ_SEARCH; each of those reads runs under ScopedCapRaise, which raises the bit in
 * the calling thread when it is permitted and drops it again afterwards, and is a no-op when the bit
 * is already effective or not held (docs/agent-privilege-model.md). Without the capability the serial
 * read is refused and the ladder falls to the table snapshot, then to a `constrained` row.
 * `model_name` reads three world-readable (0444) attributes and raises nothing.
 */
#ifdef __linux__

#include "hardware_estate_linux.hpp"

#include "hardware_estate_emit.hpp"
#include "hardware_linux_estate.hpp"

#include <linux_thread_caps.hpp>
#include <posix_secure_read.hpp>

#include <cerrno>
#include <exception>
#include <optional>
#include <string>

namespace yuzu::hardware::linuxestate {

namespace {

namespace est = yuzu::hardware::estate;
using yuzu::hardware::drivers_inventory::SysRead;
using yuzu::hardware::drivers_inventory::detail::sys_read;
using yuzu::shared::thread_caps::ScopedCapRaise;

constexpr std::size_t kAttrCap = 256;           // one DMI attribute or the machine id (32 hex + newline)
constexpr std::size_t kSwapsCap = 64 * 1024;    // /proc/swaps: a header and one short line per device
constexpr const char* kDmiIdDir = "/sys/class/dmi/id";
constexpr const char* kLiveTable = "/sys/firmware/dmi/tables/DMI";

/// One attribute under the opened dmi directory. `privileged` reads (the serials) run with the
/// capability raised for the one read.
SysRead read_attr(int dir_fd, const char* name, bool privileged) {
    if (privileged) {
        const ScopedCapRaise raise;
        return sys_read(yuzu::shared::read_file_no_follow_at(dir_fd, name, kAttrCap));
    }
    return sys_read(yuzu::shared::read_file_no_follow_at(dir_fd, name, kAttrCap));
}

/// Reads the attributes `kind` needs and nothing else: `model_name` the three world-readable system
/// attributes, chassis and baseboard their six (two of them 0400). A field a kind does not read stays
/// `absent` and is never consulted by that kind's report.
SysfsDmi read_sysfs_dmi(est::Kind kind) {
    SysfsDmi d;
    // The directory is a link into /sys/devices (root-owned), so the leaf is followed; every attribute
    // below is read relative to the opened descriptor and is not followed.
    const auto dir = yuzu::shared::open_dir(kDmiIdDir, yuzu::shared::Leaf::follow);
    if (!dir.opened()) {
        if (dir.err == ENOENT || dir.err == ENOTDIR)
            return d; // present = false
        d.present = true;
        const SysRead why{yuzu::hardware::drivers_inventory::detail::status_from_errno(dir.err), {}};
        d.chassis_type = d.chassis_serial = d.chassis_asset_tag = why;
        d.board_vendor = d.board_name = d.board_serial = why;
        d.sys_vendor = d.product_name = d.product_version = why;
        return d;
    }
    d.present = true;
    const int fd = dir.dir.fd();
    if (kind == est::Kind::model_name) {
        d.sys_vendor = read_attr(fd, "sys_vendor", false);
        d.product_name = read_attr(fd, "product_name", false);
        d.product_version = read_attr(fd, "product_version", false);
        return d;
    }
    d.chassis_type = read_attr(fd, "chassis_type", false);
    d.chassis_serial = read_attr(fd, "chassis_serial", true);
    d.chassis_asset_tag = read_attr(fd, "chassis_asset_tag", false);
    d.board_vendor = read_attr(fd, "board_vendor", false);
    d.board_name = read_attr(fd, "board_name", false);
    d.board_serial = read_attr(fd, "board_serial", true);
    return d;
}

TableBytes read_live_table() {
    const ScopedCapRaise raise;
    auto fr = yuzu::shared::read_file_no_follow(kLiveTable, kTableCap);
    if (!fr.ok())
        return std::nullopt;
    return std::move(fr.data);
}

est::Report build(est::Kind kind, std::string_view data_dir) {
    switch (kind) {
    case est::Kind::chassis:
    case est::Kind::baseboard: {
        const SysfsDmi d = read_sysfs_dmi(kind);
        const bool chassis = kind == est::Kind::chassis;
        // The table is read only when the serial was refused: rung 2 of the ladder.
        std::optional<TableRead> table;
        if ((chassis ? d.chassis_serial : d.board_serial).status == SysRead::Status::denied)
            table = read_system_dmi_table(data_dir);
        return chassis ? chassis_report_linux(d, table) : baseboard_report_linux(d, table);
    }
    case est::Kind::model_name:
        return model_name_report_linux(read_sysfs_dmi(kind));
    case est::Kind::machine_id:
        return machine_id_report_linux(sys_read(yuzu::shared::read_file_no_follow("/etc/machine-id", kAttrCap)));
    case est::Kind::swap:
        return swap_report_linux(sys_read(yuzu::shared::read_file_no_follow("/proc/swaps", kSwapsCap)));
    }
    return est::Report::failure(est::Outcome::unavailable, "linux:unknown_kind");
}

} // namespace

std::optional<TableRead> read_system_dmi_table(std::string_view data_dir) {
    return read_dmi_table(read_live_table, read_dmi_snapshot, data_dir);
}

int run_linux(yuzu::CommandContext& ctx, est::Kind kind, std::string_view data_dir) noexcept {
    try {
        return est::emit_report(ctx, est::kind_name(kind), build(kind, data_dir));
    } catch (...) {
        // Frozen plugin ABI: nothing may propagate. Report it as a degraded read if we still can. If even
        // that cannot be written, rc 1 is the honest answer: it makes the device record store the section
        // as unavailable (`agent:rc=1`), where rc 0 with no rows would record a false "ok" for a read
        // that never happened.
        try {
            return est::emit_report(ctx, est::kind_name(kind),
                                    est::Report::failure(est::Outcome::constrained, "linux:internal_error"));
        } catch (...) {
            return 1;
        }
    }
}

} // namespace yuzu::hardware::linuxestate

#endif // __linux__
