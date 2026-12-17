/**
 * disk_actions_linux.cpp -- Linux leg entry points.
 *
 * `volumes`, `partitions` and `topology` are read from /proc/self/mountinfo and /sys/class/block,
 * once each per dispatch, into one Snapshot. Every decision (which mounts are volumes, how a
 * partition or a logical volume resolves to its disks, what a read fault does to the answer) is made
 * by the pure builders in disk_actions_linux_parsers.hpp, which the unit suites run on every host;
 * this file only reads. No privilege is needed. Nothing under a mount point is opened, stat'ed or
 * statvfs'ed, so a stalled network mount cannot hold a dispatch; sizes come from sysfs only.
 *
 * Reads are bounded by size and by count, not by a clock: sysfs and procfs attributes are answered by
 * the kernel without touching storage. The mount table is capped at kMountTableCap, the block device
 * listing at kMaxBlockDevices, each device's slaves/ listing at kMaxSlaves and each attribute at
 * kAttrCap. A read that reaches a cap, or fails with anything but ENOENT, is `unread`, never
 * `absent`: the builders turn it into a constrained answer.
 *
 * `smart` is NOT implemented on Linux. The mechanism could not be BOUND: the spike on 2026-09-03
 * could reach no Linux host with real storage (WSL2 exposes four `Virtual Disk` SCSI nodes, no
 * `/dev/nvme*` character devices, and no `smartctl`), and an `NVME_IOCTL_ADMIN_CMD` path written
 * from the kernel documentation and shipped compile-verified-only is how a dead leg reaches
 * production. The leg reports UNSUPPORTED and says why.
 *
 * What a `smart` implementation should bind, on real hardware:
 *   - NVMe: ioctl(fd, NVME_IOCTL_ADMIN_CMD) with opcode 0x02 (Get Log Page), log identifier 0x02
 *     (SMART / Health Information) -- the same 512-byte structure the Windows leg already decodes,
 *     so the parser is shareable.
 *   - SATA/SAS: SG_IO ATA PASS-THROUGH (12/16), which needs CAP_SYS_RAWIO -- measure whether the
 *     unprivileged agent account can issue it before declaring a support level, exactly as the
 *     Windows leg's zero-access-rights handle was measured rather than assumed.
 */

#if defined(__linux__)

#include "disk_actions_legs.hpp"
#include "disk_actions_linux_parsers.hpp"

#include <posix_secure_read.hpp>

#include <cerrno>
#include <cstddef>
#include <filesystem>
#include <string>
#include <system_error>
#include <vector>

namespace yuzu::disk_actions {

namespace {

namespace ll = yuzu::disk_actions::linuxleg;
namespace fs = std::filesystem;

constexpr std::size_t kMountTableCap = 16u * 1024 * 1024;
constexpr std::size_t kMaxBlockDevices = 4096;
constexpr std::size_t kMaxSlaves = 256;
constexpr std::size_t kAttrCap = 4096;
const fs::path kSysBlock = "/sys/class/block";

/// One sysfs attribute. Only ENOENT is `absent`; an over-cap read, a refusal and any other errno are
/// `unread`.
ll::Attr read_attr(const fs::path& path) {
    const auto r = yuzu::shared::read_file_no_follow(path.string(), kAttrCap);
    if (r.ok())
        return {ll::Read::ok, r.data};
    const bool missing = r.error == yuzu::shared::ReadError::io && r.err == ENOENT;
    return {missing ? ll::Read::absent : ll::Read::unread, {}};
}

/// The entry names of a directory, up to `cap`. `absent` when the directory does not exist, `unread`
/// for any other failure, a failure part-way through the listing or an over-cap directory.
ll::Read list_names(const fs::path& dir, std::size_t cap, std::vector<std::string>& out,
                    bool& incomplete) {
    std::error_code ec;
    fs::directory_iterator it{dir, ec};
    if (ec)
        return ec == std::errc::no_such_file_or_directory ? ll::Read::absent : ll::Read::unread;
    for (; it != fs::directory_iterator{}; it.increment(ec)) {
        if (ec || out.size() >= cap) {
            incomplete = true;
            break;
        }
        out.push_back(it->path().filename().string());
    }
    if (ec)
        incomplete = true;
    return ll::Read::ok;
}

/// The whole disk a partition sits under: the second-to-last component of its /sys/class/block link
/// target (.../block/<disk>/<partition>).
ll::Attr read_parent(const std::string& name) {
    std::error_code ec;
    const fs::path target = fs::read_symlink(kSysBlock / name, ec);
    const std::string parent = target.parent_path().filename().string();
    if (ec || parent.empty())
        return {ll::Read::unread, {}};
    return {ll::Read::ok, parent};
}

ll::BlockDev read_device(const std::string& name) {
    const fs::path dir = kSysBlock / name;
    ll::BlockDev d;
    d.name = name;
    d.dev = read_attr(dir / "dev");
    d.size = read_attr(dir / "size");
    d.partition = read_attr(dir / "partition");
    if (d.partition.read == ll::Read::ok)
        d.parent = read_parent(name);
    // dm/ and md/ exist only on those device kinds; for any other device they are absent.
    if (name.compare(0, 3, "dm-") == 0) {
        d.dm_name = read_attr(dir / "dm" / "name");
        d.dm_uuid = read_attr(dir / "dm" / "uuid");
    }
    if (name.compare(0, 2, "md") == 0) {
        d.md_level = read_attr(dir / "md" / "level");
        if (d.md_level.read == ll::Read::ok)
            d.md_uuid = read_attr(dir / "md" / "uuid");
    }
    bool slaves_incomplete = false;
    d.slaves_read = list_names(dir / "slaves", kMaxSlaves, d.slaves, slaves_incomplete);
    if (slaves_incomplete)
        d.slaves_read = ll::Read::unread;
    return d;
}

ll::Snapshot read_snapshot() {
    ll::Snapshot s;
    const auto mountinfo = yuzu::shared::read_file_no_follow("/proc/self/mountinfo", kMountTableCap);
    if (mountinfo.ok())
        s.mounts = yuzu::shared::mount_entries(mountinfo.data);
    else
        s.mountinfo_unread = true;

    std::vector<std::string> names;
    if (list_names(kSysBlock, kMaxBlockDevices, names, s.enumeration_incomplete) != ll::Read::ok) {
        s.sysfs_unread = true;
        return s;
    }
    for (const std::string& name : names)
        s.devs.push_back(read_device(name));
    return s;
}

/// Apply the report to the context. The typed status goes FIRST: if a later write throws, the result
/// already says what kind of read this was (an UNDECLARED status would be derived as a clean success
/// from rc 0). `volumes` carries its level in the typed status alone; the other two lead with the
/// status row.
void report(yuzu::CommandContext& ctx, const partitions::Report& rep, std::string_view action,
            bool status_row, bool& wrote_any) {
    const partitions::TypedStatus typed = partitions::typed_status(rep.level);
    if (typed.declare) {
        const std::string provenance = rep.reason.empty() ? "linux:" + std::string{action} : rep.reason;
        if (typed.status == YUZU_RESULT_STATUS_UNAVAILABLE)
            mark_result_unavailable(ctx, provenance, "a source this action reads could not be read");
        else
            mark_result_partial(ctx, provenance);
    }
    if (status_row) {
        ctx.write_output(rep.status_row);
        wrote_any = true;
    }
    for (const std::string& row : rep.data_rows)
        ctx.write_output(row);
}

/// Read, build and report one action. A throw (an allocation failure or a bug) must still say the
/// section failed: the typed status first and straight through the SDK, then the log line, then, only
/// when no status row is out yet, the status row; each step has its own guard. `error_token` and
/// `error_row` are literals so no allocation sits between the throw and the report.
int run(yuzu::CommandContext& ctx, std::string_view action,
        partitions::Report (*build)(const ll::Snapshot&), const char* error_token,
        const char* error_row) {
    bool wrote_any = false;
    try {
        report(ctx, build(read_snapshot()), action, error_row != nullptr, wrote_any);
    } catch (...) {
        try {
            ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                                  error_token);
        } catch (...) {
        }
        try {
            spdlog::warn("disk_actions: degraded read ({})", error_token);
        } catch (...) {
        }
        if (error_row != nullptr && !wrote_any) {
            try {
                ctx.write_output(error_row);
            } catch (...) {
            }
        }
    }
    return 0;
}

/// One honest row plus a typed status. The row matters: a consumer that reads
/// rows and never inspects the status must still see something that cannot be
/// mistaken for "this host has no drives".
void emit_unsupported(yuzu::CommandContext& ctx, std::string_view provenance,
                      std::string_view detail) {
    // UNAVAILABLE, not CONSTRAINED: this leg produces no data at all, and
    // "partial data" would be a false description of that (spec-axis F5).
    mark_result_unavailable(ctx, provenance, detail);
}

} // namespace

int emit_smart(yuzu::CommandContext& ctx) {
    write_smart_row(ctx, "-", "-", Bus::Unknown, Media::Unknown, Health::Unsupported, std::nullopt,
                    std::nullopt,
                    "drive health is not implemented on Linux in this release; no mechanism was "
                    "bound against real hardware");
    emit_unsupported(ctx, "linux:smart",
                     "no mechanism bound -- see the descriptor fallback prose");
    return 0;
}

int emit_volumes(yuzu::CommandContext& ctx) {
    return run(ctx, "volumes", ll::build_volumes, "linux:volumes:internal_error", nullptr);
}

int emit_partitions(yuzu::CommandContext& ctx) {
    return run(ctx, "partitions", ll::build_partitions, "linux:partitions:internal_error",
               "status|partitions|constrained|linux:partitions:internal_error");
}

int emit_topology(yuzu::CommandContext& ctx) {
    return run(ctx, "topology", ll::build_topology, "linux:topology:internal_error",
               "status|topology|constrained|linux:topology:internal_error");
}

} // namespace yuzu::disk_actions

#endif // defined(__linux__)
