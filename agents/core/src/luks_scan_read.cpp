// luks_scan_read.cpp -- bounded scan of the block devices for LUKS. See luks_scan_read.hpp for why
// this lives in agent-core rather than in the plugin that uses it.

#include <yuzu/agent/luks_scan_read.hpp>

#include "bounded_run.hpp"

#include <spdlog/spdlog.h>

#include <algorithm>
#include <utility>

#ifdef __linux__
#include <fcntl.h>
#include <linux/cdrom.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <cerrno>
#include <filesystem>
#include <system_error>

#include <yuzu/agent/scoped_fd.hpp>
#endif

namespace yuzu::agent {

namespace {

// Process-wide: one scan in flight.
SingleFlightSlot& g_luks_scan_slot = bounded_run::new_slot();

// `luks:<cause>` of a scan that did not complete (ADR-3008 D4): the daily sync skips on the cause.
std::string cause_token(BoundedStatus status) {
    return std::string("luks:").append(bounded_cause(status));
}

LuksScan scan(const LuksScanOps& ops, std::chrono::steady_clock::time_point until) {
    LuksScan out;
    std::vector<std::string> names;
    out.listing_failed = !ops.list(names);
    std::vector<std::pair<std::string, LuksProbe>> probed;
    std::vector<std::string> running; // the names whose own probe read a full header
    for (const auto& name : names) {
        if (std::chrono::steady_clock::now() >= until) {
            out.failure = cause_token(BoundedStatus::TimedOut);
            break;
        }
        spdlog::debug("luks scan: probing {}", name); // the last one names a device that hangs
        probed.emplace_back(name, ops.probe(name));
        if (probed.back().second.full_header)
            running.push_back(name);
    }
    // Judged after every probe: the array answers for its member only when this scan's own probe
    // found it running. One that was not listed, or showed nothing then, leaves the member.
    for (const auto& [name, probe] : probed) {
        // A device that has left the list is not a device this host has.
        if (probe.result == LuksProbeResult::not_luks || !ops.listed(name))
            continue;
        if (!probe.md_holder.empty() &&
            std::ranges::find(running, probe.md_holder) != running.end() &&
            ops.listed(probe.md_holder))
            continue;
        if (probe.result == LuksProbeResult::luks)
            out.devices.push_back(name);
        else if (probe.result == LuksProbeResult::damaged) {
            spdlog::warn("luks scan: {} has a LUKS signature that does not show a volume", name);
            out.damaged.push_back(name);
        }
        else if (probe.result == LuksProbeResult::reencrypting) {
            spdlog::warn("luks scan: {} is under LUKS2 re-encryption", name);
            out.reencrypting.push_back(name);
        }
        else if (probe.result == LuksProbeResult::null_cipher) {
            spdlog::warn("luks scan: {} names the null cipher", name);
            out.null_cipher.push_back(name);
        }
        else {
            spdlog::warn("luks scan: {} not probed (errno {})", name, probe.error);
            out.unread.push_back(probe.error);
        }
    }
    return out;
}

// The driver is instantiated here so every byte the detached thread runs is agent-core text.
LuksScan bounded_scan(std::chrono::milliseconds deadline, LuksScanOps ops) {
    const auto until = std::chrono::steady_clock::now() + deadline;
    LuksScan out = bounded_run::run_bounded_read<LuksScan>(
        g_luks_scan_slot, deadline, "luks scan",
        // Every capture is by value: the worker can outlive this call.
        // A throw reaches the driver, which reads it as TimedOut (ADR-3008 D2).
        [until, ops = std::move(ops)]() -> LuksScan { return scan(ops, until); });
    if (out.status != BoundedStatus::Completed)
        out.failure = cause_token(out.status);
    return out;
}

#ifdef __linux__

bool list_block_devices(std::vector<std::string>& names) {
    return detail::list_sysfs_block("/sys/class/block", names);
}

// An error other than "not there" counts as listed, so the device is reported as not probed.
bool block_device_listed(const std::string& name) {
    std::error_code ec;
    return std::filesystem::exists("/sys/class/block/" + name, ec) || ec;
}

static_assert(detail::kNoMedium == ENOMEDIUM && detail::kCdNoDisc == CDS_NO_DISC &&
              detail::kCdTrayOpen == CDS_TRAY_OPEN);

LuksProbe probe_block_device(const std::string& name) {
    const int raw = ::open(detail::device_node(name).c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    const int open_error = raw < 0 ? errno : 0;
    const ScopedFd fd{raw};
    if (!fd)
        return {LuksProbeResult::unread, open_error};
    struct stat node{};
    if (::fstat(fd.get(), &node) != 0)
        return {LuksProbeResult::unread, errno};
    // A node that is not the listed device says nothing about it.
    if (!S_ISBLK(node.st_mode) ||
        !detail::has_device_number("/sys/class/block", name, major(node.st_rdev),
                                   minor(node.st_rdev)))
        return {LuksProbeResult::unread, ENODEV};
    const off_t device_bytes = ::lseek(fd.get(), 0, SEEK_END);
    if (device_bytes < 0)
        return {LuksProbeResult::unread, errno};

    return detail::judge_device(
        [&fd](std::uint64_t offset, unsigned char* out, std::size_t size) -> long {
            const ssize_t got = ::pread(fd.get(), out, size, static_cast<off_t>(offset));
            return got >= 0 ? static_cast<long>(got) : -static_cast<long>(errno);
        },
        static_cast<std::uint64_t>(device_bytes),
        [&fd](int error) {
            return detail::is_empty_drive(error,
                                          ::ioctl(fd.get(), CDROM_DRIVE_STATUS, CDSL_CURRENT));
        },
        [&name] { return detail::md_array_holding("/sys/class/block", name); },
        [&name] { return detail::has_partitions("/sys/class/block", name); });
}

#endif

} // namespace

LuksScan read_luks_devices_bounded(std::chrono::milliseconds deadline) {
#ifdef __linux__
    return bounded_scan((std::min)(deadline, kLuksScanDeadline),
                        {list_block_devices, probe_block_device, block_device_listed});
#else
    (void)deadline;
    LuksScan out;
    out.failure = "luks:unsupported";
    return out;
#endif
}

LuksScan read_luks_devices_bounded_for_test(std::chrono::milliseconds deadline,
                                            const LuksScanOps& ops) {
    return bounded_scan(deadline, ops);
}

} // namespace yuzu::agent
