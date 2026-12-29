// luks_scan_read.cpp -- bounded scan of the block devices for LUKS. See luks_scan_read.hpp for why
// this lives in agent-core rather than in the plugin that uses it.

#include <yuzu/agent/luks_scan_read.hpp>

#include "bounded_run.hpp"

#include <algorithm>
#include <utility>

#ifdef __linux__
#include <blkid/blkid.h>
#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <filesystem>
#include <memory>
#include <string_view>
#include <system_error>
#include <type_traits>

#include <yuzu/agent/scoped_fd.hpp>
#endif

namespace yuzu::agent {

namespace {

// Process-wide: one scan in flight.
SingleFlightSlot& g_luks_scan_slot = bounded_run::new_slot();

LuksScan scan(const LuksScanOps& ops, std::chrono::steady_clock::time_point until) {
    LuksScan out;
    std::vector<std::string> names;
    out.listing_failed = !ops.list(names);
    for (const auto& name : names) {
        if (std::chrono::steady_clock::now() >= until) {
            out.failure = "luks:timeout";
            break;
        }
        const LuksProbe probe = ops.probe(name);
        if (probe.result == LuksProbeResult::luks)
            out.devices.push_back(name);
        // A device that left the list while it was being probed is not a device this host has.
        else if (probe.result == LuksProbeResult::unread && ops.listed(name))
            out.unread.push_back(probe.error);
    }
    return out;
}

// The driver is instantiated here so every byte the detached thread runs is agent-core text.
LuksScan bounded_scan(std::chrono::milliseconds deadline, LuksScanOps ops) {
    const auto until = std::chrono::steady_clock::now() + deadline;
    LuksScan out = bounded_run::run_bounded_read<LuksScan>(
        g_luks_scan_slot, deadline, "luks scan",
        // Every capture is by value: the worker can outlive this call.
        [until, ops = std::move(ops)]() -> LuksScan {
            try {
                return scan(ops, until);
            } catch (...) {
                LuksScan failed;
                failed.failure = "luks:unreadable";
                return failed;
            }
        });
    if (out.status == BoundedStatus::TimedOut)
        out.failure = "luks:timeout";
    else if (out.status != BoundedStatus::Completed)
        out.failure = "luks:busy";
    return out;
}

#ifdef __linux__

bool list_block_devices(std::vector<std::string>& names) {
    std::error_code ec;
    for (std::filesystem::directory_iterator it{"/sys/class/block", ec}, end; !ec && it != end;
         it.increment(ec))
        names.push_back(it->path().filename().string());
    return !ec;
}

// An error other than "not there" counts as listed, so the device is reported as not probed.
bool block_device_listed(const std::string& name) {
    std::error_code ec;
    return std::filesystem::exists("/sys/class/block/" + name, ec) || ec;
}

LuksProbe probe_block_device(const std::string& name) {
    std::string node = name;
    std::replace(node.begin(), node.end(), '!', '/'); // sysfs writes the '/' of a node name as '!'
    const int raw = ::open(("/dev/" + node).c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    const int open_error = raw < 0 ? errno : 0;
    const ScopedFd fd{raw};
    if (!fd)
        return {LuksProbeResult::unread, open_error};

    // One read first: it carries the errno libblkid does not, and a drive with no medium or a
    // device of size 0 (an unattached loop device) holds nothing to probe.
    char first[512];
    const ssize_t got = ::pread(fd.get(), first, sizeof first, 0);
    if (got == 0 || (got < 0 && errno == ENOMEDIUM))
        return {LuksProbeResult::not_luks, 0};
    if (got < 0)
        return {LuksProbeResult::unread, errno};

    const std::unique_ptr<std::remove_pointer_t<blkid_probe>, decltype(&blkid_free_probe)> probe{
        blkid_new_probe(), &blkid_free_probe};
    if (!probe || blkid_probe_set_device(probe.get(), fd.get(), 0, 0) != 0 ||
        blkid_probe_enable_superblocks(probe.get(), 1) != 0 ||
        blkid_probe_set_superblocks_flags(probe.get(), BLKID_SUBLKS_TYPE) != 0)
        return {LuksProbeResult::unread, 0};
    const int found = blkid_do_safeprobe(probe.get());
    if (found == 1) // no superblock this library knows
        return {LuksProbeResult::not_luks, 0};
    const char* type = nullptr;
    if (found != 0 || blkid_probe_lookup_value(probe.get(), "TYPE", &type, nullptr) != 0 || !type)
        return {LuksProbeResult::unread, 0}; // failed, or two signatures (ambivalent)
    return {std::string_view{type} == "crypto_LUKS" ? LuksProbeResult::luks
                                                    : LuksProbeResult::not_luks,
            0};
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
