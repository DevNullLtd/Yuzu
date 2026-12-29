// luks_scan_read.cpp -- bounded scan of the block devices for LUKS. See luks_scan_read.hpp for why
// this lives in agent-core rather than in the plugin that uses it.

#include <yuzu/agent/luks_scan_read.hpp>

#include "bounded_run.hpp"

#include <algorithm>
#include <utility>

#ifdef __linux__
#include <fcntl.h>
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
    for (const auto& name : names) {
        if (std::chrono::steady_clock::now() >= until) {
            out.failure = cause_token(BoundedStatus::TimedOut);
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

LuksProbe probe_block_device(const std::string& name) {
    std::string node = name;
    std::replace(node.begin(), node.end(), '!', '/'); // sysfs writes the '/' of a node name as '!'
    const int raw = ::open(("/dev/" + node).c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    const int open_error = raw < 0 ? errno : 0;
    const ScopedFd fd{raw};
    if (!fd)
        return {LuksProbeResult::unread, open_error};

    const LuksProbe probe = detail::probe_luks_signature(
        [&fd](std::uint64_t offset, unsigned char* out, std::size_t size) -> long {
            const ssize_t got = ::pread(fd.get(), out, size, static_cast<off_t>(offset));
            if (got >= 0)
                return static_cast<long>(got);
            // A drive with no medium holds nothing to read.
            return errno == ENOMEDIUM ? 0 : -static_cast<long>(errno);
        });
    if (probe.result == LuksProbeResult::luks &&
        detail::held_by_md_array("/sys/class/block", name))
        return {LuksProbeResult::not_luks, 0};
    return probe;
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
