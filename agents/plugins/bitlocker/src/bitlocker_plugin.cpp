/**
 * bitlocker_plugin.cpp -- disk encryption state for Yuzu.
 *
 * Actions:
 *   "state" -- one `encryption|<volume>|<state>|<method>` row per volume.
 *
 * The answer is the AM-12 row schema of the protection daily-sync source
 * (agents/shared/protection_row_schema.hpp): `status|state|<level>|<tokens>` first, then the
 * schema rows. A degraded read is constrained or typed, never supported with fewer rows, and the
 * command returns 0 for every answered read.
 *
 * Acquisition, per OS:
 *   - windows: Win32_EncryptableVolume WMI query + per-volume GetConversionStatus() and
 *     GetEncryptionMethod() calls, in-process (rung 1). No subprocess.
 *   - linux: libblkid TYPE=="crypto_LUKS" enumeration, plus a read-only open of each block
 *     device to tell a host that refuses the caller from one that has no LUKS device (rung 1).
 *     No subprocess.
 *   - macos: `fdesetup status` and `diskutil apfs list` through the bounded subprocess runner as
 *     direct argv (rung 2), driven by bitlocker_macos_leg.hpp.
 */

#include <yuzu/plugin.hpp>

#include <constraint_accumulator.hpp>
#include <inventory_status_row.hpp> // format_status_row

#include <spdlog/spdlog.h>

#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#ifdef __linux__
#include <memory>      // std::unique_ptr
#include <type_traits> // std::remove_pointer_t — blkid_cache/blkid_dev_iterate RAII wrappers
#endif

#ifdef _WIN32
#include <win_str.hpp>   // yuzu::win::to_wide (#1681)
#include <wmi_bounded.hpp> // yuzu::shared::wmi bounded WMI query/method call
                            // (Windows-only; agents/shared, authored in
                            // parallel on PR3.3a — see bitlocker_windows_wmi.hpp)
#include "bitlocker_windows_wmi.hpp"
#elif defined(__linux__)
#include <blkid/blkid.h>
#include <fcntl.h>

#include <cerrno>
#include <filesystem>
#include <system_error>

#include <yuzu/agent/scoped_fd.hpp> // yuzu::agent::ScopedFd

#include "bitlocker_linux_parsers.hpp"
#elif defined(__APPLE__)
#include <chrono>

#include "bitlocker_macos_leg.hpp"
#endif

namespace {

// The answer of the one action, in the AM-12 row schema of the protection daily-sync source
// (agents/shared/protection_row_schema.hpp): the status row first, then the schema rows. A degraded
// read is `constrained` with closed tokens, never `supported` with fewer rows. A command that
// answered returns 0 whatever the answer says.
void emit_state(yuzu::CommandContext& ctx, const std::vector<std::string>& rows,
                const yuzu::shared::ConstraintAccumulator& constraint) {
    const bool constrained = constraint.any_failure();
    const std::string reason = constraint.reason();
    ctx.write_output(yuzu::shared::format_status_row(
        "state",
        constrained ? yuzu::shared::StatusLevel::constrained : yuzu::shared::StatusLevel::supported,
        reason));
    for (const auto& row : rows)
        ctx.write_output(row);
    if (constrained)
        ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                              reason);
    else
        ctx.set_result_status(YUZU_RESULT_STATUS_OK, YUZU_RESULT_COMPLETENESS_FULL, "");
}

#if defined(_WIN32) || defined(__linux__)
// A read that produced no answer: the status row and the typed status both carry the one token.
void emit_unanswered(yuzu::CommandContext& ctx, YuzuResultStatus status, std::string_view token) {
    ctx.write_output(
        yuzu::shared::format_status_row("state", yuzu::shared::StatusLevel::constrained, token));
    ctx.set_result_status(status, YUZU_RESULT_COMPLETENESS_PARTIAL, token);
}
#endif

#ifdef __APPLE__
// A generous per-call wall-clock bound for the local disk-encryption tools
// (fdesetup/diskutil). Long enough never to fire in practice, short enough
// that a wedged tool cannot pin the instruction worker forever.
constexpr std::chrono::seconds kBitlockerCmdDeadline{20};
#endif

#ifdef _WIN32

// root\CIMV2\Security\MicrosoftVolumeEncryption requires admin privilege
// (MS docs) — shared by both WMI calls below.
constexpr wchar_t kBitlockerWmiNamespace[] = L"root\\CIMV2\\Security\\MicrosoftVolumeEncryption";

// One WMI enumeration of Win32_EncryptableVolume, then per volume its conversion status and
// method (rows: bitlocker_windows_wmi.hpp). A volume list that came back empty is a supported,
// empty answer; a failed query is typed, and no row says anything about the volumes.
void report_bitlocker_status(yuzu::CommandContext& ctx) {
    // sink: bitlocker/report_bitlocker_status#1 -- rung 1, in-process WMI
    // query (Win32_EncryptableVolume).
    auto query = yuzu::shared::wmi::run_bounded_wmi_query(
        kBitlockerWmiNamespace,
        L"SELECT DeviceID, DriveLetter, ProtectionStatus FROM Win32_EncryptableVolume");

    if (query.error.has_value()) {
        // This namespace is admin-only: an unprivileged run is a typed permission_denied, not a
        // raw COM failure. The failure text goes to the log, never to the answer.
        if (yuzu::bitlocker::windows::is_permission_denied(query.error)) {
            emit_unanswered(ctx, YUZU_RESULT_STATUS_PERMISSION_DENIED, "bitlocker:access_denied");
        } else {
            spdlog::warn("bitlocker: Win32_EncryptableVolume query failed: {}", *query.error);
            emit_unanswered(ctx, YUZU_RESULT_STATUS_UNAVAILABLE, "bitlocker:wmi_query_failed");
        }
        return;
    }

    yuzu::shared::ConstraintAccumulator constraint;
    if (query.truncated) {
        // More encryptable volumes than the shared WMI helper's row cap: the rest were dropped, so
        // the list must not read as the full picture.
        constraint.add_failure("bitlocker:volume_enumeration_truncated");
    }

    // sink: bitlocker/report_bitlocker_status#2 and #3 -- rung 1, in-process WMI method calls
    // (GetConversionStatus, GetEncryptionMethod), one of each per enumerated volume, through
    // acquire_state_rows' injected-executor seam (bitlocker_windows_wmi.hpp).
    const auto rows = yuzu::bitlocker::windows::acquire_state_rows(
        yuzu::bitlocker::windows::parse_encryptable_volumes(query.rows),
        [&](const std::string& object_path,
            const std::string& method_name) -> std::optional<yuzu::bitlocker::windows::WmiRow> {
            auto call = yuzu::shared::wmi::exec_object_method(
                kBitlockerWmiNamespace, yuzu::win::to_wide(object_path),
                yuzu::win::to_wide(method_name), {});
            if (call.error.has_value()) {
                // A failed call degrades only that volume's one field.
                spdlog::warn("bitlocker: {} failed: {}", method_name, *call.error);
                return std::nullopt;
            }
            if (call.rows.empty())
                return std::nullopt;
            return call.rows.front();
        },
        constraint);
    emit_state(ctx, rows, constraint);
}

#elif defined(__linux__)

// Enumerate raw LUKS-formatted block devices via libblkid -- a system
// pkg-config library (util-linux), not vcpkg. `blkid_probe_all` forces a
// live device scan rather than trusting a possibly-stale/missing
// /etc/blkid/blkid.tab cache file (the same thing the standalone `blkid`
// CLI does when no cache exists), so this stays a genuine rung-1 read
// rather than a cache hit that could go silently stale. Returns the device
// basenames (`sda3`), or nullopt when libblkid cannot be set up at all. A probe
// that failed, or a listed device that could not be verified, goes into `facts`:
// either means the list may be short.
std::optional<std::vector<std::string>>
enumerate_luks_devices(yuzu::bitlocker::linux_dm::ScanFacts& facts) {
    std::vector<std::string> devices;

    blkid_cache raw_cache = nullptr;
    if (blkid_get_cache(&raw_cache, nullptr) != 0 || !raw_cache)
        return std::nullopt;
    // RAII from the moment of acquisition: the push_back below can throw
    // std::bad_alloc, and this is a long-lived daemon.
    std::unique_ptr<std::remove_pointer_t<blkid_cache>, decltype(&blkid_put_cache)> cache{
        raw_cache, &blkid_put_cache};
    facts.probe_failed = blkid_probe_all(cache.get()) != 0;

    blkid_dev_iterate raw_iter = blkid_dev_iterate_begin(cache.get());
    if (!raw_iter)
        return std::nullopt;
    std::unique_ptr<std::remove_pointer_t<blkid_dev_iterate>, decltype(&blkid_dev_iterate_end)>
        iter{raw_iter, &blkid_dev_iterate_end};

    blkid_dev_set_search(iter.get(), "TYPE", "crypto_LUKS");
    blkid_dev dev = nullptr;
    while (blkid_dev_next(iter.get(), &dev) == 0) {
        dev = blkid_verify(cache.get(), dev);
        const char* devname = dev ? blkid_dev_devname(dev) : nullptr;
        if (!devname) {
            facts.device_dropped = true;
            continue;
        }
        std::string full{devname};
        auto slash = full.rfind('/');
        devices.push_back(slash == std::string::npos ? full : full.substr(slash + 1));
    }
    return devices;
}

// The names of the block devices the kernel lists in /sys/class/block. The error-code form
// throughout: an error opening or walking the directory (a missing one included) ends the walk
// with what was collected and is recorded in `facts`, so the list is never taken for whole.
std::vector<std::string> list_block_devices(yuzu::bitlocker::linux_dm::ScanFacts& facts) {
    std::vector<std::string> names;
    std::error_code ec;
    for (std::filesystem::directory_iterator it{"/sys/class/block", ec}, end; !ec && it != end;
         it.increment(ec))
        names.push_back(it->path().filename().string());
    facts.listing_failed = static_cast<bool>(ec);
    return names;
}

// errno of a read-only open of /dev/<name>, or 0 when it opened. The descriptor is closed by its
// guard; nothing is read.
int open_block_device_errno(const std::string& name) {
    const int fd = ::open(("/dev/" + name).c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    const int err = fd < 0 ? errno : 0;
    const yuzu::agent::ScopedFd guard{fd};
    return err;
}

void list_luks_volumes(yuzu::CommandContext& ctx) {
    yuzu::bitlocker::linux_dm::ScanFacts facts;
    yuzu::shared::ConstraintAccumulator constraint;

    // A host that refuses the caller the block devices cannot be probed: a probe that found no
    // LUKS device there has not shown there is none, so the answer is permission_denied.
    // sink: bitlocker/list_luks_volumes#1 -- rung 1, a read-only open of each /dev node.
    if (yuzu::bitlocker::linux_dm::devices_refused(list_block_devices(facts),
                                                   open_block_device_errno, constraint)) {
        emit_unanswered(ctx, YUZU_RESULT_STATUS_PERMISSION_DENIED,
                        "bitlocker:block_devices_unreadable");
        return;
    }

    // sink: bitlocker/list_luks_volumes#2 -- rung 1, in-process libblkid enumeration.
    const auto devices = enumerate_luks_devices(facts);
    if (!devices) {
        emit_unanswered(ctx, YUZU_RESULT_STATUS_CONSTRAINED, "bitlocker:blkid_unavailable");
        return;
    }
    yuzu::bitlocker::linux_dm::record_scan_failures(facts, constraint);
    const auto rows = yuzu::bitlocker::linux_dm::luks_state_rows(*devices, constraint);
    emit_state(ctx, rows, constraint);
}

#elif defined(__APPLE__)

// `fdesetup status` then `diskutil apfs list` (rows: bitlocker_macos_leg.hpp). A tool cut short
// ends the read and is also reported on the typed result seam, so the daily sync can tell a
// cut-short read from an empty one.
void report_filevault_status(yuzu::CommandContext& ctx) {
    // sink: bitlocker/report_filevault_status#1 and #2 -- rung 2, clean argv through the bounded
    // runner (no shell): /usr/bin/fdesetup status, then /usr/sbin/diskutil apfs list.
    const auto leg = yuzu::bitlocker::macos::run_state_leg([](const std::vector<std::string>& argv) {
        auto res = yuzu::agent::run_bounded_subprocess(
            argv, yuzu::agent::SubprocessOptions{.deadline = kBitlockerCmdDeadline});
        if (res.timed_out || !res.tool_ran || res.output_truncated)
            spdlog::warn("bitlocker: degraded {} (timed_out={}, tool_ran={}, truncated={})",
                         argv.front(), res.timed_out, res.tool_ran, res.output_truncated);
        return res;
    });
    emit_state(ctx, leg.rows, leg.constraint);
    if (leg.failure)
        ctx.set_result_status(leg.failure->status, leg.failure->completeness,
                              leg.failure->provenance);
}

#endif

// ── ABI4 capability declarations (#2204) ────────────────────────────────────
//
// windows: Win32_EncryptableVolume WMI query + per-volume GetConversionStatus() and
//   GetEncryptionMethod() calls, in-process -- rung 1, no subprocess.
// linux: libblkid TYPE=="crypto_LUKS" enumeration, in-process -- rung 1, no subprocess.
// macos: fdesetup status + diskutil apfs list via the bounded runner, direct argv -- rung 2.
const YuzuActionDescriptor kActionDescriptors[] = {
    {"state",
     /* linux   = */ {YUZU_SUPPORT_SUPPORTED, 1, "libblkid", nullptr},
     /* macos   = */ {YUZU_SUPPORT_SUPPORTED, 2, "fdesetup+diskutil", nullptr},
     /* windows = */ {YUZU_SUPPORT_SUPPORTED, 1, "wmi_encryptable_volume", nullptr}},
};

} // namespace

class BitlockerPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "bitlocker"; }
    std::string_view version() const noexcept override { return "0.3.0"; }
    std::string_view description() const noexcept override {
        return "Disk encryption status — BitLocker, LUKS, FileVault";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"state", nullptr};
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

    int execute(yuzu::CommandContext& ctx, std::string_view action,
                yuzu::Params /*params*/) override {

        if (action == "state") {
#ifdef _WIN32
            report_bitlocker_status(ctx);
#elif defined(__linux__)
            list_luks_volumes(ctx);
#elif defined(__APPLE__)
            report_filevault_status(ctx);
#endif
            return 0;
        }

        ctx.write_output(std::format("unknown action: {}", action));
        return 1;
    }
};

YUZU_PLUGIN_EXPORT(BitlockerPlugin)
