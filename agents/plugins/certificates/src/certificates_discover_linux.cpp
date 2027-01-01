// certificates_discover_linux.cpp -- the Linux shell of the certificates `discover` action (ADR-3010): it reads the strict
// network mounts and hands them, with the builder of its file leg, to linux_store_plan (certificates_discover_linux_plan.hpp:
// the trust roots, p11-kit source directories, SSH directory and keyrings, each a walk source over the shared ordered
// walker and the bounded content reader), then adds the firmware sources (the UEFI Secure Boot variables and the shim's MOK lists, read
// through agent core's bounded read of one variable) and the TPM source, which says it is not read. The loop, the
// walk, the parsers and the cursor are in certificates_discover.hpp.

#include "certificates_discover.hpp"

#if defined(__linux__)

#include "certificates_delete.hpp"
#include "certificates_discover_linux_plan.hpp"
#include "certificates_file_leg.hpp"
#include "certificates_firmware.hpp"

#include <mount_table_read.hpp>

#include <yuzu/agent/efi_variable_read.hpp>

namespace yuzu::certificates_discover {

namespace {

constexpr std::size_t kMountTableCap = 16u * 1024 * 1024;

namespace fw = ::yuzu::certificates_firmware;

} // namespace

std::vector<Source> build_platform_plan(const PlatformCtx& ctx) {
    // The strict network mounts are read once; a mount table that cannot be had in full, or has a row the parser cannot
    // take, refuses every root (linux_store_plan) rather than read as "no network mounts".
    std::vector<Source> plan = linux_store_plan(
        yuzu::shared::fs_walk::read_strict_network_mounts(kMountTableCap), [&ctx](std::vector<std::string> mounts) {
            return paced(make_posix_file_leg(std::move(mounts), ctx.stop), ctx.pace, ctx.yielding);
        });

    // The firmware: the Secure Boot variables and the shim's MOK lists, each read through agent core's bounded read of one
    // variable (the only read of one there is: the plugin opens no firmware path itself), then the TPM endorsement
    // certificate, which is not read on any OS (its source says so).
    for (Source& s : fw::firmware_sources([](ya::EfiVar var) { return ya::read_efi_variable(var, ya::kEfiVariableDeadline); },
                                          ctx.stop))
        plan.push_back(std::move(s));
    plan.push_back(fw::tpm_source());
    return plan;
}

} // namespace yuzu::certificates_discover

namespace yuzu::certificates_delete {

std::vector<DeleteTarget> build_delete_targets(const DeleteCtx& ctx) {
    namespace cd = ::yuzu::certificates_discover;
    // The same trust roots over the same strict network mounts as `discover`, read through a leg that is not paced: a delete
    // is one call, not a walk the governor slices. The file act reads through that leg's own reader, so a path on a network
    // mount is refused there as it is in the lookup.
    FileOps ops;
    ops.unlink_unchanged = unlink_unchanged;
    ops.now = [] { return std::chrono::steady_clock::now(); };
    std::vector<cd::Source> plan = cd::linux_store_plan(
        yuzu::shared::fs_walk::read_strict_network_mounts(cd::kMountTableCap), [&](std::vector<std::string> mounts) {
            cd::FileLeg leg = cd::make_posix_file_leg(std::move(mounts), ctx.stop);
            ops.read_chunk = leg.read_chunk;
            return leg;
        });
    return linux_delete_targets(std::move(plan), ops);
}

} // namespace yuzu::certificates_delete

#endif // __linux__
