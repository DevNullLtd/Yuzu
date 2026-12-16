// certificates_scan_linux.cpp -- the Linux shell of the certificates `scan` action (ADR-3010): it reads the strict network
// mounts (agents/shared/mount_table_read.hpp, which answers nothing for a mount table with a row it cannot parse) and
// /etc/passwd once each and builds the leg, and returns them. The plan (certificates_scan.hpp, scan_plan) decides the
// roots, the local users' directories and the two container stores, refuses every root when the mount table cannot be had
// in full rather than read it as "no network mounts", and applies the delivered password. The candidate rule, the readers
// and the budget are in certificates_scan.hpp.

#include "certificates_scan.hpp"

#if defined(__linux__)

#include "certificates_file_leg.hpp"

#include <mount_table_read.hpp>
#include <posix_secure_read.hpp>

namespace yuzu::certificates_scan {

namespace {

constexpr std::size_t kMountTableCap = 16u * 1024 * 1024;
constexpr std::size_t kPasswdCap = 4u * 1024 * 1024;

} // namespace

ScanInputs read_scan_inputs(const cd::PlatformCtx& ctx, const WindowsFactsFn& /*facts*/) {
    // The local users: a size-capped no-follow read of /etc/passwd, with no deadline of its own.
    const auto passwd = yuzu::shared::read_file_no_follow("/etc/passwd", kPasswdCap);
    const auto text = [](const auto& r) { return r.ok() ? std::optional<std::string>(r.data) : std::nullopt; };
    ScanInputs in;
    in.os = fsr::Os::linux_os;
    in.network_mounts = yuzu::shared::fs_walk::read_strict_network_mounts(kMountTableCap);
    in.passwd = text(passwd);
    in.make_leg = [&ctx](std::vector<std::string> mounts) {
        return cd::paced(cd::make_posix_file_leg(std::move(mounts), ctx.stop), ctx.pace);
    };
    return in;
}

} // namespace yuzu::certificates_scan

#endif // __linux__
