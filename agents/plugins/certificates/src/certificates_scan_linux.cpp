// certificates_scan_linux.cpp -- the Linux shell of the certificates `scan` action (ADR-3010): it reads the mount table
// and /etc/passwd once each and builds the leg, and returns them. The plan (certificates_scan.hpp, scan_plan) decides the
// roots, the local users' directories and the two container stores, refuses every root when the mount table cannot be had
// in full rather than read it as "no network mounts", and applies the delivered password. The candidate rule, the readers
// and the budget are in certificates_scan.hpp.

#include "certificates_scan.hpp"

#if defined(__linux__)

#include "certificates_file_leg.hpp"

#include <network_fstype.hpp>
#include <posix_secure_read.hpp>

namespace yuzu::certificates_scan {

namespace {

constexpr std::size_t kMountTableCap = 16u * 1024 * 1024;
constexpr std::size_t kPasswdCap = 4u * 1024 * 1024;

} // namespace

ScanInputs read_scan_inputs(const cd::PlatformCtx& ctx, const WindowsFactsFn& /*facts*/) {
    const auto table = yuzu::shared::read_file_no_follow("/proc/self/mountinfo", kMountTableCap);
    // The local users: a size-capped no-follow read of /etc/passwd, with no deadline of its own.
    const auto passwd = yuzu::shared::read_file_no_follow("/etc/passwd", kPasswdCap);
    const auto text = [](const auto& r) { return r.ok() ? std::optional<std::string>(r.data) : std::nullopt; };
    ScanInputs in;
    in.os = fsr::Os::linux_os;
    in.mountinfo = text(table);
    in.passwd = text(passwd);
    in.make_leg = [&ctx](std::vector<std::string> mounts) {
        return cd::paced(cd::make_posix_file_leg(std::move(mounts), ctx.stop), ctx.pace);
    };
    return in;
}

} // namespace yuzu::certificates_scan

#endif // __linux__
