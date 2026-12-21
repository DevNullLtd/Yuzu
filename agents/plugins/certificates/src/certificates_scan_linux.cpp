// certificates_scan_linux.cpp -- the Linux shell of the certificates `scan` action (ADR-3010): it reads the strict network
// mounts (agents/shared/mount_table_read.hpp, which answers nothing for a mount table with a row it cannot parse) and
// /etc/passwd (through the bounded content read) once each and builds the leg, and returns them. The plan (certificates_scan.hpp, scan_plan) decides the
// roots, the local users' directories and the two container stores, refuses every root when the mount table cannot be had
// in full rather than read it as "no network mounts", and applies the delivered password. The candidate rule, the readers
// and the budget are in certificates_scan.hpp.

#include "certificates_scan.hpp"

#if defined(__linux__)

#include "certificates_file_leg.hpp"

#include <mount_table_read.hpp>

namespace yuzu::certificates_scan {

namespace {

constexpr std::size_t kMountTableCap = 16u * 1024 * 1024;
constexpr std::size_t kPasswdCap = 4u * 1024 * 1024;

} // namespace

ScanInputs read_scan_inputs(const cd::PlatformCtx& ctx, const WindowsFactsFn& /*facts*/) {
    // The local users: /etc/passwd through the bounded content read (a regular file, never a link), whole or not at all.
    const cd::SmallFileRead passwd = cd::read_small_file("/etc/passwd", kPasswdCap, cd::bounded_chunk_reader({}),
                                                         [] { return std::chrono::steady_clock::now(); }, ctx.stop);
    ScanInputs in;
    in.os = fsr::Os::linux_os;
    in.network_mounts = yuzu::shared::fs_walk::read_strict_network_mounts(kMountTableCap);
    in.passwd = passwd.text;
    in.passwd_cause = passwd.cause;
    in.make_leg = [&ctx](std::vector<std::string> mounts) {
        return cd::paced(cd::make_posix_file_leg(std::move(mounts), ctx.stop), ctx.pace, ctx.yielding);
    };
    return in;
}

} // namespace yuzu::certificates_scan

#endif // __linux__
