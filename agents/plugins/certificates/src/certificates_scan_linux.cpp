// certificates_scan_linux.cpp -- the Linux shell of the certificates `scan` action (ADR-3010): the roots of
// certificates_scan.hpp's tables, the local users' browser and NSS profile directories, each a walk source over the
// shared file source, and the two container stores (certificates_scan.hpp, container layers). The mount table is read
// once; a table that cannot be had in full refuses every root rather than read as "no network mounts". The candidate
// rule, the readers and the budget are in certificates_scan.hpp.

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

std::vector<cd::Source> build_scan_plan(const cd::PlatformCtx& ctx, const char* operator_password) {
    const auto table = yuzu::shared::read_file_no_follow("/proc/self/mountinfo", kMountTableCap);
    // The local users: a size-capped no-follow read of /etc/passwd, with no deadline of its own.
    const auto passwd = yuzu::shared::read_file_no_follow("/etc/passwd", kPasswdCap);
    const auto text = [](const auto& r) { return r.ok() ? std::optional<std::string>(r.data) : std::nullopt; };
    return linux_scan_plan(
        text(table), text(passwd),
        [&ctx](std::vector<std::string> mounts) {
            return cd::paced(cd::make_posix_file_leg(std::move(mounts), ctx.stop), ctx.pace);
        },
        operator_password);
}

} // namespace yuzu::certificates_scan

#endif // __linux__
