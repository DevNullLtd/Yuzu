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
    std::vector<cd::Source> plan;

    const auto table = yuzu::shared::read_file_no_follow("/proc/self/mountinfo", kMountTableCap);
    const bool table_ok = table.ok();
    std::vector<std::string> mounts;
    if (table_ok)
        mounts = yuzu::shared::network_mount_points(table.data, /*strict=*/true);
    const cd::FileLeg leg = cd::paced(cd::make_posix_file_leg(std::move(mounts), ctx.stop), ctx.pace);

    // The local users: a size-capped no-follow read of /etc/passwd, with no deadline of its own (uid 0 and from 1000,
    // at most kMaxScanUsers). A file that cannot be read is one failed source; past the limit, or for a home whose
    // path cannot be used, the rest is a gap on a source of its own.
    LocalUsers users;
    std::optional<cd::Source> users_gap;
    if (const auto passwd = yuzu::shared::read_file_no_follow("/etc/passwd", kPasswdCap); passwd.ok()) {
        users = local_user_homes(passwd.data);
        if (users.truncated || users.dropped != 0)
            users_gap = status_source("scan:users", {"partial", "walk_budget"}, /*finished_gap=*/true);
    } else {
        users_gap = status_source("scan:users", {"inaccessible", "read_failed"});
    }

    for (const ScanRoot& root : linux_roots(users.users))
        plan.push_back(table_ok ? scan_source(root, leg, operator_password) : status_source("scan:" + root.path, {"inaccessible", "read_failed"}));
    // The two container stores, always: their ids do not depend on what a store holds (a cursor names the plan), and the
    // stores' own metadata is read under the leg's mount rule like every other root.
    for (const LayerStore& store : kLayerStores)
        plan.push_back(table_ok ? container_layer_source(store, leg)
                                : status_source(std::string(store.id), {"inaccessible", "read_failed"}));
    if (users_gap)
        plan.push_back(std::move(*users_gap));
    return plan;
}

} // namespace yuzu::certificates_scan

#endif // __linux__
