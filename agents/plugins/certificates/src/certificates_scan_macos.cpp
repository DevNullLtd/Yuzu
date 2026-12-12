// certificates_scan_macos.cpp -- the macOS shell of the certificates `scan` action (ADR-3010): the roots of
// certificates_scan.hpp's table, each a walk source over the shared file source with the network mounts the OS
// reports refused. The per-user profile directories are not read (ADR-3010 D10a: nothing measured them): one coverage row,
// `not_attempted` with `user_dir_unmeasured`. The container stores are not read here either: one coverage row,
// `unsupported` with `not_supported_here`.

#include "certificates_scan.hpp"

#if defined(__APPLE__)

#include "certificates_file_leg.hpp"

#include <macos_network_mounts.hpp>

namespace yuzu::certificates_scan {

std::vector<cd::Source> build_scan_plan(const cd::PlatformCtx& ctx, const char* operator_password) {
    std::vector<cd::Source> plan;
    // A mount table that cannot be read refuses every root rather than read as "no network mounts".
    auto mounts = yuzu::shared::read_macos_network_mounts();
    const bool table_ok = mounts.has_value();
    const cd::FileLeg leg =
        cd::paced(cd::make_posix_file_leg(table_ok ? std::move(*mounts) : std::vector<std::string>{}, ctx.stop), ctx.pace);
    const auto accounts = std::make_shared<Accounts>(); // a macOS home is a path rule: no account list
    accounts->os = fsr::Os::macos;
    for (const RootSpec& spec : kMacosRoots) {
        const ScanRoot root{std::string(spec.path), spec.depth};
        plan.push_back(table_ok ? scan_source(root, leg, operator_password, accounts) : status_source("scan:" + root.path, {"inaccessible", "read_failed"}));
    }
    plan.push_back(container_layers_unsupported_source());
    plan.push_back(user_profiles_source());
    return plan;
}

} // namespace yuzu::certificates_scan

#endif // __APPLE__
