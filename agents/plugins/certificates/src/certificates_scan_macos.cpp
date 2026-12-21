// certificates_scan_macos.cpp -- the macOS shell of the certificates `scan` action (ADR-3010): it reads the network
// mounts the OS reports and builds the leg, and returns them; the plan (certificates_scan.hpp, scan_plan) decides the roots,
// refuses a mount and applies the delivered password. The per-user profile directories are not read (ADR-3010 D10a:
// nothing measured them): one coverage row, `not_attempted` with `user_dir_unmeasured`. The container stores are not read
// here either: one coverage row, `unsupported` with `not_supported_here`.

#include "certificates_scan.hpp"

#if defined(__APPLE__)

#include "certificates_file_leg.hpp"

#include <macos_network_mounts.hpp>

namespace yuzu::certificates_scan {

ScanInputs read_scan_inputs(const cd::PlatformCtx& ctx, const WindowsFactsFn& /*facts*/) {
    ScanInputs in;
    in.os = fsr::Os::macos;
    // A mount table that cannot be read stays empty: the plan refuses every root rather than read it as "no network mounts".
    in.network_mounts = yuzu::shared::read_macos_network_mounts();
    in.make_leg = [&ctx](std::vector<std::string> mounts) {
        return cd::paced(cd::make_posix_file_leg(std::move(mounts), ctx.stop), ctx.pace, ctx.yielding);
    };
    return in;
}

} // namespace yuzu::certificates_scan

#endif // __APPLE__
