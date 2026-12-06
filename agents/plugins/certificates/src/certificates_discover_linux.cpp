// certificates_discover_linux.cpp -- the Linux shell of the certificates `discover` action (ADR-3010): the
// plan of trust roots and p11-kit source directories, each a walk source over the shared ordered walker and the
// bounded content reader. The loop, the walk, the parsers and the cursor are in certificates_discover.hpp.

#include "certificates_discover.hpp"

#if defined(__linux__)

#include "certificates_file_leg.hpp"

#include <network_fstype.hpp>
#include <posix_secure_read.hpp>

#include <array>

namespace yuzu::certificates_discover {

namespace {

// docs/crypto-slice2-certificate-design.md "Stores read, per OS": the Debian, RHEL, SUSE and Arch layouts.
// An absent root is one coverage row, complete with reason `absent`: the plan is the same on every distribution.
constexpr std::array<std::string_view, 13> kTrustRoots = {
    "/etc/ssl/certs",
    "/usr/share/ca-certificates",
    "/usr/local/share/ca-certificates",
    "/etc/pki/tls/certs",
    "/etc/pki/ca-trust/source/anchors",
    "/etc/pki/ca-trust/extracted/pem",
    "/etc/pki/ca-trust/extracted/openssl",
    "/usr/share/pki/ca-trust-source/anchors",
    "/etc/ca-certificates/trust-source/anchors",
    "/etc/ca-certificates/extracted",
    "/etc/pki/trust/anchors",
    "/usr/share/pki/trust/anchors",
    "/var/lib/ca-certificates/pem",
};

// p11-kit source directories: only their `.p11-kit` files are read (their anchors are the roots above).
constexpr std::array<std::string_view, 4> kP11KitRoots = {
    "/usr/share/ca-certificates/trust-source",
    "/etc/ca-certificates/trust-source",
    "/usr/share/pki/ca-trust-source",
    "/etc/pki/ca-trust/source",
};

constexpr std::size_t kMountTableCap = 16u * 1024 * 1024;

} // namespace

std::vector<Source> build_platform_plan(const PlatformCtx& ctx) {
    std::vector<Source> plan;

    // The mount table is read once; one that cannot be had in full refuses every root rather than read as "no
    // network mounts".
    const auto table = yuzu::shared::read_file_no_follow("/proc/self/mountinfo", kMountTableCap);
    std::vector<std::string> mounts;
    const bool table_ok = table.ok();
    if (table_ok)
        mounts = yuzu::shared::network_mount_points(table.data, /*strict=*/true);

    const FileLeg leg = paced(make_posix_file_leg(mounts, ctx.stop), ctx.pace);

    const auto add = [&](std::string_view root, bool p11kit_only) {
        Source s;
        s.id = std::string("linux:") + (p11kit_only ? "p11kit:" : "") + std::string(root);
        s.kind = "trust";
        if (!table_ok) {
            s.read = [](const std::string&, std::size_t, std::size_t) {
                Chunk c;
                c.ok = false;
                c.failure = {"inaccessible", "read_failed"};
                return c;
            };
        } else {
            s.read = file_reader(FileRoot{s.id, s.kind, std::string(root), std::string(root),
                                          [p11kit_only](const std::string& name, std::string& bytes) {
                                              return parse_cert_file(name, bytes, p11kit_only);
                                          }},
                                 leg);
        }
        plan.push_back(std::move(s));
    };
    for (const auto root : kTrustRoots)
        add(root, false);
    for (const auto root : kP11KitRoots)
        add(root, true);
    return plan;
}

} // namespace yuzu::certificates_discover

#endif // __linux__
