// certificates_discover_linux.cpp -- the Linux shell of the certificates `discover` action (ADR-3010): the
// plan of trust roots and p11-kit source directories, each a walk source over the shared ordered walker and the
// bounded content reader, then the firmware sources (the UEFI Secure Boot variables and the shim's MOK lists, read
// through agent core's bounded read of one variable) and the TPM source, which says it is not read. The loop, the
// walk, the parsers and the cursor are in certificates_discover.hpp.

#include "certificates_discover.hpp"

#if defined(__linux__)

#include "certificates_file_leg.hpp"
#include "certificates_firmware.hpp"
#include "certificates_ssh_openpgp.hpp"

#include <network_fstype.hpp>
#include <posix_secure_read.hpp>

#include <yuzu/agent/efi_variable_read.hpp>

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

namespace fw = ::yuzu::certificates_firmware;

/// The plugin's variable name for agent core's: the one enum is the other's copy, mapped here by name so a variable added
/// to one and not the other is a compile warning, never a silent shift.
yuzu::agent::EfiVar agent_variable(fw::EfiVar var) {
    switch (var) {
    case fw::EfiVar::pk: return yuzu::agent::EfiVar::pk;
    case fw::EfiVar::kek: return yuzu::agent::EfiVar::kek;
    case fw::EfiVar::db: return yuzu::agent::EfiVar::db;
    case fw::EfiVar::dbx: return yuzu::agent::EfiVar::dbx;
    case fw::EfiVar::mok_list: return yuzu::agent::EfiVar::mok_list;
    case fw::EfiVar::mok_list_x: return yuzu::agent::EfiVar::mok_list_x;
    }
    return yuzu::agent::EfiVar::pk; // unreachable: the switch names every variable
}

/// What agent core answered, as the firmware sources take it. A call that did not complete, or an answer this switch
/// does not name, is `timed_out`, the fail-closed status: never an empty success.
fw::EfiStatus plugin_status(const yuzu::agent::EfiVariableRead& got) {
    if (got.status != yuzu::agent::BoundedStatus::Completed)
        return fw::EfiStatus::timed_out;
    switch (got.variable) {
    case yuzu::agent::EfiVariableStatus::ok: return fw::EfiStatus::ok;
    case yuzu::agent::EfiVariableStatus::absent: return fw::EfiStatus::absent;
    case yuzu::agent::EfiVariableStatus::permission_denied: return fw::EfiStatus::permission_denied;
    case yuzu::agent::EfiVariableStatus::too_large: return fw::EfiStatus::too_large;
    case yuzu::agent::EfiVariableStatus::surface_unavailable: return fw::EfiStatus::not_efivarfs;
    case yuzu::agent::EfiVariableStatus::unsupported: return fw::EfiStatus::unsupported;
    case yuzu::agent::EfiVariableStatus::failed: return fw::EfiStatus::io_error;
    }
    return fw::EfiStatus::timed_out;
}

/// One firmware variable, through the only read of one there is: agent core's, which runs the open and the read on a
/// worker behind its own deadline. The plugin opens no firmware path itself.
fw::EfiRead read_variable(fw::EfiVar var) {
    yuzu::agent::EfiVariableRead got = yuzu::agent::read_efi_variable(agent_variable(var), yuzu::agent::kEfiVariableDeadline);
    fw::EfiRead out;
    out.status = plugin_status(got);
    out.data = std::move(got.data);
    return out;
}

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

    // The machine's SSH directory and the system OpenPGP keyrings, after the trust roots, on the same mounts and leg. A
    // mount table that could not be read leaves no leg, which refuses them as it refuses the trust roots (key_source).
    namespace ko = ::yuzu::certificates_ssh_openpgp;
    const auto add_keys = [&](std::string id, std::string kind, std::string_view root, auto admit, bool ssh) {
        plan.push_back(ko::key_source(std::move(id), std::move(kind), std::string(root), ko::kKeyDirDepth, admit, ssh,
                                      table_ok ? std::optional<FileLeg>(leg) : std::nullopt));
    };
    // source ids: linux:ssh:<root> (kind machine) and linux:openpgp:<root> (kind trust), built like the p11-kit ids above
    add_keys(std::string("linux:") + "ssh:" + std::string(ko::kLinuxSshRoot), "machine", ko::kLinuxSshRoot, ko::ssh_machine_dir_admit, true);
    for (const auto root : ko::kLinuxKeyringRoots)
        add_keys(std::string("linux:") + "openpgp:" + std::string(root), "trust", root, ko::keyring_dir_admit, false);

    // The firmware: the Secure Boot variables and the shim's MOK lists, then the TPM endorsement certificate, which is
    // not read on any OS (its source says so).
    for (Source& s : fw::firmware_sources(read_variable))
        plan.push_back(std::move(s));
    plan.push_back(fw::tpm_source());
    return plan;
}

} // namespace yuzu::certificates_discover

#endif // __linux__
