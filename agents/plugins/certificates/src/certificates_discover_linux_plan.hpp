// certificates_discover_linux_plan.hpp -- the Linux store plan of the certificates `discover` action (ADR-3010 D10a), as a
// pure function over what the shell read: the trust-root, p11-kit, SSH and keyring sources, and the decision that a
// mount table the strict reader could not answer for (unreadable, or a row the parser cannot take) refuses every one of
// them. The shell (certificates_discover_linux.cpp) owns the read of the table, the leg and the firmware and TPM sources;
// test_certificates_discover.cpp drives this function with a table of its own. Built on every OS: it reads nothing.

#pragma once

#include "certificates_discover.hpp"
#include "certificates_ssh_openpgp.hpp"

#include <array>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::certificates_discover {

// docs/crypto-slice2-certificate-design.md "Stores read, per OS": the Debian, RHEL, SUSE and Arch layouts.
// An absent root is one coverage row, complete with reason `absent`: the plan is the same on every distribution.
inline constexpr std::array<std::string_view, 13> kLinuxTrustRoots = {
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
inline constexpr std::array<std::string_view, 4> kLinuxP11KitRoots = {
    "/usr/share/ca-certificates/trust-source",
    "/etc/ca-certificates/trust-source",
    "/usr/share/pki/ca-trust-source",
    "/etc/pki/ca-trust/source",
};

/// The trust-root, p11-kit, SSH and keyring sources over the strict network mounts the shell read (`nullopt`: the table
/// could not be had in full, or has a row the parser cannot take). `make_leg` builds the leg from the mounts and is called
/// once, while this call runs. A table that is `nullopt` refuses every source (`inaccessible` / `read_failed`) and no
/// source reads through the leg: never "no network mounts".
[[nodiscard]] inline std::vector<Source>
linux_store_plan(const std::optional<std::vector<std::string>>& network_mounts,
                 const std::function<FileLeg(std::vector<std::string>)>& make_leg) {
    std::vector<Source> plan;

    const bool table_ok = network_mounts.has_value();
    const FileLeg leg = make_leg(table_ok ? *network_mounts : std::vector<std::string>{});

    // Every root of the plan that reads, in one list: a link is left unreported only when a root of its own kind and decoder
    // family reads the file it names (a keyring root shares the trust kind but reads OpenPGP, not X.509). Each root registers itself as it is built, before its reader is made, so the list is whole by the time
    // any source reads.
    auto read_roots = std::make_shared<std::vector<ReadRoot>>();

    const auto add = [&](std::string_view root, bool p11kit_only) {
        std::string id = std::string("linux:") + (p11kit_only ? "p11kit:" : "") + std::string(root);
        if (!table_ok) { // no mount table: no leg, and a failed source that keeps its id and kind
            plan.push_back(failed_source(std::move(id), "trust"));
            return;
        }
        Source s;
        s.id = std::move(id);
        s.kind = "trust";
        FileRoot fr{s.id, s.kind, std::string(root), std::string(root),
                    [p11kit_only](const std::string& name, std::string_view bytes, ::yuzu::shared::cert::Budget& budget) {
                        return parse_cert_file(name, bytes, budget, p11kit_only);
                    }};
        if (p11kit_only) // the parser takes only these, so only these are read; the rest of the directory is never opened
            fr.admit = [](const std::string& name) { return name.ends_with(".p11-kit") ? Admit::read : Admit::skip; };
        fr.reader = Reader::x509;
        fr.read_roots = read_roots;
        read_roots->push_back(read_root_of(fr));
        s.read = file_reader(std::move(fr), leg);
        plan.push_back(std::move(s));
    };
    for (const auto root : kLinuxTrustRoots)
        add(root, false);
    for (const auto root : kLinuxP11KitRoots)
        add(root, true);

    // The machine's SSH directory and the system OpenPGP keyrings, after the trust roots, on the same mounts and leg. A
    // mount table that could not be read leaves no leg, which refuses them as it refuses the trust roots (key_source).
    namespace ko = ::yuzu::certificates_ssh_openpgp;
    const auto add_keys = [&](std::string id, std::string kind, std::string_view root, auto admit, bool ssh) {
        plan.push_back(ko::key_source(std::move(id), std::move(kind), std::string(root), ko::kKeyDirDepth, admit, ssh,
                                      table_ok ? std::optional<FileLeg>(leg) : std::nullopt, read_roots));
    };
    // source ids: linux:ssh:<root> (kind machine) and linux:openpgp:<root> (kind trust), built like the p11-kit ids above
    add_keys(std::string("linux:") + "ssh:" + std::string(ko::kLinuxSshRoot), "machine", ko::kLinuxSshRoot, ko::ssh_machine_dir_admit, true);
    for (const auto root : ko::kLinuxKeyringRoots)
        add_keys(std::string("linux:") + "openpgp:" + std::string(root), "trust", root, ko::keyring_dir_admit, false);
    return plan;
}

} // namespace yuzu::certificates_discover
