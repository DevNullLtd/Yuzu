/**
 * protocols_win.cpp -- the Windows boundaries of the protocol report. Every decision is in
 * protocols_legs.hpp; the file and directory binding is shared (protocols_reader.cpp).
 *
 * CERTIFICATES a binding names: a sha1 reference is one yuzu::agent::win::read_cert_store_item_by_sha1 call on the
 * machine store (the system store is opened read-only by agent-core; only the SHA-256 identity comes back), a
 * path reference one read through the shared certificate-file reader.
 *
 * REGISTRY. Only yuzu::agent::win::read_hklm_values (agent-core, ADR-3008): the subkeys and value names
 * are compile-time constants in protocols_legs.hpp, plus the one host-derived SQL Server instance key (a name
 * the leg listed in the 64-bit or the 32-bit view and reads from the view that listed it), which the leg
 * accepts only through valid_sql_instance_key (ADR-3008 D5's one exception). No Reg* call is made here.
 *
 * PATHS. The leg spells paths with `\` or `/`; the walker's form is `/` separated (`X:/dir/file`), so
 * every path is converted on the way in. %windir%, %ProgramData% and %ProgramFiles% are the machine
 * environment variables of the agent's own process, read once per slice.
 */
#include "protocols_legs.hpp"

#if defined(_WIN32)

#include <fs_walk_win.hpp>
#include <win_str.hpp>
#include <yuzu/agent/win_registry_read.hpp>

namespace yuzu::certificates_protocols {

namespace {

std::string walk_form(std::string path) {
    for (auto& c : path)
        if (c == '\\')
            c = '/';
    return path;
}

std::string env_dir(const wchar_t* name) {
    wchar_t buf[MAX_PATH + 1];
    const DWORD n = GetEnvironmentVariableW(name, buf, MAX_PATH);
    if (n == 0 || n > MAX_PATH)
        return {};
    return yuzu::win::from_wide(buf, static_cast<int>(n));
}

} // namespace

Boundaries make_os_boundaries(std::chrono::steady_clock::time_point deadline) {
    const auto ops = std::make_shared<const yuzu::shared::fs_walk::FsOps>(
        yuzu::shared::fs_walk::make_fs_ops(yuzu::shared::fs_walk::live_drive_class));
    const RefusedMounts no_mounts = std::vector<std::string>{}; // Windows reads fixed local volumes only
    Boundaries b;
    b.read_file = [no_mounts, deadline](const std::string& path) {
        return read_config_file(walk_form(path), no_mounts, deadline, read_chunk_call, steady_now);
    };
    b.list_dir = [ops, no_mounts](const std::string& dir, std::size_t max) {
        return list_config_dir(*ops, walk_form(dir), max, no_mounts, read_chunk_call);
    };
    b.read_cert_file = [read = make_cert_file_reader(no_mounts, deadline)](const std::string& path, yuzu::shared::SecretBytes& out) {
        return read(walk_form(path), out);
    };
    b.find_cert = [](const std::string& store, const std::array<std::uint8_t, 20>& sha1) {
        return yuzu::agent::win::read_cert_store_item_by_sha1(yuzu::agent::win::CertStoreLocation::LocalMachine, store, sha1,
                                                              yuzu::agent::win::kCertStoreFindDeadline);
    };
    b.read_reg = [](const yuzu::agent::win::RegRequest& req) {
        return yuzu::agent::win::read_hklm_values(req, yuzu::agent::win::kRegistryReadDeadline);
    };
    b.out_of_time = [deadline] { return steady_now() >= deadline; };
    b.windir = env_dir(L"windir");
    b.program_data = env_dir(L"ProgramData");
    b.program_files = env_dir(L"ProgramFiles");
    return b;
}

} // namespace yuzu::certificates_protocols

#endif // defined(_WIN32)
