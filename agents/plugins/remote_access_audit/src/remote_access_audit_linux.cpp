/**
 * remote_access_audit_linux.cpp -- Linux leg: the path binding and the `systemctl is-enabled`
 * runner (rung 2, a bounded argv runner; no sd-bus dependency). The network mount table is the shared reader's
 * (read_network_mounts, agents/shared/mount_table_read.hpp). Reads live in
 * remote_access_audit_posix_fs.hpp, every decision in `list_posix` (remote_access_audit_legs.hpp).
 */
#include "remote_access_audit_legs.hpp"

#if defined(__linux__)

#include "remote_access_audit_posix_fs.hpp"

#include <mount_table_read.hpp>

namespace yuzu::remote_access_audit {

int run_linux(yuzu::CommandContext& ctx) {
    // Built per call, inside execute_list's containment, not as a dlopen-time global.
    Paths p;
    p.os = "linux";
    p.config = "/etc/ssh/sshd_config";
    p.home_parents = {"/home"};
    p.single_homes = {"/root"};
    // The shared reader (agents/shared/mount_table_read.hpp): nullopt when the table cannot be had in full or has a row the
    // parser cannot take, which the listing reports as `keys:mounts_unreadable` and answers with no config and no home read.
    p.mounts = [] { return yuzu::shared::fs_walk::whole_mounts(yuzu::shared::fs_walk::read_network_mounts()); };
    p.run = [](const std::vector<std::string>& args, const yuzu::agent::SubprocessOptions& opts) {
        // The tool path comes from probing the two absolute locations; an unresolvable tool
        // is an EMPTY argv, which the runner answers as spawn_error without spawning.
        const auto tool = yuzu::agent::probe_tool_path({"/usr/bin/systemctl", "/bin/systemctl"});
        std::vector<std::string> argv;
        if (!tool.empty()) {
            argv.push_back(tool);
            argv.insert(argv.end(), args.begin(), args.end());
        }
        // sink: remote_access_audit/run_linux#1 -- systemctl is-enabled <unit> (rung 2 argv; rung 1's sd-bus gate + mandatory argv fallback buys four saved spawns and no fidelity, comparison in the manifest)
        return yuzu::agent::run_bounded_subprocess(argv, opts);
    };
    report_list(ctx, list_posix(make_posix_fs(p)));
    return 0;
}

} // namespace yuzu::remote_access_audit

#endif // defined(__linux__)
