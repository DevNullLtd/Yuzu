/**
 * components_plugin.cpp -- installed software components found by reading application
 * trees: Java archives (.jar/.war/.ear) and the libraries nested inside them, the versioned
 * shared libraries (ELF .so, Mach-O .dylib, PE .dll) shipped inside applications, and the Python
 * distributions and Node packages installed outside a package manager. A software-inventory fact read
 * from the files themselves, so it sees components no package manager owns.
 *
 * Actions. `sweep` takes the kinds to read and no root. `java`, `native`, `python` and `node` read the
 * machine roots the OS leg names, unless the request carries the optional parameter `root`: one absolute
 * directory read in place of them (component_root.hpp judges it; a bad one is a constrained answer
 * with a `root_*` cause, never a walk of anything else). Windows `python` and `node` answer planned
 * before any parameter is read:
 *   "java"   -- Java archives. Roots: scan_targets(); on Windows the WindowsApps tree under each root is
 *               excluded and counted.
 *   "native" -- shared libraries (ELF .so, Mach-O .dylib, PE .dll), capped at 5,000 rows. Roots:
 *               scan_native_targets(); package-owned trees are excluded and counted. On by default;
 *               the kill switch with action=native switches it off. Publishes no heartbeat keys:
 *               java and sweep use all 8 keys a plugin may publish.
 *   "python" -- Python distributions: the METADATA of a `.dist-info`, the PKG-INFO of an `.egg-info`,
 *               first 16 KiB only. Roots: scan_python_targets(). Package source trees are pruned by
 *               design (component_pkg_scan.hpp); the count is logged, never a status token. Not on
 *               Windows: planned there.
 *   "node"   -- Node packages: the package.json of each package under node_modules, 64 KiB cap. Roots:
 *               scan_node_targets(). Pruned the same way. Neither publishes heartbeat keys. Not on
 *               Windows: planned there.
 *   "sweep"  -- all four kinds in ONE walk under one time and entry budget (component_sweep.hpp), each
 *               candidate read as the action above reads it, over the machine roots only. Optional parameter `kinds`: a
 *               comma-separated list of java, python, node, native (default all four). The server never
 *               dispatches it and refuses an operator who does (a system-reserved capability row); it
 *               is for the agent's own daily software sync, which calls it once per collection.
 *               Publishes the two cycle heartbeat keys, which with java's six are the 8 a plugin
 *               may publish. On Windows python and node answer planned.
 *
 * Wire rows (component_scan.hpp): exactly one leading `status|<action>|<level>|<tokens or ->` row,
 * then `comp|<java|native|python|node>|name|version|version_source|path|size|mtime|anchor_app` rows.
 * `sweep` writes its own status row, then one per requested kind under that kind's action name, then
 * the comp rows kind by kind.
 *
 * COMPLETENESS. Level supported and typed result OK/FULL only when the scan finished: no bound was
 * reached and every directory and archive it opened was read in full (a link or network mount it
 * passed over on purpose is named by an informational token on the status row). Any budget,
 * unreadable or truncated directory, archive that could not be enumerated or
 * archive that changed while read answers constrained and CONSTRAINED/PARTIAL with the cause as a
 * `<os>:components:<cause>` token. The rows that were reachable are written at both levels.
 *
 * SHIPPED LEGS. Linux and macOS, and Windows for `java` and `native` (the two
 * Program Files trees on fixed drives, through a filesystem binding that follows no reparse point;
 * component_fs_win.cpp). The Windows leg is declared SUPPORTED on the measured scope (one host,
 * Windows 11 build 26200, elevated administrator session; docs/samples/windows.txt) and answers
 * constrained when a directory is refused or a bound is reached; the Windows leg of `python` and
 * `node` is a later change and answers through the shared planned-leg reporter. All three
 * descriptor legs are declared unconditionally so the capability-matrix generator sees a complete,
 * stable shape.
 *
 * ZERO SUBPROCESS, READ-ONLY. Nothing here mutates the host; the only write is the plugin's own
 * heartbeat KV keys (the cost of the last `java` and of the last `sweep`).
 */

#include <yuzu/plugin.hpp>

#include <planned_leg.hpp> // yuzu::shared::report_planned (agents/shared)

#include <yuzu/string_utils.hpp>

#include "component_native_scan.hpp" // portable: the native answer
#include "component_pkg_scan.hpp"    // portable: the python and node answers
#include "component_scan.hpp"        // portable: the answer, its emission and the catch-all's answer
#include "component_sweep.hpp"       // portable: the one walk for all kinds, its answer and emission

#if defined(_WIN32)
#include "component_legs_win.hpp"
#else
#include "component_legs.hpp"
#endif

#include <spdlog/spdlog.h>

#include <algorithm>
#include <chrono>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace {

// The internal_error token is a literal per OS: the catch-all must answer without allocating
// outside its own guarded calls.
#if defined(_WIN32)
constexpr std::string_view kOs = "windows";
constexpr std::string_view kInternalError = "windows:components:internal_error";
#elif defined(__linux__)
constexpr std::string_view kOs = "linux";
constexpr std::string_view kInternalError = "linux:components:internal_error";
#elif defined(__APPLE__)
constexpr std::string_view kOs = "macos";
constexpr std::string_view kInternalError = "macos:components:internal_error";
#else
#error "components_plugin.cpp: unsupported host OS"
#endif

// The literal above is hand-typed per OS: it must be exactly <os>:components:internal_error.
static_assert(kInternalError.starts_with(kOs) &&
              kInternalError.substr(kOs.size()) == ":components:internal_error");

// The action the catch-all answers for; a constant, never the request-supplied text.
constexpr std::string_view answered_action(std::string_view action) noexcept {
    namespace ci = yuzu::components;
    return action == ci::kNativeAction   ? ci::kNativeAction
           : action == ci::kPythonAction ? ci::kPythonAction
           : action == ci::kNodeAction   ? ci::kNodeAction
           : action == ci::kSweepAction  ? ci::kSweepAction
                                         : ci::kJavaAction;
}
static_assert(answered_action("sweep") == "sweep" && answered_action("bogus") == "java");

// The OS legs fill SweepTargets' slots in this order (component_legs.hpp); the sweep indexes them by Kind.
static_assert(static_cast<int>(yuzu::components::Kind::java) == 0 &&
              static_cast<int>(yuzu::components::Kind::python) == 1 &&
              static_cast<int>(yuzu::components::Kind::node) == 2 &&
              static_cast<int>(yuzu::components::Kind::native) == 3);

const YuzuActionDescriptor kActionDescriptors[] = {
    {
        /* .action      = */ "java",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "bounded read-only walk of /opt, /usr/share/java, /usr/lib/jvm, /usr/local/lib, "
         "/usr/local/share and /usr/share/maven; no link followed at any path component; archive "
         "central directory, pom.properties and MANIFEST.MF read in-process; network mounts skipped "
         "via /proc/<pid>/mountinfo",
         "Java archives only; the machine roots unless the root parameter names one directory (per-user installs are read only that way); any budget, "
         "unreadable directory or unenumerable archive answers constrained"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "bounded read-only walk of /Applications, /Library/Java, /usr/local and /opt/homebrew; no "
         "link followed at any path component; archive central directory, pom.properties and "
         "MANIFEST.MF read in-process; network mounts skipped via getmntinfo_r_np",
         "Java archives only; the machine roots unless the root parameter names one directory (per-user installs are read only that way); any budget, "
         "unreadable directory or unenumerable archive answers constrained"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "bounded read-only walk of the Program Files and Program Files (x86) directories (the shell's "
         "known-folder paths, fixed drives only); every directory and file opened relative to its volume "
         "root with no reparse point followed at any path component (NtCreateFile, OBJ_DONT_REPARSE); "
         "archive central directory, pom.properties and MANIFEST.MF read in-process; WindowsApps under "
         "each root excluded and counted",
         "measured on one host (Windows 11 build 26200, elevated administrator session), where a "
         "system directory whose access list excludes Administrators was refused and the action "
         "answered constrained (dir_unreadable); Java archives only; the machine roots unless the root "
         "parameter names one directory (per-user installs are read only that way); a reparse point is counted and never read; any budget, unreadable "
         "directory or unenumerable archive answers constrained"},
    },
    {
        /* .action      = */ "native",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "bounded read-only walk of /opt and /usr/local/lib for .so and .so.<version> files, at most "
         "5,000 rows; no link followed at any path component; the ELF program headers, dynamic "
         "section and SONAME read in-process within fixed bounds; network mounts skipped via "
         "/proc/<pid>/mountinfo",
         "versioned shared libraries inside applications only: package-owned trees (/usr/lib and "
         "friends) are not walked; the machine roots unless the root parameter names one directory; on by default; the kill switch with action=native "
         "switches it off; any budget, unreadable directory or changed file answers constrained"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "bounded read-only walk of /Applications, /usr/local and /opt/homebrew for .dylib files, at "
         "most 5,000 rows; no link followed at any path component; the Mach-O header, load commands "
         "and LC_ID_DYLIB (thin, fat or fat64) read in-process within fixed bounds; /usr/local/Cellar "
         "and /opt/homebrew/Cellar excluded and counted; network mounts skipped via getmntinfo_r_np",
         "versioned dynamic libraries inside applications only: extension-less framework binaries "
         "are not read; the machine roots unless the root parameter names one directory; on by default; the kill switch with action=native switches it off; "
         "any budget, unreadable directory or changed file answers constrained"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "bounded read-only walk of the Program Files and Program Files (x86) directories for .dll files, "
         "at most 5,000 rows; every directory and file opened relative to its volume root with no reparse "
         "point followed at any path component (NtCreateFile, OBJ_DONT_REPARSE); the PE fixed file "
         "version read in-process within fixed bounds; WindowsApps under each root excluded and counted",
         "measured on one host (Windows 11 build 26200, elevated administrator session), where a "
         "system directory whose access list excludes Administrators was refused and the walk returned "
         "exactly 5,000 rows, the row limit, so the action answered constrained; libraries inside applications only; the machine "
         "roots unless the root parameter names one directory; on by default; the kill switch with action=native switches it off; a reparse point is counted "
         "and never read; any budget, unreadable directory or changed file answers constrained"},
    },
    {
        /* .action      = */ "python",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "bounded read-only walk of the python3 and python3.<digits> directories under /usr/local/lib "
         "and of /opt for METADATA, PKG-INFO and .egg-info files, the first 16 KiB of each read "
         "in-process; package source trees inside site-packages are not listed; no link followed at "
         "any path component; network mounts skipped via /proc/<pid>/mountinfo",
         "Python distributions installed outside the package manager only (/usr/lib is not walked); "
         "the machine roots unless the root parameter names one directory (per-user installs are read only that way); any budget, unreadable directory or "
         "changed file answers constrained"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "bounded read-only walk of /Library/Frameworks/Python.framework/Versions and of the "
         "python3.<digits> directories under /opt/homebrew/lib and /usr/local/lib for METADATA, "
         "PKG-INFO and .egg-info files, the first 16 KiB of each read in-process; package source "
         "trees inside site-packages are not listed; no link followed at any path component; network "
         "mounts skipped via getmntinfo_r_np",
         "Python distributions in those library directories only; the machine roots unless the root "
         "parameter names one directory (per-user installs are read only that way); any budget, unreadable directory or changed file answers "
         "constrained"},
        /* .windows_leg = */
        {YUZU_SUPPORT_PLANNED, 1, "bounded walk of the Python install roots with the same metadata reads",
         "not read yet: one unsupported status row, windows:planned"},
    },
    {
        /* .action      = */ "node",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "bounded read-only walk of /usr/lib/node_modules, /usr/local/lib/node_modules and /opt for "
         "the package.json of each package under node_modules, at most 64 KiB read in-process; a "
         "package's own source tree is not listed; no link followed at any path component; network "
         "mounts skipped via /proc/<pid>/mountinfo",
         "Node packages under those roots only; the machine roots unless the root parameter names one directory (per-user installs are read only that way); "
         "a package.json that is too large or not a JSON object is a row with an unreadable version; "
         "any budget, unreadable directory or changed file answers constrained"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "bounded read-only walk of /opt/homebrew/lib/node_modules, /usr/local/lib/node_modules and "
         "/Applications for the package.json of each package under node_modules, at most 64 KiB read "
         "in-process; a package's own source tree is not listed; no link followed at any path "
         "component; network mounts skipped via getmntinfo_r_np",
         "Node packages under those roots only; the machine roots unless the root parameter names one directory (per-user installs are read only that way); "
         "a package.json that is too large or not a JSON object is a row with an unreadable version; "
         "any budget, unreadable directory or changed file answers constrained"},
        /* .windows_leg = */
        {YUZU_SUPPORT_PLANNED, 1, "bounded walk of the Node install roots with the same package.json reads",
         "not read yet: one unsupported status row, windows:planned"},
    },
    {
        /* .action      = */ "sweep",
        /* .linux_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "one bounded read-only walk of the roots of java, python, node and native, each directory "
         "listed once, every file read in-process as that action reads it; no link followed at any path "
         "component; network mounts skipped via /proc/<pid>/mountinfo",
         "one 45 second and 2,000,000 directory entry budget for all kinds, at most 20,000 rows and 3 MiB "
         "of row text; the machine roots only, no root parameter; not for operators: the server refuses their dispatch; any "
         "budget, unreadable directory or changed file answers constrained"},
        /* .macos_leg   = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "one bounded read-only walk of the roots of java, python, node and native, each directory "
         "listed once, every file read in-process as that action reads it; no link followed at any path "
         "component; network mounts skipped via getmntinfo_r_np",
         "one 45 second and 2,000,000 directory entry budget for all kinds, at most 20,000 rows and 3 MiB "
         "of row text; the machine roots only, no root parameter; not for operators: the server refuses their dispatch; any "
         "budget, unreadable directory or changed file answers constrained"},
        /* .windows_leg = */
        {YUZU_SUPPORT_SUPPORTED, 1,
         "one bounded read-only walk of the Program Files and Program Files (x86) directories for Java "
         "archives and .dll files, each directory listed once, every file read in-process as java and "
         "native read it; no reparse point followed at any path component (NtCreateFile, "
         "OBJ_DONT_REPARSE); WindowsApps under each root excluded and counted",
         "Java archives and native libraries only: python and node answer a planned status row; one 45 "
         "second and 2,000,000 directory entry budget for both, at most 20,000 rows and 3 MiB of row "
         "text; the machine roots only, no root parameter; not for operators: the server refuses their dispatch; any budget, "
         "unreadable directory or changed file answers constrained"},
    },
};

// The native action's per-OS parts: which names are candidates, how a file is read, which trees are
// the package manager's. Chosen at compile time, like kOs.
#if defined(_WIN32)
constexpr auto kNativeCandidate = &yuzu::components::is_windows_native_candidate;
const yuzu::components::NativeParse kNativeParse = yuzu::components::describe_windows_file;
#elif defined(__APPLE__)
constexpr auto kNativeCandidate = &yuzu::components::is_macos_native_candidate;
const yuzu::components::NativeParse kNativeParse = yuzu::components::describe_macos_file;
#else
constexpr auto kNativeCandidate = &yuzu::components::is_linux_native_candidate;
const yuzu::components::NativeParse kNativeParse = yuzu::components::describe_linux_file;
#endif

// The scan's walk reads Java archives (the default candidate test). Only the Windows scan excludes a
// tree today; the Linux and macOS scan walk excludes nothing, as before.
yuzu::components::WalkPolicy scan_policy([[maybe_unused]] const yuzu::components::Targets& t) {
    yuzu::components::WalkPolicy p;
#if defined(_WIN32)
    p = yuzu::components::windows_walk_policy(t); // WindowsApps kept out and counted
#endif
    return p;
}

yuzu::components::WalkPolicy native_policy([[maybe_unused]] const yuzu::components::Targets& t) {
#if defined(_WIN32)
    yuzu::components::WalkPolicy p = yuzu::components::windows_walk_policy(t);
#else
    yuzu::components::WalkPolicy p;
    p.skip_dir = [excluded = yuzu::components::native_excluded_dirs()](const std::string& dir) {
        return std::ranges::find(excluded, dir) != excluded.end();
    };
#endif
    p.is_candidate = kNativeCandidate;
    return p;
}

// The targets of the one directory a request names with `root`, read in place of the machine roots: the
// text is judged (component_root.hpp), then the OS leg checks the directory on disk (operator_targets). A
// root that fails either gives targets with no roots and its cause, which the answer reports; nothing
// else is walked in its place.
yuzu::components::Targets operator_root_targets(std::string_view raw) {
    namespace ci = yuzu::components;
#if defined(_WIN32)
    auto parsed = ci::parse_windows_root(raw, [](char letter) -> unsigned {
        return ci::live_drive_class(letter) == ci::DriveClass::fixed ? ci::kDriveFixed : 0u;
    });
#else
    auto parsed = ci::parse_posix_root(raw);
#endif
    if (!parsed) {
        ci::Targets t;
        t.root_cause = parsed.error();
        return t;
    }
    return ci::operator_targets(*parsed);
}

} // namespace

class ComponentsPlugin final : public yuzu::Plugin {
public:
    std::string_view name() const noexcept override { return "components"; }
    std::string_view version() const noexcept override { return "1.3.0"; }
    std::string_view description() const noexcept override {
        return "Installed software components found in application trees (Java archives, native libraries, "
               "Python distributions, Node packages)";
    }

    const char* const* actions() const noexcept override {
        static const char* acts[] = {"java", "native", "python", "node", "sweep", nullptr};
        return acts;
    }

    const YuzuActionDescriptor* action_descriptors() const noexcept override {
        return kActionDescriptors;
    }
    size_t action_descriptor_count() const noexcept override {
        return sizeof(kActionDescriptors) / sizeof(kActionDescriptors[0]);
    }

    yuzu::Result<void> init(yuzu::PluginContext& ctx) override {
        plugin_ctx_ = ctx.raw();
        return {};
    }

    void shutdown(yuzu::PluginContext& /*ctx*/) noexcept override { plugin_ctx_ = nullptr; }

    int execute(yuzu::CommandContext& ctx, std::string_view action,
                yuzu::Params params) override {
        // No exception may cross the plugin ABI: the whole body runs inside the try.
        namespace ci = yuzu::components;
        bool wrote = false;
        const std::string_view answered = answered_action(action);
        try {
            if (action != ci::kJavaAction && action != ci::kNativeAction && action != ci::kPythonAction &&
                action != ci::kNodeAction && action != ci::kSweepAction) {
                // `action` is request-supplied and lands in a pipe-delimited stream, so it goes
                // through the shared escaper. Deliberately NOT a row.
                ctx.write_output(std::string{"unknown action: "} + yuzu::util::safe_output_field(action));
                return 1;
            }
            // The one walk clock starts here, before the mount table is read and the roots are planned
            // (the python parents are listed), so that work is inside the budget and the reported time.
            const auto began = std::chrono::steady_clock::now();
            const auto make_fs = [](const ci::Targets& x) { return ci::make_fs_ops(x); };
            // Pruning package source trees is the design of python and node, not a gap: the count is
            // logged once per dispatch and never reaches the status row.
            const auto log_pruned = [](std::string_view act, std::size_t pruned) {
                spdlog::info("components: {} pruned {} package-internal directories by design", act, pruned);
            };
            if (action == ci::kSweepAction) {
                std::optional<std::string_view> value;
                if (params.has("kinds"))
                    value = params.get("kinds");
                const auto requested = ci::parse_kinds(value);
                if (!requested) {
                    // Request-supplied text, as for an unknown action: escaped, and not a row.
                    ctx.write_output(std::string{"unknown kind: "} + yuzu::util::safe_output_field(*value));
                    return 1;
                }
                ci::SweepLimits limits;
                limits.clock_start = began;
                const ci::SweepTargets st = ci::sweep_targets(*requested, began + limits.max_wall);
#if defined(_WIN32)
                const std::vector<std::string> order; // the two Program Files trees, in kind order
#else
                const std::vector<std::string> order = ci::sweep_root_order();
#endif
                const ci::SweepReaders readers{scan_policy(st.all), native_policy(st.all), kNativeParse};
                const ci::SweepAnswer a =
                    ci::answer_sweep(kOs, *requested, st, order, make_fs, readers, log_pruned, limits);
                yuzu::PluginContext pctx{plugin_ctx_};
                ci::emit_sweep(ctx, plugin_ctx_ != nullptr ? &pctx : nullptr, a, wrote);
                return 0; // a degraded read is never a failed command
            }
#if defined(_WIN32)
            // The Windows leg of python and node is a later change (#8440): the planned row, never a walk.
            if (action == ci::kPythonAction || action == ci::kNodeAction)
                return yuzu::shared::report_planned(ctx, answered);
#endif
            // The optional operator root (empty = the request names none). Read here, after the Windows
            // planned answer above: that one is given before any parameter is read.
            const std::string_view root = params.get("root");
#if !defined(_WIN32)
            if (action == ci::kPythonAction || action == ci::kNodeAction) {
                // No heartbeat keys, as for native.
                const bool py = action == ci::kPythonAction;
                ci::WalkLimits limits = py ? ci::python_limits() : ci::WalkLimits{};
                limits.clock_start = began;
                const ci::Targets pt = !root.empty() ? operator_root_targets(root)
                                       : py          ? ci::scan_python_targets(began + limits.max_wall)
                                                     : ci::scan_node_targets();
                const ci::Answer a = py ? ci::answer_python(kOs, pt, make_fs, log_pruned, limits)
                                        : ci::answer_node(kOs, pt, make_fs, log_pruned, limits);
                ci::emit_answer(ctx, static_cast<yuzu::PluginContext*>(nullptr), a, wrote);
                return 0;
            }
#endif
            if (action == ci::kNativeAction) {
                // No heartbeat keys: java and sweep use all 8 keys a plugin may publish.
                const ci::Targets nt = !root.empty() ? operator_root_targets(root) : ci::scan_native_targets();
                ci::WalkLimits limits = ci::native_limits();
                limits.clock_start = began;
                const ci::Answer a = ci::answer_native(kOs, nt, make_fs, limits, native_policy(nt), kNativeParse);
                ci::emit_answer(ctx, static_cast<yuzu::PluginContext*>(nullptr), a, wrote);
                return 0;
            }
            const ci::Targets t = !root.empty() ? operator_root_targets(root) : ci::scan_targets();
            ci::WalkLimits limits;
            limits.clock_start = began;
            const ci::Answer a = ci::answer_scan(kOs, t, make_fs, limits, scan_policy(t));
            // The cost of this scan, published by the agent as yuzu.plugin.components.* tags.
            yuzu::PluginContext pctx{plugin_ctx_};
            ci::emit_answer(ctx, plugin_ctx_ != nullptr ? &pctx : nullptr, a, wrote);
            return 0; // a degraded read is never a failed command
        } catch (...) {
            ci::answer_internal_error(ctx, kInternalError, wrote, answered);
            return 1; // a genuine internal failure is a failed command
        }
    }

private:
    YuzuPluginContext* plugin_ctx_{nullptr};
};

YUZU_PLUGIN_EXPORT(ComponentsPlugin)
