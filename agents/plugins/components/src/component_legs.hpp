/**
 * component_legs.hpp -- what the POSIX leg of the components plugin walks, and the
 * filesystem it walks it through (fs_walk_posix.hpp, bound by component_fs_posix.cpp).
 *
 * Everything below `struct Targets` is POSIX only: it is compiled out on Windows, whose leg is
 * component_legs_win.hpp / component_fs_win.cpp. `struct Targets` sits above the guard because it is
 * the one shape both legs fill and the portable answer reads (answer_scan / answer_native take any type
 * with these members); the Windows leg fills roots and roots_network_skipped and leaves the rest alone.
 *
 * The flow the shell runs is  scan_targets()  ->  make_fs_ops(targets)  ->  walk(targets.roots, ...).
 * plan_targets() is the pure part of scan_targets() (no I/O), so the mount-table decisions are unit
 * tested over plain strings; drop_unreachable_roots() is the I/O part, exposed so the link decisions
 * are tested over a temporary tree without the live mount table.
 *
 * A root is dropped, never walked, when it sits on or under a network mount (counted in
 * roots_network_skipped), when it is missing (not counted: a host without a JVM directory is not a
 * gap) and when it is reached through a link at ANY component (counted in roots_link_skipped). An
 * unreadable mount table yields no roots at all and says so (mount_table_unreadable): a walk with no
 * mount guard could block on a dead server, so the leg walks nothing and the shell reports the
 * inventory as incomplete.
 *
 * The filesystem itself (PosixFs, make_fs_ops, and make_search_leg for the on-demand file search) lives
 * in agents/shared/fs_walk_posix.hpp, whose banner states the residuals; the names this plugin uses are
 * re-exported below.
 */
#pragma once

#include "component_root.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace yuzu::components {

/// What an OS leg offers the portable answer: the roots to walk and what was kept out. Shared by the
/// POSIX leg (below) and the Windows leg (component_legs_win.hpp).
struct Targets {
    std::vector<std::string> roots;          // absolute, no trailing '/', safe to hand to walk()
    std::vector<std::string> network_mounts; // mount points strictly below a kept root
    std::size_t roots_link_skipped{0};       // roots dropped for a link at any component
    std::size_t roots_network_skipped{0};    // roots dropped for sitting on or under a network mount
    // The table could not be read, so roots is empty. On Windows, where there is no table, it means the
    // root list could not be established (a Program Files lookup failed): same answer, nothing walked.
    bool mount_table_unreadable{false};
    // An operator root (the other leg fills the same members): why it will not be walked, with roots empty;
    // the local mounts strictly below it, which the leg refuses before any open and the answer reports as
    // other_device; and the device the root is on, which the leg checks every directory against before one
    // name of it is read (0 = no pin: the machine roots).
    std::optional<RootCause> root_cause;
    std::vector<std::string> local_mounts_below;
    std::uint64_t only_device{0};
};

/// What an OS leg offers the sweep (component_sweep.hpp). `kinds` is one Targets per component kind in
/// the sweep's wire order (java, python, node, native), empty for a kind that was not requested or has
/// no leg on this OS; `all` is the union the one filesystem is built over.
struct SweepTargets {
    std::array<std::optional<Targets>, 4> kinds;
    Targets all;
};

} // namespace yuzu::components

#if !defined(_WIN32)

#include "component_walk.hpp"

#include <fs_walk_posix.hpp>

#include <functional>
#include <optional>

namespace yuzu::components {

// ---- the shared POSIX leg (agents/shared/fs_walk_posix.hpp), re-exported so this plugin's code is unchanged ----

using yuzu::shared::fs_walk::AccessLog;
using yuzu::shared::fs_walk::Acquired;
using yuzu::shared::fs_walk::AroundLookup;
using yuzu::shared::fs_walk::ExtentReader;
using yuzu::shared::fs_walk::MountKeep;
using yuzu::shared::fs_walk::PosixFs;
using yuzu::shared::fs_walk::PosixFsOptions;
using yuzu::shared::fs_walk::ReadChunk;
using yuzu::shared::fs_walk::ReadDirFn;
using yuzu::shared::fs_walk::SearchHooks;
using yuzu::shared::fs_walk::SearchLeg;
using yuzu::shared::fs_walk::classify_dirent;
using yuzu::shared::fs_walk::kMaxKeptMounts;
using yuzu::shared::fs_walk::kMaxMountTable;
using yuzu::shared::fs_walk::make_search_leg;
using yuzu::shared::fs_walk::read_mount_entries_stream;

/// The machine roots worth walking on this OS, all inside the machine allowlist of
/// installed_software_v3.cpp (kMachineRoots), in walk order: cheap roots first, because the walk has
/// one entry budget that a large /opt or /Applications can spend. Linux: /usr/lib/jvm,
/// /usr/share/java, /usr/share/maven, /usr/local/lib, /usr/local/share, /opt. macOS: /Library/Java,
/// /usr/local, /opt/homebrew, /Applications.
[[nodiscard]] std::vector<std::string> candidate_roots();

/// The machine roots the `native` action walks, in walk order. Linux: /opt, /usr/local/lib (never
/// /usr/lib and the other trees the package manager owns: those are not roots at all). macOS:
/// /Applications, /usr/local, /opt/homebrew.
[[nodiscard]] std::vector<std::string> native_candidate_roots();

/// Test seam and the one listing the python roots need: the names of the directories (and links and
/// network mounts, which the root checks then count and drop) directly inside `dir`, nothing below
/// them; nullopt when `dir` could not be listed in full (absent, a link, on a network mount,
/// unreadable, or cut at the per-directory entry cap, where the names it got are only some of them).
/// The live one lists through the leg's own no-follow PosixFs and never opens a path under a network
/// mount; a test passes a fake, so python_candidate_roots stays unit-testable without touching the host.
using ChildLister = std::function<std::optional<std::vector<std::string>>(const std::string& dir)>;

/// The ChildLister over a page-listing function (the live one is PosixFs::list_page; a test passes a
/// fake), reading the first page of at most the walk's per-directory cap with `stop` asked while it is
/// read: nullopt for a listing that failed, was cut at the cap, or was stopped (`stop` true abandons the
/// page). The live `stop` is the walk's deadline, so a parent on a slow volume cannot outlast the budget.
[[nodiscard]] ChildLister make_child_lister(const decltype(FsOps::list_page)& list_page, std::function<bool()> stop);

/// The machine roots the `python` action walks, in walk order. A Python install is a directory
/// `python3` or `python3.<digits>` beside the libraries, and the scan wants the distributions inside it,
/// so this lists the parent directories named below through `children` (one on Linux, two on macOS;
/// it does no I/O of its own, only through the injected lister) and keeps those names; nothing else
/// under them is walked here. Linux: each child of /usr/local/lib named `python3` or
/// `python3.<digits>`, then /opt. /usr/lib is NOT a root: the interpreter trees under it are owned by
/// the package manager and their distributions are already package rows, the same principle the
/// `native` roots state above. macOS: /Library/Frameworks/Python.framework/Versions, then each child
/// of /opt/homebrew/lib and /usr/local/lib named `python3.<digits>`. A parent the lister could not
/// list in full is itself kept as a candidate in its children's place, so it takes the checks every
/// other root takes: counted when on a network mount or behind a link, dropped silently when absent,
/// left for the walk to report as dir_unreadable when it fails to open for any other reason and as
/// dir_truncated when it holds more entries than the per-directory cap.
[[nodiscard]] std::vector<std::string> python_candidate_roots(const ChildLister& children);

/// The machine roots the `node` action walks, in walk order. Linux: /usr/lib/node_modules,
/// /usr/local/lib/node_modules, /opt. macOS: /opt/homebrew/lib/node_modules,
/// /usr/local/lib/node_modules, /Applications.
[[nodiscard]] std::vector<std::string> node_candidate_roots();

/// Directories the `native` walk must not list, by exact path: the macOS Homebrew package trees
/// (/usr/local/Cellar, /opt/homebrew/Cellar), which held most of a measured host's native libraries
/// and are the package manager's, not an application's. Empty on Linux, where the package-owned trees
/// are excluded by not being roots. Each one the walk meets is counted (WalkStats::dirs_excluded) and
/// reported, never skipped silently.
[[nodiscard]] std::vector<std::string> native_excluded_dirs();

/// Pure. The mount points every consumer of one run's table must be built from: each with its trailing
/// slashes removed (`/` stays) and the empty ones dropped, so a mount `/mnt/nfs/` guards `/mnt/nfs/x` in the
/// listing leg exactly as it does in the root plan (#8484). Order and duplicates are kept.
[[nodiscard]] std::vector<std::string> normalise_mounts(const std::vector<std::string>& mount_points);

/// Pure. Keeps the `candidates` that are not on or under one of `network_mount_points` (a segment
/// match: /opt/java2 is not under /opt/java), counting the rest; every mount strictly below a kept
/// root goes into network_mounts. `table_ok` false: no roots, mount_table_unreadable set.
[[nodiscard]] Targets plan_targets(const std::vector<std::string>& candidates,
                                   const std::vector<std::string>& network_mount_points, bool table_ok);

/// Pure. The plan for one operator root `root` (parsed: absolute, plain, no trailing slash) over the mount
/// points of the run-start table: a root on or under a network mount is refused (root_cause refused, no
/// roots, never counted as a skipped root: it is the one root asked for); otherwise it is the one root, every
/// network mount strictly below it goes into network_mounts and every local mount strictly below it into
/// local_mounts_below. `table_ok` false: mount_table_unreadable and nothing else, as plan_targets. The mounts
/// are normalised as normalise_mounts does.
[[nodiscard]] Targets plan_operator_targets(const std::string& root,
                                            const std::vector<std::string>& network_mount_points,
                                            const std::vector<std::string>& local_mount_points, bool table_ok);

/// Pure. Pins the one root of `t` to `device`, the device it is on. A device that could not be read (0) is no
/// pin, and a walk with no pin would enter whatever is mounted below the root, so the root is refused instead:
/// no roots, root_unreadable.
void pin_operator_root(Targets& t, std::uint64_t device);

/// Judges the one root of `t` (from plan_operator_targets) against the disk and sets what the answer reads:
/// the root's cause (a link at any component, missing, not a directory, a /proc, /sys or /dev path or a
/// filesystem the leg refuses, unreadable) with roots emptied, else the device the root is on (only_device).
/// Nothing under the root is opened.
void check_operator_root(Targets& t, AccessLog on_access = {});

/// The live plan for an operator root: the run-start mount table read once for its network mounts and once
/// for the local mounts below the root, planned and then judged (check_operator_root).
[[nodiscard]] Targets operator_targets(const std::string& root);

/// Drops from `t.roots` every root that is missing (silently) or reached through a link at any
/// component (counted in roots_link_skipped). A root that fails to open for any other reason stays,
/// so the walk lists it, fails, and reports dir_unreadable instead of the root vanishing.
void drop_unreachable_roots(Targets& t, AccessLog on_access = {});

/// Test seam: where scan_targets gets the network mount points. nullopt: the table could not be read.
using MountTableReader = std::function<std::optional<std::vector<std::string>>()>;

/// scan_targets over an injected candidate list and mount-table source (the live ones are the overload
/// below): nothing outside `candidates` is opened, so a unit test points it at a temporary tree and
/// never at the host's real roots.
[[nodiscard]] Targets scan_targets(const std::vector<std::string>& candidates,
                                   const MountTableReader& read_mounts, AccessLog on_access = {});

/// Reads the live mount table (Linux /proc/<pid>/mountinfo through yuzu::shared::fs_walk::read_network_mounts,
/// macOS yuzu::shared::read_macos_network_mounts), plans candidate_roots() against it and drops the
/// unreachable ones.
[[nodiscard]] Targets scan_targets();

/// scan_targets for the `native` action: native_candidate_roots() against the same live mount table,
/// with the same mount-table guard, link refusal and network-mount skip.
[[nodiscard]] Targets scan_native_targets();

/// scan_targets for the `python` action. The mount table is read first and the one parent listing
/// python_candidate_roots needs goes through the leg with that table's mounts, so a parent on or under a
/// network mount is never opened; an unreadable table lists nothing and yields no roots, as for scan.
/// A parent that fails to list is offered to the root checks as a candidate, so the roots then take the
/// same link refusal and network-mount skip, counted, as every other action. `deadline` is the walk's
/// (the clock starts before this planning): a parent listing still running at it is abandoned, which
/// reads as a parent that failed to list.
[[nodiscard]] Targets scan_python_targets(std::chrono::steady_clock::time_point deadline);

/// scan_targets for the `node` action: node_candidate_roots() against the live mount table.
[[nodiscard]] Targets scan_node_targets();

/// Test seam: the sweep's targets over injected candidate root lists (SweepTargets' slot order; empty
/// = kind not requested) and mount-table source. The table is read ONCE; each kind's candidates are
/// then planned and vetted exactly as scan_targets does them alone, and `all` holds the distinct kept
/// roots and every network mount below one of them.
[[nodiscard]] SweepTargets
sweep_targets(const std::array<std::optional<std::vector<std::string>>, 4>& candidates,
              const MountTableReader& read_mounts, AccessLog on_access = {});

/// The live sweep targets: one read of the mount table, then the candidate roots of each requested kind
/// (SweepTargets' slot order) planned against it. The python parent listing goes through the leg with
/// that table's mounts and under `deadline`, as in scan_python_targets; an unreadable table lists nothing.
[[nodiscard]] SweepTargets sweep_targets(const std::array<bool, 4>& requested,
                                         std::chrono::steady_clock::time_point deadline);

/// The order the sweep walks the top-level roots of all kinds in, cheapest first:
/// Linux /usr/lib/jvm, /usr/share/java, /usr/share/maven, /usr/lib/node_modules, /usr/local/lib,
/// /usr/local/share, /opt; macOS /Library/Java, /Library/Frameworks/Python.framework/Versions,
/// /usr/local, /opt/homebrew, /Applications.
[[nodiscard]] std::vector<std::string> sweep_root_order();

/// The link-free filesystem for `targets`: every path is acquired hop by hop from "/" and no link is
/// followed at any component; an entry named in targets.network_mounts or targets.local_mounts_below is
/// typed network_mount without being stat'ed or opened (the answer tells the two apart), and with
/// targets.only_device set a directory on another device is refused (other_device) before one name of it
/// is read.
[[nodiscard]] FsOps make_fs_ops(const Targets& targets, AccessLog on_access = {});

} // namespace yuzu::components

#endif // !_WIN32
