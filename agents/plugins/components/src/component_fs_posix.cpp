/**
 * component_fs_posix.cpp -- the choice of what the component inventory walks on Linux and macOS
 * (component_legs.hpp): the candidate roots of each kind, the mount-table planning that drops a root on or
 * under a network mount, the link refusal on a root, and the scan and sweep targets built from them.
 *
 * The filesystem those roots are walked through, with its no-link, no-network-mount and residual rules,
 * is the shared POSIX leg (agents/shared/fs_walk_posix.hpp); this file only binds it to a Targets.
 */
#include "component_legs.hpp"

#if !defined(_WIN32)

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>
#include <unordered_set>
#include <utility>

#include <unistd.h>

namespace yuzu::components {

namespace {

[[nodiscard]] bool within(const std::string& path, const std::string& base) {
    if (base == "/")
        return true;
    return path == base ||
           (path.size() > base.size() && path.compare(0, base.size(), base) == 0 && path[base.size()] == '/');
}

[[nodiscard]] std::string strip_trailing_slash(std::string p) {
    while (p.size() > 1 && p.back() == '/')
        p.pop_back();
    return p;
}

// The shared reader's network mounts, normalised once so the root plan and every leg built from the list agree. A table it
// could not read in full, or a line it could not parse, is a mount this plan did not see, so the plan refuses the table
// instead of walking with part of a guard.
[[nodiscard]] std::optional<std::vector<std::string>> read_network_mounts() {
    auto whole = shared::fs_walk::whole_mounts(shared::fs_walk::read_network_mounts());
    if (!whole)
        return std::nullopt;
    return normalise_mounts(*whole);
}

// The local mounts strictly below `root` in the run-start table (the table kept to them), or nullopt when the
// table cannot be had in full: a line it could not parse may be one of them.
[[nodiscard]] std::optional<std::vector<std::string>> read_local_mounts_below(const std::string& root) {
    const auto table = shared::fs_walk::read_mount_table([&root](const shared::MountEntry& e) {
        return !shared::is_network_fstype(e.fstype) && e.mount_point != root && within(e.mount_point, root);
    });
    if (!table || table->malformed != 0)
        return std::nullopt;
    std::vector<std::string> out;
    for (const auto& e : table->entries)
        out.push_back(e.mount_point);
    return out;
}

// The leg's first-page listing, as the python parent lister reads it.
[[nodiscard]] decltype(FsOps::list_page) page_lister(const PosixFs& fs) {
    return [&fs](const std::string& dir, const yuzu::shared::fs_walk::ListFloor& floor, std::size_t cap,
                 const std::function<bool()>& stop) { return fs.list_page(dir, floor, cap, stop); };
}

// The stop hook of a listing made before the walk: true once the one walk clock has reached `deadline`.
[[nodiscard]] std::function<bool()> past(std::chrono::steady_clock::time_point deadline) {
    return [deadline] { return std::chrono::steady_clock::now() >= deadline; };
}

} // namespace

std::vector<std::string> candidate_roots() {
#if defined(__APPLE__)
    // Cheap roots first: the walk has one entry budget, and /Applications (app bundles) can spend it all.
    return {"/Library/Java", "/usr/local", "/opt/homebrew", "/Applications"};
#else
    // Cheap roots first, for the same reason: a large /opt must not starve /usr/lib/jvm.
    return {"/usr/lib/jvm", "/usr/share/java", "/usr/share/maven", "/usr/local/lib", "/usr/local/share", "/opt"};
#endif
}

std::vector<std::string> native_candidate_roots() {
#if defined(__APPLE__)
    return {"/Applications", "/usr/local", "/opt/homebrew"};
#else
    return {"/opt", "/usr/local/lib"};
#endif
}

std::vector<std::string> native_excluded_dirs() {
#if defined(__APPLE__)
    return {"/usr/local/Cellar", "/opt/homebrew/Cellar"};
#else
    return {};
#endif
}

namespace {

/// `python3` (when `bare`) or `python3.<digits>`: the name of an interpreter's library directory.
[[nodiscard]] bool is_python_dir_name(std::string_view n, bool bare) {
    constexpr std::string_view kPrefix = "python3";
    if (!n.starts_with(kPrefix))
        return false;
    n.remove_prefix(kPrefix.size());
    if (n.empty())
        return bare;
    if (n.size() < 2 || n.front() != '.')
        return false;
    return std::ranges::all_of(n.substr(1), [](char c) { return c >= '0' && c <= '9'; });
}

/// The `python3[.N]` children of `parent`, sorted so the walk order does not depend on the lister. A parent
/// that could not be listed is offered itself, so the root checks count a network mount or a link and the
/// walk reports an unreadable one, instead of the parent vanishing without a count.
void append_python_dirs(std::vector<std::string>& out, const ChildLister& children, const std::string& parent,
                        bool bare) {
    auto listed = children(parent);
    if (!listed) {
        out.push_back(parent);
        return;
    }
    std::vector<std::string> names;
    for (auto& n : *listed)
        if (is_python_dir_name(n, bare))
            names.push_back(std::move(n));
    std::ranges::sort(names);
    for (const auto& n : names)
        out.push_back(parent + '/' + n);
}

} // namespace

std::vector<std::string> python_candidate_roots(const ChildLister& children) {
    std::vector<std::string> roots;
#if defined(__APPLE__)
    roots.push_back("/Library/Frameworks/Python.framework/Versions");
    append_python_dirs(roots, children, "/opt/homebrew/lib", false);
    append_python_dirs(roots, children, "/usr/local/lib", false);
#else
    // /usr/lib is deliberately absent: the package manager owns the interpreter trees under it.
    append_python_dirs(roots, children, "/usr/local/lib", true);
    roots.push_back("/opt");
#endif
    return roots;
}

std::vector<std::string> node_candidate_roots() {
#if defined(__APPLE__)
    return {"/opt/homebrew/lib/node_modules", "/usr/local/lib/node_modules", "/Applications"};
#else
    return {"/usr/lib/node_modules", "/usr/local/lib/node_modules", "/opt"};
#endif
}

std::vector<std::string> normalise_mounts(const std::vector<std::string>& mount_points) {
    std::vector<std::string> out;
    for (const auto& m : mount_points)
        if (!m.empty())
            out.push_back(strip_trailing_slash(m));
    return out;
}

Targets plan_targets(const std::vector<std::string>& candidates, const std::vector<std::string>& network_mount_points,
                     bool table_ok) {
    Targets t;
    if (!table_ok) {
        t.mount_table_unreadable = true;
        return t;
    }
    const std::vector<std::string> mounts = normalise_mounts(network_mount_points);

    for (const auto& root : candidates) {
        if (std::ranges::any_of(mounts, [&](const std::string& m) { return within(root, m); })) {
            ++t.roots_network_skipped;
            continue;
        }
        t.roots.push_back(root);
        for (const auto& m : mounts)
            if (within(m, root) && std::ranges::find(t.network_mounts, m) == t.network_mounts.end())
                t.network_mounts.push_back(m);
    }
    return t;
}

Targets plan_operator_targets(const std::string& root, const std::vector<std::string>& network_mount_points,
                              const std::vector<std::string>& local_mount_points, bool table_ok) {
    Targets t;
    if (!table_ok) {
        t.mount_table_unreadable = true;
        return t;
    }
    const std::vector<std::string> network = normalise_mounts(network_mount_points);
    if (std::ranges::any_of(network, [&](const std::string& m) { return within(root, m); })) {
        t.root_cause = RootCause::refused;
        return t;
    }
    t.roots.push_back(root);
    const auto below = [&](const std::vector<std::string>& mounts, std::vector<std::string>& out) {
        for (const auto& m : mounts)
            if (m != root && within(m, root) && std::ranges::find(out, m) == out.end())
                out.push_back(m);
    };
    below(network, t.network_mounts);
    below(normalise_mounts(local_mount_points), t.local_mounts_below);
    return t;
}

void pin_operator_root(Targets& t, std::uint64_t device) {
    if (device == 0) {
        t.roots.clear();
        t.root_cause = RootCause::unreadable;
        return;
    }
    t.only_device = device;
}

void check_operator_root(Targets& t, AccessLog on_access) {
    if (t.roots.empty())
        return;
    std::vector<std::string> refused = t.network_mounts;
    refused.insert(refused.end(), t.local_mounts_below.begin(), t.local_mounts_below.end());
    const PosixFs fs{refused, std::move(on_access)};
    const std::string& root = t.roots.front();
    // The checked open (no link at any hop, nothing on or under /proc, /sys or /dev, no network, FUSE or
    // pseudo filesystem under the opened leaf) answers first; the root check then tells a directory from a file.
    const auto opened = fs.open_checked_detail(root, {.path_only = true, .refuse_pseudo_paths = true});
    const auto cause = opened ? root_cause_of(fs.root_state(root)) : root_cause_of(opened.error().status);
    if (cause) {
        t.roots.clear();
        t.root_cause = *cause;
        return;
    }
    pin_operator_root(t, fs.device_of(root));
}

Targets operator_targets(const std::string& root) {
    const auto network = read_network_mounts();
    const auto local = read_local_mounts_below(root);
    Targets t = plan_operator_targets(root, network.value_or(std::vector<std::string>{}),
                                      local.value_or(std::vector<std::string>{}), network && local);
    check_operator_root(t);
    return t;
}

void drop_unreachable_roots(Targets& t, AccessLog on_access) {
    const PosixFs fs{t.network_mounts, std::move(on_access)};
    std::erase_if(t.roots, [&](const std::string& root) {
        const Acquired a = fs.acquire(root);
        if (a.opened())
            return false;
        if (a.link) {
            ++t.roots_link_skipped;
            return true;
        }
        return a.err == ENOENT || a.err == ENOTDIR; // nothing to walk; any other failure stays to be reported
    });
}

Targets scan_targets(const std::vector<std::string>& candidates, const MountTableReader& read_mounts,
                     AccessLog on_access) {
    const auto mounts = read_mounts();
    Targets t = plan_targets(candidates, mounts.value_or(std::vector<std::string>{}), mounts.has_value());
    drop_unreachable_roots(t, std::move(on_access));
    return t;
}

Targets scan_targets() {
    return scan_targets(candidate_roots(), read_network_mounts);
}

Targets scan_native_targets() {
    return scan_targets(native_candidate_roots(), read_network_mounts);
}

ChildLister make_child_lister(const decltype(FsOps::list_page)& list_page, std::function<bool()> stop) {
    return [list_page, stop = std::move(stop)](const std::string& dir) -> std::optional<std::vector<std::string>> {
        const ListResult lr = list_page(dir, yuzu::shared::fs_walk::ListFloor{}, WalkLimits{}.max_dir_entries, stop);
        // A listing cut at the walk's per-directory cap holds only some of the python3.N names, and the
        // walk reports the same cut as dir_truncated; one the deadline stopped holds only the names read
        // before it. Offering the parent as a root in their place makes the answer say so; a partial root
        // set must never read as the whole one.
        if (lr.error || lr.truncated || lr.cause == ListError::interrupted)
            return std::nullopt;
        std::vector<std::string> names;
        for (const auto& e : lr.entries)
            // A network mount is kept too: it is never opened here, and as a root it is counted into
            // roots_network_skipped by plan_targets instead of vanishing uncounted.
            if (e.type == DirEntry::Type::dir || e.type == DirEntry::Type::link ||
                e.type == DirEntry::Type::network_mount)
                names.push_back(e.name);
        return names;
    };
}

Targets scan_python_targets(std::chrono::steady_clock::time_point deadline) {
    const auto mounts = read_network_mounts();
    if (!mounts)
        return scan_targets({}, [] { return std::nullopt; }); // no table, no listing: reported as unreadable
    const PosixFs fs{*mounts};
    const ChildLister children = make_child_lister(page_lister(fs), past(deadline));
    return scan_targets(python_candidate_roots(children), [&mounts] { return mounts; });
}

Targets scan_node_targets() {
    return scan_targets(node_candidate_roots(), read_network_mounts);
}

SweepTargets sweep_targets(const std::array<std::optional<std::vector<std::string>>, 4>& candidates,
                           const MountTableReader& read_mounts, AccessLog on_access) {
    const auto mounts = read_mounts();
    SweepTargets out;
    out.all.mount_table_unreadable = !mounts;
    // The union keeps first-seen order. The sets keep each append one lookup: a python parent
    // can name tens of thousands of roots.
    std::unordered_set<std::string> seen_roots;
    std::unordered_set<std::string> seen_mounts;
    const auto add_once = [](std::vector<std::string>& to, std::unordered_set<std::string>& seen,
                             const std::vector<std::string>& from) {
        for (const auto& s : from)
            if (seen.insert(s).second)
                to.push_back(s);
    };
    for (std::size_t k = 0; k < candidates.size(); ++k) {
        if (!candidates[k])
            continue;
        Targets t = scan_targets(*candidates[k], [&mounts] { return mounts; }, on_access);
        add_once(out.all.roots, seen_roots, t.roots);
        add_once(out.all.network_mounts, seen_mounts, t.network_mounts);
        out.kinds[k] = std::move(t);
    }
    return out;
}

SweepTargets sweep_targets(const std::array<bool, 4>& requested, std::chrono::steady_clock::time_point deadline) {
    const auto mounts = read_network_mounts();
    std::array<std::optional<std::vector<std::string>>, 4> candidates;
    if (requested[0])
        candidates[0] = candidate_roots();
    if (requested[1]) {
        candidates[1].emplace(); // no table, no listing: reported as unreadable
        if (mounts) {
            const PosixFs fs{*mounts};
            candidates[1] = python_candidate_roots(make_child_lister(page_lister(fs), past(deadline)));
        }
    }
    if (requested[2])
        candidates[2] = node_candidate_roots();
    if (requested[3])
        candidates[3] = native_candidate_roots();
    return sweep_targets(candidates, [&mounts] { return mounts; });
}

std::vector<std::string> sweep_root_order() {
#if defined(__APPLE__)
    return {"/Library/Java", "/Library/Frameworks/Python.framework/Versions", "/usr/local", "/opt/homebrew",
            "/Applications"};
#else
    return {"/usr/lib/jvm",   "/usr/share/java",  "/usr/share/maven", "/usr/lib/node_modules",
            "/usr/local/lib", "/usr/local/share", "/opt"};
#endif
}

FsOps make_fs_ops(const Targets& targets, AccessLog on_access) {
    // The shared factory takes no leg options, and the device pin is one: the same four functions over a leg
    // that refuses the local mounts below the root too.
    std::vector<std::string> refused = targets.network_mounts;
    refused.insert(refused.end(), targets.local_mounts_below.begin(), targets.local_mounts_below.end());
    PosixFsOptions opts;
    opts.only_device = targets.only_device;
    const auto fs = std::make_shared<const PosixFs>(refused, std::move(on_access), std::move(opts));
    FsOps ops;
    ops.list = [fs](const std::string& dir, std::size_t cap) { return fs->list(dir, cap); };
    ops.list_page = [fs](const std::string& dir, const yuzu::shared::fs_walk::ListFloor& floor, std::size_t cap,
                         const std::function<bool()>& stop) { return fs->list_page(dir, floor, cap, stop); };
    ops.open_file = [fs](const std::string& path) { return fs->open_file(path); };
    ops.now = [] { return std::chrono::steady_clock::now(); };
    return ops;
}

} // namespace yuzu::components

#endif // !_WIN32
